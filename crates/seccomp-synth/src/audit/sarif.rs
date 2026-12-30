//! SARIF v2.1.0 serializer for `seccomp-synth` audit reports with escape-graph §3.39 `graphs`,
//! `relatedLocations`, `ruleIndex`, `security-severity`, `witnessArgs`, and deterministic
//! host-free FNV-1a `partialFingerprints`.

use std::collections::HashMap;

use serde_json::{json, Map, Value};

use super::graph::EscapeNodeKind;
use super::{AuditReport, AuditSeverity};

/// Deterministic hand-rolled 64-bit FNV-1a hex digest (`16` lowercase hex chars) guaranteed
/// bit-for-bit identical across Rust toolchain versions (unlike `std`'s `DefaultHasher`).
pub(crate) fn fnv1a_64_hex(parts: &[&str]) -> String {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for part in parts {
        for &byte in part.as_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(PRIME);
    }
    format!("{hash:016x}")
}

/// Renders an [`AuditReport`] as a SARIF v2.1.0 JSON string.
///
/// `runs[0].tool.driver.rules` emits fired rules only (preserving deterministic minimal SARIF
/// rule tables).
pub(super) fn to_sarif_json(
    report: &AuditReport,
    artifact_uri: &str,
) -> Result<String, serde_json::Error> {
    let mut rule_index_by_id: HashMap<String, usize> = HashMap::new();
    let mut rule_defs: Vec<Value> = Vec::new();
    let mut results: Vec<Value> = Vec::new();

    let node_by_id: HashMap<&str, _> = report
        .escape_graph
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();

    for f in &report.findings {
        let rule_index = if let Some(&idx) = rule_index_by_id.get(&f.rule_id) {
            idx
        } else {
            let idx = rule_defs.len();
            rule_index_by_id.insert(f.rule_id.clone(), idx);
            rule_defs.push(json!({
                "id": f.rule_id,
                "shortDescription": { "text": rule_title(&f.rule_id) },
                "help": { "text": f.remediation },
                "defaultConfiguration": { "level": sarif_level(f.severity) },
                "properties": {
                    "security-severity": security_severity(f.severity),
                    "tags": rule_tags(&f.rule_id)
                }
            }));
            idx
        };

        let mut fp_parts: Vec<&str> = Vec::with_capacity(3 + f.chain_path.len());
        fp_parts.push(report.arch.as_str());
        fp_parts.push(f.rule_id.as_str());
        fp_parts.push(f.syscall.as_deref().unwrap_or(""));
        for node_id in &f.chain_path {
            fp_parts.push(node_id.as_str());
        }
        let fingerprint = fnv1a_64_hex(&fp_parts);

        let region = json!({ "startLine": f.line.unwrap_or(1) });
        let mut res_obj = Map::new();
        res_obj.insert("ruleId".into(), json!(f.rule_id));
        res_obj.insert("ruleIndex".into(), json!(rule_index));
        res_obj.insert("level".into(), json!(sarif_level(f.severity)));
        res_obj.insert("message".into(), json!({ "text": f.message }));
        res_obj.insert(
            "locations".into(),
            json!([{
                "physicalLocation": {
                    "artifactLocation": { "uri": artifact_uri },
                    "region": region
                }
            }]),
        );
        res_obj.insert(
            "partialFingerprints".into(),
            json!({ "seccompSynthFinding/v1": fingerprint }),
        );

        if !f.chain_path.is_empty() {
            let mut related = Vec::new();
            let mut rel_id = 1usize;
            for node_id in &f.chain_path {
                if let Some(node) = node_by_id.get(node_id.as_str()) {
                    if node.kind == EscapeNodeKind::SyscallPrimitive {
                        related.push(json!({
                            "id": rel_id,
                            "message": { "text": format!("Co-reachable leg: {}", node.label) },
                            "physicalLocation": {
                                "artifactLocation": { "uri": artifact_uri },
                                "region": { "startLine": node.line.unwrap_or(1) }
                            }
                        }));
                        rel_id += 1;
                    }
                }
            }
            if !related.is_empty() {
                res_obj.insert("relatedLocations".into(), Value::Array(related));
            }
        }

        let mut props = Map::new();
        if let Some(args) = f.witness_args {
            let hex_args: Vec<String> = args.iter().map(|v| format!("{v:#x}")).collect();
            props.insert("witnessArgs".into(), json!(hex_args));
        }
        if !f.chain_path.is_empty() {
            props.insert("chainPath".into(), json!(f.chain_path));
        }
        if !props.is_empty() {
            res_obj.insert("properties".into(), Value::Object(props));
        }

        results.push(Value::Object(res_obj));
    }

    let mut run_obj = Map::new();
    run_obj.insert(
        "tool".into(),
        json!({
            "driver": {
                "name": "seccomp-synth",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/pb-commits-it/seccomp-synth",
                "rules": rule_defs
            }
        }),
    );
    run_obj.insert("results".into(), Value::Array(results));

    if !report.escape_graph.nodes.is_empty() {
        let sarif_nodes: Vec<Value> = report
            .escape_graph
            .nodes
            .iter()
            .map(|n| {
                let mut props = Map::new();
                props.insert("kind".into(), json!(n.kind));
                if let Some(ref sc) = n.syscall {
                    props.insert("syscall".into(), json!(sc));
                }
                if let Some(args) = n.witness_args {
                    let hex_args: Vec<String> = args.iter().map(|v| format!("{v:#x}")).collect();
                    props.insert("witnessArgs".into(), json!(hex_args));
                }
                props.insert("possiblyOverapprox".into(), json!(n.possibly_overapprox));
                json!({
                    "id": n.id,
                    "label": { "text": n.label },
                    "properties": Value::Object(props)
                })
            })
            .collect();
        let sarif_edges: Vec<Value> = report
            .escape_graph
            .edges
            .iter()
            .map(|e| {
                json!({
                    "id": e.id,
                    "sourceNodeId": e.source,
                    "targetNodeId": e.target,
                    "label": { "text": e.label },
                    "properties": { "ruleId": e.rule_id }
                })
            })
            .collect();
        run_obj.insert(
            "graphs".into(),
            json!([{
                "description": {
                    "text": format!("Container escape-graph co-reachability exposure model ({})", report.arch)
                },
                "nodes": sarif_nodes,
                "edges": sarif_edges
            }]),
        );
    }

    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [Value::Object(run_obj)]
    });
    serde_json::to_string_pretty(&doc)
}

const fn sarif_level(sev: AuditSeverity) -> &'static str {
    match sev {
        AuditSeverity::Warning => "warning",
        AuditSeverity::High | AuditSeverity::Critical => "error",
    }
}

const fn security_severity(sev: AuditSeverity) -> &'static str {
    match sev {
        AuditSeverity::Warning => "4.0",
        AuditSeverity::High => "7.5",
        AuditSeverity::Critical => "9.5",
    }
}

fn rule_tags(id: &str) -> Vec<&'static str> {
    if id.starts_with("SEG") {
        vec!["security", "seccomp", "container-escape-graph"]
    } else if matches!(id, "SSA001" | "SSA002") {
        vec!["maintainability", "seccomp", "reachability"]
    } else {
        vec!["security", "seccomp", "linux-kernel"]
    }
}

fn rule_title(id: &str) -> &'static str {
    match id {
        "SSA001" => "Dead or unreachable seccomp rule",
        "SSA002" => "Partially shadowed seccomp rule",
        "SSA003" => "Unfiltered io_uring syscall bypasses seccomp",
        "SSA004" => "Privileged bpf syscall permitted",
        "SSA005" => "Privileged ptrace syscall permitted",
        "SSA006" => "Filesystem namespace mount/pivot_root syscall permitted",
        "SSA007" => "userfaultfd race amplification primitive permitted",
        "SSA008" => "open_by_handle_at inode escape syscall permitted",
        "SSA009" => "kexec kernel replacement syscall permitted",
        "SSA010" => "Kernel module load/unload syscall permitted",
        "SSA011" => "clone/clone3 allows CLONE_NEWUSER or pointer-indirect bypass",
        "SSA012" => "unshare allows CLONE_NEWUSER",
        "SSA013" => "ioctl allows TIOCSTI terminal injection",
        "SSA014" => "mmap/mprotect allows simultaneous PROT_WRITE | PROT_EXEC (W^X)",
        "SSA015" => "prctl allowed without concrete arg0 allowlist",
        "SSA016" => "Static audit work budget exceeded (sound fail-closed fallback)",
        "SEG001" => "Container escape-graph: UserNS + Mount/VFS co-reachability exposure",
        "SEG002" => "Container escape-graph: userfaultfd race-amplified kernel surface exposure",
        "SEG003" => "Container escape-graph: io_uring async ring seccomp-bypass exposure",
        "SEG004" => "Container escape-graph: open_by_handle_at raw VFS inode traversal exposure",
        "SEG005" => {
            "Container escape-graph: ptrace/process_vm_writev cross-process injection exposure"
        }
        "SEG006" => {
            "Container escape-graph: bpf kernel code and side-channel co-reachability exposure"
        }
        _ => "Seccomp policy security finding",
    }
}

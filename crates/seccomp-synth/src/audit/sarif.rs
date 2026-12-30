//! SARIF v2.1.0 serializer for `seccomp-synth` audit reports.

use serde_json::{json, Value};

use super::{AuditReport, AuditSeverity};

/// Renders an [`AuditReport`] as a SARIF v2.1.0 JSON string.
pub(super) fn to_sarif_json(
    report: &AuditReport,
    artifact_uri: &str,
) -> Result<String, serde_json::Error> {
    let mut seen_rules = Vec::new();
    let mut rule_defs: Vec<Value> = Vec::new();
    let mut results: Vec<Value> = Vec::new();

    for f in &report.findings {
        if !seen_rules.contains(&f.rule_id) {
            seen_rules.push(f.rule_id.clone());
            rule_defs.push(json!({
                "id": f.rule_id,
                "shortDescription": { "text": rule_title(&f.rule_id) },
                "help": { "text": f.remediation },
                "defaultConfiguration": { "level": sarif_level(f.severity) }
            }));
        }
        let region = json!({ "startLine": f.line.unwrap_or(1) });
        results.push(json!({
            "ruleId": f.rule_id,
            "level": sarif_level(f.severity),
            "message": { "text": f.message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": artifact_uri },
                    "region": region
                }
            }]
        }));
    }

    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "seccomp-synth",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rule_defs
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&doc)
}

const fn sarif_level(sev: AuditSeverity) -> &'static str {
    match sev {
        AuditSeverity::Warning => "warning",
        AuditSeverity::High | AuditSeverity::Critical => "error",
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
        _ => "Seccomp policy security finding",
    }
}

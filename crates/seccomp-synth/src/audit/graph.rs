//! Container escape-graph multi-syscall co-reachability exposure analyzer (`SEG001`–`SEG006`).
//!
//! Correlates reachable syscall primitives from the 64-bit static auditor into composite
//! capability-state and risk-exposure chains with verified 64-bit register witnesses and sound
//! fail-closed activation under `SSA016` work-budget exhaustion.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::arch::syscall_number;
use crate::dsl::{PolicyAst, PolicyRule};

use super::domain::ArgSet;
use super::rules::{verify_witness_expanded, CLONE_NEWUSER, PROT_EXEC, PROT_WRITE};
use super::{AuditFinding, AuditSeverity};

/// Canonical list of all 6 composite container escape-graph exposure rules (`SEG001`–`SEG006`).
pub const ESCAPE_GRAPH_RULE_IDS: [&str; 6] =
    ["SEG001", "SEG002", "SEG003", "SEG004", "SEG005", "SEG006"];

/// Classification of a node in a container [`EscapeGraph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscapeNodeKind {
    /// Reachable syscall primitive (optionally conditioned on dangerous flag combinations).
    SyscallPrimitive,
    /// Intermediate kernel/namespace capability state unlocked by co-reachable primitives.
    CapabilityState,
    /// High-level container isolation or kernel-surface risk exposure sink.
    RiskExposure,
}

/// Vertex in a container [`EscapeGraph`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscapeNode {
    /// Stable deterministic node identifier (e.g. `"prim:unshare"`, `"state:in_ns_cap_sys_admin"`).
    pub id: String,
    /// Semantic kind of this graph node.
    pub kind: EscapeNodeKind,
    /// Human-readable label for SARIF graphs and terminal triage.
    pub label: String,
    /// Underlying syscall name if `kind == EscapeNodeKind::SyscallPrimitive`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syscall: Option<String>,
    /// 1-based source line in `.caps`, if directly user-authored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Verified concrete 64-bit `args[0..6]` witness permitting this primitive (never unverified).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_args: Option<[u64; 6]>,
    /// `true` if reachability was conservatively activated due to `SSA016` budget/cube truncation.
    #[serde(default)]
    pub possibly_overapprox: bool,
}

/// Directed edge in a container [`EscapeGraph`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscapeEdge {
    /// Stable deterministic edge identifier.
    pub id: String,
    /// Source [`EscapeNode::id`].
    pub source: String,
    /// Target [`EscapeNode::id`].
    pub target: String,
    /// Edge description label.
    pub label: String,
    /// Composite exposure rule (`SEG001`–`SEG006`) that introduced this edge.
    pub rule_id: String,
}

/// Summary of one triggered composite co-reachability exposure chain (`SEG001`–`SEG006`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscapeChain {
    /// Rule identifier (`SEG001`–`SEG006`).
    pub rule_id: String,
    /// Short exposure chain title.
    pub title: String,
    /// Finding severity (`AuditSeverity::Critical`).
    pub severity: AuditSeverity,
    /// Triggering primary-leg syscall names.
    pub primary_syscalls: Vec<String>,
    /// Triggering secondary-leg syscall names.
    pub secondary_syscalls: Vec<String>,
    /// Ordered graph node IDs forming this chain.
    pub node_ids: Vec<String>,
    /// `true` if any contributing leg relied on sound truncation over-approximation.
    #[serde(default)]
    pub possibly_overapprox: bool,
}

/// Complete container escape-graph exposure model attached to an [`super::AuditReport`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscapeGraph {
    /// Deterministic sorted list of graph vertices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<EscapeNode>,
    /// Deterministic list of directed edges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<EscapeEdge>,
    /// Triggered composite exposure chains (`SEG001`–`SEG006`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chains: Vec<EscapeChain>,
}

#[derive(Clone, Copy)]
enum LegPredicate {
    Any,
    CloneNewUser,
    WxProt,
}

#[derive(Clone, Copy)]
struct LegSpec {
    syscall: &'static str,
    pred: LegPredicate,
}

struct ChainSpec {
    rule_id: &'static str,
    title: &'static str,
    state_id: &'static str,
    state_label: &'static str,
    risk_id: &'static str,
    risk_label: &'static str,
    remediation: &'static str,
    primary: &'static [LegSpec],
    secondary: &'static [LegSpec],
}

const MOUNT_VFS_LEGS: &[LegSpec] = &[
    LegSpec {
        syscall: "mount",
        pred: LegPredicate::Any,
    },
    LegSpec {
        syscall: "pivot_root",
        pred: LegPredicate::Any,
    },
    LegSpec {
        syscall: "fsopen",
        pred: LegPredicate::Any,
    },
    LegSpec {
        syscall: "fsmount",
        pred: LegPredicate::Any,
    },
    LegSpec {
        syscall: "move_mount",
        pred: LegPredicate::Any,
    },
    LegSpec {
        syscall: "open_tree",
        pred: LegPredicate::Any,
    },
    LegSpec {
        syscall: "fsconfig",
        pred: LegPredicate::Any,
    },
    LegSpec {
        syscall: "fspick",
        pred: LegPredicate::Any,
    },
    LegSpec {
        syscall: "mount_setattr",
        pred: LegPredicate::Any,
    },
    LegSpec {
        syscall: "setns",
        pred: LegPredicate::Any,
    },
];

const USERNS_LEGS: &[LegSpec] = &[
    LegSpec {
        syscall: "unshare",
        pred: LegPredicate::CloneNewUser,
    },
    LegSpec {
        syscall: "clone",
        pred: LegPredicate::CloneNewUser,
    },
    LegSpec {
        syscall: "clone3",
        pred: LegPredicate::Any,
    },
];

const CHAIN_SPECS: &[ChainSpec] = &[
    ChainSpec {
        rule_id: "SEG001",
        title: "UserNS + Mount/VFS Co-Reachability Exposure",
        state_id: "state:in_ns_cap_sys_admin",
        state_label: "In-namespace CAP_SYS_ADMIN state",
        risk_id: "risk:rootfs_isolation_exposure",
        risk_label: "Container rootfs isolation exposure",
        remediation: "Deny mount/VFS syscalls and block unprivileged CLONE_NEWUSER (including clone3 -> ENOSYS).",
        primary: USERNS_LEGS,
        secondary: MOUNT_VFS_LEGS,
    },
    ChainSpec {
        rule_id: "SEG002",
        title: "Race-Amplified Kernel Surface Exposure",
        state_id: "state:race_window_control",
        state_label: "User-controlled page-fault race window",
        risk_id: "risk:kernel_attack_surface_exposure",
        risk_label: "Kernel attack surface exposure",
        remediation: "Deny userfaultfd alongside privileged kernel interfaces (bpf, io_uring, mount, userns, perf_event_open).",
        primary: &[LegSpec {
            syscall: "userfaultfd",
            pred: LegPredicate::Any,
        }],
        secondary: &[
            LegSpec { syscall: "bpf", pred: LegPredicate::Any },
            LegSpec { syscall: "io_uring_setup", pred: LegPredicate::Any },
            LegSpec { syscall: "io_uring_enter", pred: LegPredicate::Any },
            LegSpec { syscall: "io_uring_register", pred: LegPredicate::Any },
            LegSpec { syscall: "unshare", pred: LegPredicate::CloneNewUser },
            LegSpec { syscall: "clone", pred: LegPredicate::CloneNewUser },
            LegSpec { syscall: "clone3", pred: LegPredicate::Any },
            LegSpec { syscall: "mount", pred: LegPredicate::Any },
            LegSpec { syscall: "pivot_root", pred: LegPredicate::Any },
            LegSpec { syscall: "fsopen", pred: LegPredicate::Any },
            LegSpec { syscall: "fsmount", pred: LegPredicate::Any },
            LegSpec { syscall: "move_mount", pred: LegPredicate::Any },
            LegSpec { syscall: "open_tree", pred: LegPredicate::Any },
            LegSpec { syscall: "fsconfig", pred: LegPredicate::Any },
            LegSpec { syscall: "fspick", pred: LegPredicate::Any },
            LegSpec { syscall: "mount_setattr", pred: LegPredicate::Any },
            LegSpec { syscall: "setns", pred: LegPredicate::Any },
            LegSpec { syscall: "perf_event_open", pred: LegPredicate::Any },
        ],
    },
    ChainSpec {
        rule_id: "SEG003",
        title: "Async Ring Seccomp-Bypass Exposure",
        state_id: "state:async_sqe_surface",
        state_label: "Mapped io_uring async SQE ring surface",
        risk_id: "risk:seccomp_filter_bypass_exposure",
        risk_label: "Seccomp filter bypass exposure",
        remediation: "Deny io_uring_setup, io_uring_enter, and io_uring_register.",
        primary: &[LegSpec {
            syscall: "io_uring_setup",
            pred: LegPredicate::Any,
        }],
        secondary: &[
            LegSpec { syscall: "io_uring_enter", pred: LegPredicate::Any },
            LegSpec { syscall: "io_uring_register", pred: LegPredicate::Any },
            LegSpec { syscall: "mmap", pred: LegPredicate::Any },
        ],
    },
    ChainSpec {
        rule_id: "SEG004",
        title: "Raw Inode Handle VFS Traversal Exposure",
        state_id: "state:vfs_inode_handle_surface",
        state_label: "Raw VFS inode handle traversal surface",
        risk_id: "risk:rootfs_isolation_exposure",
        risk_label: "Container rootfs isolation exposure",
        remediation: "Deny open_by_handle_at so raw inode handles cannot traverse outside the container rootfs.",
        primary: &[LegSpec {
            syscall: "open_by_handle_at",
            pred: LegPredicate::Any,
        }],
        secondary: &[
            LegSpec { syscall: "name_to_handle_at", pred: LegPredicate::Any },
            LegSpec { syscall: "openat", pred: LegPredicate::Any },
            LegSpec { syscall: "read", pred: LegPredicate::Any },
            LegSpec { syscall: "mount", pred: LegPredicate::Any },
            LegSpec { syscall: "unshare", pred: LegPredicate::Any },
        ],
    },
    ChainSpec {
        rule_id: "SEG005",
        title: "Cross-Process Tracer / Injection Exposure",
        state_id: "state:cross_process_control",
        state_label: "Cross-process memory/execution control surface",
        risk_id: "risk:cross_process_memory_exposure",
        risk_label: "Cross-process memory injection exposure",
        remediation: "Deny ptrace and process_vm_writev and enforce W^X on mmap/mprotect.",
        primary: &[
            LegSpec { syscall: "ptrace", pred: LegPredicate::Any },
            LegSpec { syscall: "process_vm_writev", pred: LegPredicate::Any },
        ],
        secondary: &[
            LegSpec { syscall: "clone", pred: LegPredicate::Any },
            LegSpec { syscall: "clone3", pred: LegPredicate::Any },
            LegSpec { syscall: "fork", pred: LegPredicate::Any },
            LegSpec { syscall: "vfork", pred: LegPredicate::Any },
            LegSpec { syscall: "mmap", pred: LegPredicate::WxProt },
            LegSpec { syscall: "mprotect", pred: LegPredicate::WxProt },
        ],
    },
    ChainSpec {
        rule_id: "SEG006",
        title: "Kernel eBPF / Side-Channel Co-Reachability Exposure",
        state_id: "state:kernel_code_surface",
        state_label: "Kernel eBPF program and side-channel surface",
        risk_id: "risk:kernel_attack_surface_exposure",
        risk_label: "Kernel attack surface exposure",
        remediation: "Deny bpf and perf_event_open and enforce W^X + userns restrictions.",
        primary: &[LegSpec {
            syscall: "bpf",
            pred: LegPredicate::Any,
        }],
        secondary: &[
            LegSpec { syscall: "unshare", pred: LegPredicate::CloneNewUser },
            LegSpec { syscall: "clone", pred: LegPredicate::CloneNewUser },
            LegSpec { syscall: "clone3", pred: LegPredicate::Any },
            LegSpec { syscall: "perf_event_open", pred: LegPredicate::Any },
            LegSpec { syscall: "userfaultfd", pred: LegPredicate::Any },
            LegSpec { syscall: "mmap", pred: LegPredicate::WxProt },
        ],
    },
];

struct MatchedLeg {
    node_id: String,
    label: String,
    syscall: String,
    line: Option<usize>,
    witness_args: Option<[u64; 6]>,
    possibly_overapprox: bool,
}

/// Evaluates all 6 composite container escape-graph rules (`SEG001`–`SEG006`) over the
/// complete per-syscall reachability map and returns both the [`EscapeGraph`] and the
/// generated [`AuditFinding`] entries.
pub(super) fn build_escape_graph(
    policy: &PolicyAst,
    expanded_rules: &[PolicyRule],
    allowed_by_nr: &BTreeMap<u32, (ArgSet, Option<usize>)>,
    budget_exhausted: bool,
) -> (EscapeGraph, Vec<AuditFinding>) {
    let mut nodes_by_id: BTreeMap<String, EscapeNode> = BTreeMap::new();
    let mut edges: Vec<EscapeEdge> = Vec::new();
    let mut seen_edges: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut chains: Vec<EscapeChain> = Vec::new();
    let mut findings: Vec<AuditFinding> = Vec::new();

    for spec in CHAIN_SPECS {
        let primary_hits = eval_legs(
            policy,
            expanded_rules,
            allowed_by_nr,
            spec.primary,
            budget_exhausted,
        );
        if primary_hits.is_empty() {
            continue;
        }
        let secondary_hits = eval_legs(
            policy,
            expanded_rules,
            allowed_by_nr,
            spec.secondary,
            budget_exhausted,
        );
        if secondary_hits.is_empty() {
            continue;
        }

        let any_overapprox = primary_hits.iter().any(|m| m.possibly_overapprox)
            || secondary_hits.iter().any(|m| m.possibly_overapprox);

        let mut chain_node_ids: Vec<String> = Vec::new();
        let mut primary_names: Vec<String> = Vec::new();
        let mut secondary_names: Vec<String> = Vec::new();

        for hit in &primary_hits {
            insert_primitive_node(&mut nodes_by_id, hit);
            if !chain_node_ids.contains(&hit.node_id) {
                chain_node_ids.push(hit.node_id.clone());
            }
            if !primary_names.contains(&hit.syscall) {
                primary_names.push(hit.syscall.clone());
            }
            push_edge(
                &mut edges,
                &mut seen_edges,
                &hit.node_id,
                spec.state_id,
                "enables",
                spec.rule_id,
            );
        }

        for hit in &secondary_hits {
            insert_primitive_node(&mut nodes_by_id, hit);
            if !chain_node_ids.contains(&hit.node_id) {
                chain_node_ids.push(hit.node_id.clone());
            }
            if !secondary_names.contains(&hit.syscall) {
                secondary_names.push(hit.syscall.clone());
            }
            push_edge(
                &mut edges,
                &mut seen_edges,
                &hit.node_id,
                spec.state_id,
                "amplifies",
                spec.rule_id,
            );
        }

        nodes_by_id
            .entry(spec.state_id.to_string())
            .and_modify(|n| n.possibly_overapprox |= any_overapprox)
            .or_insert_with(|| EscapeNode {
                id: spec.state_id.to_string(),
                kind: EscapeNodeKind::CapabilityState,
                label: spec.state_label.to_string(),
                syscall: None,
                line: None,
                witness_args: None,
                possibly_overapprox: any_overapprox,
            });
        chain_node_ids.push(spec.state_id.to_string());

        nodes_by_id
            .entry(spec.risk_id.to_string())
            .and_modify(|n| n.possibly_overapprox |= any_overapprox)
            .or_insert_with(|| EscapeNode {
                id: spec.risk_id.to_string(),
                kind: EscapeNodeKind::RiskExposure,
                label: spec.risk_label.to_string(),
                syscall: None,
                line: None,
                witness_args: None,
                possibly_overapprox: any_overapprox,
            });
        chain_node_ids.push(spec.risk_id.to_string());

        push_edge(
            &mut edges,
            &mut seen_edges,
            spec.state_id,
            spec.risk_id,
            "exposes",
            spec.rule_id,
        );

        let first_primary = &primary_hits[0];
        let approx_note = if any_overapprox {
            " (sound over-approximation under budget/cube truncation)"
        } else {
            ""
        };
        let message = format!(
            "{}: co-reachable primitives [{}] + [{}] -> {} -> {}{approx_note}",
            spec.title,
            primary_names.join(", "),
            secondary_names.join(", "),
            spec.state_id,
            spec.risk_id
        );

        chains.push(EscapeChain {
            rule_id: spec.rule_id.to_string(),
            title: spec.title.to_string(),
            severity: AuditSeverity::Critical,
            primary_syscalls: primary_names,
            secondary_syscalls: secondary_names,
            node_ids: chain_node_ids.clone(),
            possibly_overapprox: any_overapprox,
        });

        findings.push(AuditFinding {
            rule_id: spec.rule_id.to_string(),
            severity: AuditSeverity::Critical,
            syscall: Some(first_primary.syscall.clone()),
            line: first_primary.line,
            message,
            remediation: spec.remediation.to_string(),
            witness_args: first_primary.witness_args,
            chain_path: chain_node_ids,
        });
    }

    let graph = EscapeGraph {
        nodes: nodes_by_id.into_values().collect(),
        edges,
        chains,
    };
    (graph, findings)
}

fn eval_legs(
    policy: &PolicyAst,
    expanded_rules: &[PolicyRule],
    allowed_by_nr: &BTreeMap<u32, (ArgSet, Option<usize>)>,
    legs: &[LegSpec],
    budget_exhausted: bool,
) -> Vec<MatchedLeg> {
    let mut hits = Vec::new();
    for leg in legs {
        let Some(nr) = syscall_number(policy.arch, leg.syscall) else {
            continue;
        };
        let Some((reachable, line)) = allowed_by_nr.get(&nr) else {
            continue;
        };
        if reachable.is_empty() {
            continue;
        }
        let overapprox = budget_exhausted || reachable.truncated;
        let (matched, raw_witness, suffix) = match leg.pred {
            LegPredicate::Any => (true, reachable.sample_witness(), ""),
            LegPredicate::CloneNewUser => (
                overapprox || reachable.allows_masked(0, CLONE_NEWUSER, CLONE_NEWUSER),
                reachable.witness_for_masked(0, CLONE_NEWUSER, CLONE_NEWUSER),
                "(CLONE_NEWUSER)",
            ),
            LegPredicate::WxProt => (
                overapprox
                    || reachable.allows_masked(2, PROT_WRITE | PROT_EXEC, PROT_WRITE | PROT_EXEC),
                reachable.witness_for_masked(2, PROT_WRITE | PROT_EXEC, PROT_WRITE | PROT_EXEC),
                "(W^X)",
            ),
        };
        if !matched {
            continue;
        }
        // Only emit witness_args if verified against exact policy semantics!
        let verified_witness = verify_witness_expanded(
            policy.arch,
            policy.default_action,
            expanded_rules,
            nr,
            raw_witness,
        );
        let node_id = if suffix.is_empty() {
            format!("prim:{}", leg.syscall)
        } else {
            format!("prim:{}{suffix}", leg.syscall)
        };
        let label = if suffix.is_empty() {
            format!("syscall {}", leg.syscall)
        } else {
            format!("syscall {}{suffix}", leg.syscall)
        };
        hits.push(MatchedLeg {
            node_id,
            label,
            syscall: leg.syscall.to_string(),
            line: *line,
            witness_args: verified_witness,
            possibly_overapprox: overapprox,
        });
    }
    hits
}

fn insert_primitive_node(nodes_by_id: &mut BTreeMap<String, EscapeNode>, hit: &MatchedLeg) {
    nodes_by_id
        .entry(hit.node_id.clone())
        .and_modify(|n| {
            n.possibly_overapprox |= hit.possibly_overapprox;
            if n.witness_args.is_none() {
                n.witness_args = hit.witness_args;
            }
            if n.line.is_none() {
                n.line = hit.line;
            }
        })
        .or_insert_with(|| EscapeNode {
            id: hit.node_id.clone(),
            kind: EscapeNodeKind::SyscallPrimitive,
            label: hit.label.clone(),
            syscall: Some(hit.syscall.clone()),
            line: hit.line,
            witness_args: hit.witness_args,
            possibly_overapprox: hit.possibly_overapprox,
        });
}

fn push_edge(
    edges: &mut Vec<EscapeEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
    source: &str,
    target: &str,
    label: &str,
    rule_id: &str,
) {
    let key = (source.to_string(), target.to_string(), rule_id.to_string());
    if seen.insert(key) {
        let idx = edges.len() + 1;
        edges.push(EscapeEdge {
            id: format!("e{idx}:{rule_id}"),
            source: source.to_string(),
            target: target.to_string(),
            label: label.to_string(),
            rule_id: rule_id.to_string(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::rules::{DANGEROUS_SYSCALLS, ESCAPE_GRAPH_AUX_SYSCALLS};

    #[test]
    fn every_escape_graph_leg_syscall_is_covered_by_default_allow_residual_union() {
        let covered: BTreeSet<&str> = DANGEROUS_SYSCALLS
            .iter()
            .chain(ESCAPE_GRAPH_AUX_SYSCALLS.iter())
            .copied()
            .collect();
        for spec in CHAIN_SPECS {
            for leg in spec.primary.iter().chain(spec.secondary.iter()) {
                assert!(
                    covered.contains(leg.syscall),
                    "escape graph rule {} references syscall '{}' missing from DANGEROUS_SYSCALLS U ESCAPE_GRAPH_AUX_SYSCALLS",
                    spec.rule_id,
                    leg.syscall
                );
            }
        }
    }
}

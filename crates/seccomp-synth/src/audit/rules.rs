//! Exact reachability (`SSA001`–`SSA002`), 13 kernel-escape rules (`SSA003`–`SSA015`),
//! fail-closed work-budget guard (`SSA016`), and container escape-graph co-reachability
//! correlation (`SEG001`–`SEG006`).

use std::collections::BTreeMap;

use crate::arch::{syscall_name, syscall_number, Arch};
use crate::dsl::{PolicyAst, PolicyRule, RuleOrigin, SeccompAction};

use super::domain::{ArgSet, MAX_AUDIT_CUBE_OPS};
use super::expr::expr_to_argset_budgeted;
use super::graph::{build_escape_graph, EscapeGraph};
use super::{AuditFinding, AuditSeverity, AuditStats};

/// Canonical list of all 16 static audit rule identifiers (`SSA001`–`SSA016`).
pub(super) const AUDIT_RULE_IDS: [&str; 16] = [
    "SSA001", "SSA002", "SSA003", "SSA004", "SSA005", "SSA006", "SSA007", "SSA008", "SSA009",
    "SSA010", "SSA011", "SSA012", "SSA013", "SSA014", "SSA015", "SSA016",
];

pub(super) const CLONE_NEWUSER: u64 = 0x1000_0000;
const TIOCSTI: u64 = 0x5412;
const TIOCLINUX: u64 = 0x541c;
pub(super) const PROT_WRITE: u64 = 0x2;
pub(super) const PROT_EXEC: u64 = 0x4;

/// Runs all 16 static audit rules (`SSA001`–`SSA016`) and the 6 composite escape-graph rules
/// (`SEG001`–`SEG006`) over expanded policy rules.
pub(super) fn evaluate_rules(
    policy: &PolicyAst,
    rules: &[PolicyRule],
) -> (Vec<AuditFinding>, EscapeGraph, AuditStats) {
    let mut findings = Vec::new();
    let mut prior_by_nr: BTreeMap<u32, Vec<(SeccompAction, ArgSet)>> = BTreeMap::new();
    let mut allowed_by_nr: BTreeMap<u32, (ArgSet, Option<usize>)> = BTreeMap::new();
    let mut budget = MAX_AUDIT_CUBE_OPS;
    let mut budget_exhausted = false;

    for rule in rules {
        let dom = match &rule.predicate {
            None => ArgSet::top(),
            Some(_) if budget_exhausted => ArgSet::top_truncated(),
            Some(expr) => match expr_to_argset_budgeted(expr, &mut budget) {
                Some(d) => d,
                None => {
                    budget_exhausted = true;
                    ArgSet::top_truncated()
                }
            },
        };
        let line = rule_line(&rule.origin);
        let prior = prior_by_nr.entry(rule.syscall).or_default();

        if dom.is_empty() {
            findings.push(AuditFinding::new(
                "SSA001",
                AuditSeverity::Warning,
                Some(rule.syscall_name.clone()),
                line,
                format!(
                    "dead rule for '{}': predicate is unsatisfiable over 64-bit registers",
                    rule.syscall_name
                ),
                "Remove or correct the contradictory argument predicate.",
            ));
            continue;
        }

        let mut remaining = dom.clone();
        let mut bad_shadow = false;
        let mut prior_truncated = false;
        if budget_exhausted {
            prior_truncated = true;
            remaining.truncated = true;
        } else {
            for (prev_action, prev_dom) in prior.iter() {
                match remaining.intersects_budgeted(prev_dom, &mut budget) {
                    Some(true) => {
                        if prev_action.permits_execution() || *prev_action == rule.action {
                            bad_shadow = true;
                        }
                    }
                    Some(false) => {}
                    None => {
                        budget_exhausted = true;
                        prior_truncated = true;
                        remaining = dom.clone();
                        remaining.truncated = true;
                        break;
                    }
                }
                if prev_dom.truncated {
                    prior_truncated = true;
                    remaining.truncated = true;
                } else {
                    match remaining.subtract_budgeted(prev_dom, &mut budget) {
                        Some(next) => remaining = next,
                        None => {
                            budget_exhausted = true;
                            prior_truncated = true;
                            remaining = dom.clone();
                            remaining.truncated = true;
                            break;
                        }
                    }
                }
                if remaining.is_empty() {
                    break;
                }
            }
        }

        if remaining.is_empty() && !prior_truncated {
            findings.push(AuditFinding::new(
                "SSA001",
                AuditSeverity::Warning,
                Some(rule.syscall_name.clone()),
                line,
                format!(
                    "dead/unreachable rule for '{}': completely shadowed by earlier rules",
                    rule.syscall_name
                ),
                "Move narrower rules above broader rules or delete the dead rule.",
            ));
        } else if bad_shadow {
            findings.push(AuditFinding::new(
                "SSA002",
                AuditSeverity::Warning,
                Some(rule.syscall_name.clone()),
                line,
                format!(
                    "partially shadowed rule for '{}': earlier rule intercepts part of its argument space",
                    rule.syscall_name
                ),
                "Reorder narrower rules ahead of overlapping allow rules.",
            ));
        }

        if !remaining.is_empty() && rule.action.permits_execution() {
            let entry = allowed_by_nr
                .entry(rule.syscall)
                .or_insert_with(|| (ArgSet::empty(), line));
            if budget_exhausted {
                entry.0 = ArgSet::top_truncated();
            } else {
                match entry.0.clone().union_budgeted(remaining, &mut budget) {
                    Some(merged) => entry.0 = merged,
                    None => {
                        budget_exhausted = true;
                        entry.0 = ArgSet::top_truncated();
                    }
                }
            }
            if entry.1.is_none() {
                entry.1 = line;
            }
        }
        prior.push((rule.action, dom));
    }

    // If default_action permits execution, compute uncovered residual for EVERY syscall in
    // DANGEROUS_SYSCALLS U ESCAPE_GRAPH_AUX_SYSCALLS so neither SSA* nor SEG* has false negatives.
    if policy.default_action.permits_execution() {
        for &name in DANGEROUS_SYSCALLS
            .iter()
            .chain(ESCAPE_GRAPH_AUX_SYSCALLS.iter())
        {
            if let Some(nr) = syscall_number(policy.arch, name) {
                let mut residual = ArgSet::top();
                if let Some(prior) = prior_by_nr.get(&nr) {
                    for (_, pdom) in prior {
                        if budget_exhausted || pdom.truncated {
                            residual.truncated = true;
                            break;
                        }
                        match residual.subtract_budgeted(pdom, &mut budget) {
                            Some(next) => residual = next,
                            None => {
                                budget_exhausted = true;
                                residual = ArgSet::top();
                                residual.truncated = true;
                                break;
                            }
                        }
                    }
                }
                if !residual.is_empty() {
                    let entry = allowed_by_nr
                        .entry(nr)
                        .or_insert_with(|| (ArgSet::empty(), None));
                    entry.0 = entry.0.clone().union(residual);
                }
            }
        }
    }

    if budget_exhausted {
        findings.push(AuditFinding::new(
            "SSA016",
            AuditSeverity::High,
            None,
            None,
            format!(
                "static audit exceeded work budget ({MAX_AUDIT_CUBE_OPS} cube ops); fell back to sound over-approximation"
            ),
            "Simplify overlapping high-disjunction rules on the same syscall.",
        ));
    }

    for (&nr, (reachable, line)) in &allowed_by_nr {
        if reachable.is_empty() {
            continue;
        }
        let Some(name) = syscall_name(policy.arch, nr) else {
            continue;
        };
        check_dangerous_syscall(policy, rules, nr, name, reachable, *line, &mut findings);
    }

    let (escape_graph, seg_findings) =
        build_escape_graph(policy, rules, &allowed_by_nr, budget_exhausted);
    findings.extend(seg_findings);

    let stats = AuditStats {
        cube_ops: MAX_AUDIT_CUBE_OPS - budget,
        budget_exhausted,
    };
    (findings, escape_graph, stats)
}

/// Core 32 high-risk syscalls checked for `SSA003`–`SSA015` and escape-graph primaries/secondaries.
pub(super) const DANGEROUS_SYSCALLS: &[&str] = &[
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "bpf",
    "perf_event_open",
    "ptrace",
    "process_vm_writev",
    "mount",
    "pivot_root",
    "fsopen",
    "fsmount",
    "move_mount",
    "open_tree",
    "fsconfig",
    "fspick",
    "mount_setattr",
    "setns",
    "userfaultfd",
    "open_by_handle_at",
    "kexec_load",
    "kexec_file_load",
    "init_module",
    "finit_module",
    "delete_module",
    "clone",
    "clone3",
    "unshare",
    "ioctl",
    "mmap",
    "mprotect",
    "pkey_mprotect",
    "prctl",
];

/// Auxiliary syscalls participating in secondary escape-graph legs (`SEG004`, `SEG005`) whose
/// default-action residuals must be computed when `default_action` permits execution.
pub(super) const ESCAPE_GRAPH_AUX_SYSCALLS: &[&str] =
    &["name_to_handle_at", "openat", "read", "fork", "vfork"];

/// Verifies a candidate 6-register witness tuple directly against the expanded first-match-wins
/// policy semantics (equivalent to `reference_spec_eval`), returning `Some(args)` ONLY if the
/// resolved action permits execution (`Allow` or `Log`).
pub(super) fn verify_witness_expanded(
    arch: Arch,
    default_action: SeccompAction,
    expanded_rules: &[PolicyRule],
    nr: u32,
    candidate: Option<[u64; 6]>,
) -> Option<[u64; 6]> {
    let args = candidate?;
    if arch.has_x32_abi() && nr >= crate::arch::X32_SYSCALL_BIT {
        return None;
    }
    let resolved = expanded_rules
        .iter()
        .find(|r| r.syscall == nr && r.predicate.as_ref().is_none_or(|p| p.eval(&args)))
        .map_or(default_action, |r| r.action);
    resolved.permits_execution().then_some(args)
}

fn check_dangerous_syscall(
    policy: &PolicyAst,
    expanded_rules: &[PolicyRule],
    nr: u32,
    name: &str,
    reachable: &ArgSet,
    line: Option<usize>,
    out: &mut Vec<AuditFinding>,
) {
    let mut push =
        |id: &str, sev: AuditSeverity, msg: String, rem: &str, cand_witness: Option<[u64; 6]>| {
            let witness_args = verify_witness_expanded(
                policy.arch,
                policy.default_action,
                expanded_rules,
                nr,
                cand_witness,
            );
            out.push(AuditFinding {
                rule_id: id.into(),
                severity: sev,
                syscall: Some(name.into()),
                line,
                message: msg,
                remediation: rem.into(),
                witness_args,
                chain_path: Vec::new(),
            });
        };

    match name {
        "io_uring_setup" | "io_uring_enter" | "io_uring_register" => push(
            "SSA003",
            AuditSeverity::Critical,
            format!("unfiltered '{name}' bypasses seccomp syscall filtering via async SQE rings"),
            "Deny all io_uring_* syscalls.",
            reachable.sample_witness(),
        ),
        "bpf" | "perf_event_open" => push(
            "SSA004",
            AuditSeverity::Critical,
            format!("allowing '{name}' exposes kernel eBPF/perf tracing and side-channel surface"),
            "Remove 'bpf' and 'perf_event_open' from the policy.",
            reachable.sample_witness(),
        ),
        "ptrace" | "process_vm_writev" => push(
            "SSA005",
            AuditSeverity::Critical,
            format!("allowing '{name}' permits cross-process memory injection and seccomp bypass"),
            "Deny 'ptrace' and 'process_vm_writev'.",
            reachable.sample_witness(),
        ),
        "mount" | "pivot_root" | "fsopen" | "fsmount" | "move_mount" | "open_tree" | "fsconfig"
        | "fspick" | "mount_setattr" | "setns" => push(
            "SSA006",
            AuditSeverity::Critical,
            format!("allowing '{name}' enables filesystem or namespace manipulation/escape"),
            "Deny mount, pivot_root, and setns syscalls.",
            reachable.sample_witness(),
        ),
        "userfaultfd" => push(
            "SSA007",
            AuditSeverity::High,
            "allowing 'userfaultfd' provides a kernel page-fault race-window amplification primitive".into(),
            "Deny 'userfaultfd'.",
            reachable.sample_witness(),
        ),
        "open_by_handle_at" => push(
            "SSA008",
            AuditSeverity::Critical,
            "allowing 'open_by_handle_at' enables container rootfs escape via raw inode handles".into(),
            "Deny 'open_by_handle_at'.",
            reachable.sample_witness(),
        ),
        "kexec_load" | "kexec_file_load" => push(
            "SSA009",
            AuditSeverity::Critical,
            format!("allowing '{name}' permits loading an arbitrary kernel image"),
            "Deny kexec syscalls.",
            reachable.sample_witness(),
        ),
        "init_module" | "finit_module" | "delete_module" => push(
            "SSA010",
            AuditSeverity::Critical,
            format!("allowing '{name}' permits kernel module loading/unloading"),
            "Deny kernel module syscalls.",
            reachable.sample_witness(),
        ),
        "clone3" => push(
            "SSA011",
            AuditSeverity::Critical,
            "allowing 'clone3' bypasses CLONE_NEWUSER checks because arg0 is a user-space struct pointer".into(),
            "Emit `errno(ENOSYS) syscall clone3` so glibc falls back to `clone(2)` with inspectable flags.",
            reachable.sample_witness(),
        ),
        "clone" if reachable.allows_masked(0, CLONE_NEWUSER, CLONE_NEWUSER) => push(
            "SSA011",
            AuditSeverity::Critical,
            "allowing 'clone' without clearing CLONE_NEWUSER permits unprivileged user namespace escape".into(),
            "Restrict `clone` with `where (arg0 & CLONE_NEWUSER) == 0` and return ENOSYS for `clone3`.",
            reachable.witness_for_masked(0, CLONE_NEWUSER, CLONE_NEWUSER),
        ),
        "unshare" if reachable.allows_masked(0, CLONE_NEWUSER, CLONE_NEWUSER) => push(
            "SSA012",
            AuditSeverity::Critical,
            "allowing 'unshare' with CLONE_NEWUSER permits unprivileged user namespace creation".into(),
            "Deny `unshare` or constrain `where (arg0 & CLONE_NEWUSER) == 0`.",
            reachable.witness_for_masked(0, CLONE_NEWUSER, CLONE_NEWUSER),
        ),
        "ioctl"
            if reachable.allows_masked(1, 0xffff_ffff, TIOCSTI)
                || reachable.allows_masked(1, 0xffff_ffff, TIOCLINUX) =>
        {
            let witness = reachable
                .witness_for_masked(1, 0xffff_ffff, TIOCSTI)
                .or_else(|| reachable.witness_for_masked(1, 0xffff_ffff, TIOCLINUX));
            push(
                "SSA013",
                AuditSeverity::High,
                "allowing 'ioctl' permits TIOCSTI (0x5412) or TIOCLINUX (0x541c), including 32-bit kernel truncation".into(),
                "Replace with an explicit `arg1 == ...` allowlist (e.g. TCGETS, TIOCGWINSZ, FIONBIO).",
                witness,
            )
        }
        "mmap" | "mprotect" | "pkey_mprotect"
            if reachable.allows_masked(2, PROT_WRITE | PROT_EXEC, PROT_WRITE | PROT_EXEC) =>
        {
            push(
                "SSA014",
                AuditSeverity::High,
                format!("allowing '{name}' violates W^X by permitting simultaneous PROT_WRITE | PROT_EXEC"),
                "Enforce W^X: `where (arg2 & PROT_WRITE) == 0 || (arg2 & PROT_EXEC) == 0`.",
                reachable.witness_for_masked(2, PROT_WRITE | PROT_EXEC, PROT_WRITE | PROT_EXEC),
            )
        }
        "prctl" if reachable.truncated || !reachable.is_exact_allowlist(0) => push(
            "SSA015",
            AuditSeverity::High,
            "allowing 'prctl' without an explicit concrete `arg0` option allowlist".into(),
            "Allowlist only required options (e.g. `where arg0 == PR_SET_NAME || arg0 == PR_SET_NO_NEW_PRIVS`).",
            reachable.sample_witness(),
        ),
        _ => {}
    }
}

const fn rule_line(origin: &RuleOrigin) -> Option<usize> {
    match origin {
        RuleOrigin::User { line } => Some(*line),
        RuleOrigin::Capability(_) => None,
    }
}

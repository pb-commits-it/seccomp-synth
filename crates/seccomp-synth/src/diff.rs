//! Exact 64-bit semantic policy diff and privilege-escalation regression gate.
//!
//! Independently partitions each syscall's 64-bit register space `[u64; 6]` directly from raw
//! expanded rules (without depending on canonical IR normalization) under a shared deterministic
//! cube-operation budget ([`MAX_DIFF_CUBE_OPS`]), classifies every action transition across the
//! Linux seccomp permissiveness lattice, self-verifies concrete 64-bit witnesses, computes
//! static audit + escape-graph finding deltas, and fails closed (`soundness_degraded = true`) on
//! any budget exhaustion or witness verification mismatch.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use thiserror::Error;

use crate::arch::{all_syscalls, syscall_name, syscall_number, Arch, X32_SYSCALL_BIT};
use crate::audit::domain::ArgSet;
use crate::audit::expr::expr_to_argset_budgeted;
use crate::audit::sarif::fnv1a_64_hex;
use crate::audit::{audit_policy, AuditFinding, AuditSeverity};
use crate::dsl::{DslError, PolicyAst, PolicyRule, SeccompAction};

/// Global cap on cube-pair operations per [`diff_policies`] call (prevents quadratic CPU DoS).
pub const MAX_DIFF_CUBE_OPS: usize = 1_000_000;

/// Dangerous syscalls prioritized when selecting a representative syscall for a `default_action`
/// transition.
const PRIORITY_DEFAULT_SYSCALLS: &[&str] = &[
    "ptrace",
    "bpf",
    "io_uring_setup",
    "mount",
    "userfaultfd",
    "open_by_handle_at",
    "kexec_load",
    "init_module",
    "clone3",
    "unshare",
    "setns",
    "pivot_root",
    "perf_event_open",
    "process_vm_writev",
];

/// Configuration options for [`diff_policies`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiffOptions {
    /// Shared cube-operation budget across both policies and pairwise intersections
    /// (defaults to [`MAX_DIFF_CUBE_OPS`]).
    pub max_cube_ops: usize,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            max_cube_ops: MAX_DIFF_CUBE_OPS,
        }
    }
}

/// Errors returned while diffing two policies.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DiffError {
    /// Capability expansion failed on `base` or `head`.
    #[error(transparent)]
    Dsl(#[from] DslError),
    /// `base` and `head` target different Linux architectures.
    #[error("cannot diff policies with mismatched architectures: base is {base}, head is {head}")]
    ArchMismatch {
        /// Base policy architecture.
        base: Arch,
        /// Head policy architecture.
        head: Arch,
    },
}

/// Security classification of a seccomp action transition `from -> to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Blocking action -> permissive action (`Allow` or `Log`): privilege escalation!
    ExecutionWidened,
    /// Enforcement weakened without crossing execution boundary (`Log -> Allow`, or
    /// `KillProcess -> KillThread -> Trap -> Errno`).
    EnforcementWeakened,
    /// Permissive -> blocking, or stricter blocking enforcement (`Errno -> KillProcess`,
    /// `Allow -> Log`).
    Tightened,
    /// Equivalent blocking tier with different errno (`Errno(EPERM) -> Errno(ENOSYS)`).
    ErrnoChanged,
}

/// Concrete semantic transition for a single syscall's overlapping register subset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionTransition {
    /// Action returned by `base` on the overlapping register subset.
    pub from: SeccompAction,
    /// Action returned by `head` on the overlapping register subset.
    pub to: SeccompAction,
    /// Permissiveness-lattice classification of `from -> to`.
    pub kind: ChangeKind,
    /// Self-verified concrete 64-bit register tuple `args[0..6]` demonstrating `from -> to`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_args: Option<[u64; 6]>,
    /// `true` if cube truncation or budget exhaustion degraded exactness for this transition.
    #[serde(default)]
    pub approximate: bool,
}

/// Per-syscall semantic diff entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyscallDiff {
    /// Linux syscall number.
    pub syscall: u32,
    /// Canonical syscall name (or `nr_<N>` for unnamed syscalls).
    pub syscall_name: String,
    /// Deterministic list of non-identical action transitions for this syscall.
    pub transitions: Vec<ActionTransition>,
}

/// Semantic change in `default_action` affecting all unmentioned syscalls.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultActionDiff {
    /// Base policy `default_action`.
    pub from: SeccompAction,
    /// Head policy `default_action`.
    pub to: SeccompAction,
    /// Permissiveness-lattice classification of `from -> to`.
    pub kind: ChangeKind,
    /// Representative unmentioned syscall name affected by this fallback change.
    pub representative_syscall: String,
    /// Representative unmentioned syscall number affected by this fallback change.
    pub representative_nr: u32,
}

/// Complete exact 64-bit semantic diff and audit-delta report between `base` and `head`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    /// Common target architecture.
    pub arch: Arch,
    /// Fallback `default_action` delta, if `base.default_action != head.default_action`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_action_change: Option<DefaultActionDiff>,
    /// Per-syscall semantic transition diffs (sorted by syscall number).
    #[serde(default)]
    pub syscall_diffs: Vec<SyscallDiff>,
    /// Static audit & escape-graph findings newly introduced in `head`.
    #[serde(default)]
    pub new_audit_findings: Vec<AuditFinding>,
    /// Static audit & escape-graph findings present in `base` that are resolved in `head`.
    #[serde(default)]
    pub resolved_audit_findings: Vec<AuditFinding>,
    /// Total cube-pair operations consumed against `DiffOptions::max_cube_ops`.
    pub cube_ops: usize,
    /// `true` if work budget was exhausted or a witness failed self-verification (fails closed!).
    pub soundness_degraded: bool,
}

impl DiffReport {
    /// Returns `true` if the privilege-escalation widening gate should fail:
    /// - `soundness_degraded` is `true` (fail closed!), OR
    /// - any `ExecutionWidened` syscall transition or `default_action` change exists, OR
    /// - `strict_actions` is `true` and any `EnforcementWeakened` transition/default change exists.
    pub fn has_widening(&self, strict_actions: bool) -> bool {
        if self.soundness_degraded {
            return true;
        }
        let matches_kind = |kind: ChangeKind| {
            kind == ChangeKind::ExecutionWidened
                || (strict_actions && kind == ChangeKind::EnforcementWeakened)
        };
        if self
            .default_action_change
            .as_ref()
            .is_some_and(|d| matches_kind(d.kind))
        {
            return true;
        }
        self.syscall_diffs
            .iter()
            .flat_map(|sd| sd.transitions.iter())
            .any(|t| matches_kind(t.kind))
    }

    /// Returns `true` if `head` introduced any new `High` or `Critical` static audit (`SSA*`)
    /// or container escape-graph (`SEG*`) finding.
    pub fn has_new_high_or_critical_findings(&self) -> bool {
        self.new_audit_findings
            .iter()
            .any(|f| f.severity >= AuditSeverity::High)
    }

    /// Formats the diff report as human-readable terminal text.
    pub fn to_text(&self) -> String {
        if self.default_action_change.is_none()
            && self.syscall_diffs.is_empty()
            && self.new_audit_findings.is_empty()
            && self.resolved_audit_findings.is_empty()
            && !self.soundness_degraded
        {
            return format!(
                "DIFF ({}): semantically equivalent (0 transitions, 0 new findings, {} cube ops).\n",
                self.arch, self.cube_ops
            );
        }

        let mut out = format!(
            "DIFF ({}, {} cube ops, soundness_degraded={}): {} syscall diff(s), +{} / -{} audit finding(s)\n",
            self.arch,
            self.cube_ops,
            self.soundness_degraded,
            self.syscall_diffs.len(),
            self.new_audit_findings.len(),
            self.resolved_audit_findings.len()
        );
        if self.soundness_degraded {
            out.push_str(
                "  [FAIL-CLOSED] SDIFF002: diff budget/truncation degraded exactness; widening gate fails closed\n",
            );
        }
        if let Some(ref dc) = self.default_action_change {
            out.push_str(&format!(
                "  [default_action] {:?}: {} -> {} (representative: {} nr={})\n",
                dc.kind, dc.from, dc.to, dc.representative_syscall, dc.representative_nr
            ));
        }
        for sd in &self.syscall_diffs {
            for tr in &sd.transitions {
                let approx = if tr.approximate { " [approx]" } else { "" };
                out.push_str(&format!(
                    "  [syscall {} ({})] {:?}: {} -> {}{approx}\n",
                    sd.syscall_name, sd.syscall, tr.kind, tr.from, tr.to
                ));
                if let Some(args) = tr.witness_args {
                    out.push_str(&format!(
                        "    witness: [{:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}]\n",
                        args[0], args[1], args[2], args[3], args[4], args[5]
                    ));
                }
            }
        }
        for f in &self.new_audit_findings {
            out.push_str(&format!(
                "  [+NEW {}] {}: {}\n",
                f.severity, f.rule_id, f.message
            ));
        }
        for f in &self.resolved_audit_findings {
            out.push_str(&format!(
                "  [-RESOLVED {}] {}: {}\n",
                f.severity, f.rule_id, f.message
            ));
        }
        out
    }

    /// Serializes the diff report as pretty-printed JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Serializes widening transitions, fail-closed `SDIFF002` degradation, and newly introduced
    /// `SSA*`/`SEG*` audit findings as a SARIF v2.1.0 document with deterministic host-free
    /// FNV-1a `partialFingerprints`.
    pub fn to_sarif_json(
        &self,
        base_uri: &str,
        head_uri: &str,
    ) -> Result<String, serde_json::Error> {
        let mut rule_index_by_id: BTreeMap<String, usize> = BTreeMap::new();
        let mut rule_defs: Vec<Value> = Vec::new();
        let mut results: Vec<Value> = Vec::new();

        let mut ensure_rule =
            |id: &str, title: &str, help: &str, level: &str, sec_sev: &str| -> usize {
                if let Some(&idx) = rule_index_by_id.get(id) {
                    return idx;
                }
                let idx = rule_defs.len();
                rule_index_by_id.insert(id.to_string(), idx);
                rule_defs.push(json!({
                    "id": id,
                    "shortDescription": { "text": title },
                    "help": { "text": help },
                    "defaultConfiguration": { "level": level },
                    "properties": {
                        "security-severity": sec_sev,
                        "tags": ["security", "seccomp", "policy-diff"]
                    }
                }));
                idx
            };

        if self.soundness_degraded {
            let ridx = ensure_rule(
                "SDIFF002",
                "Semantic policy diff exceeded exact cube budget (fail-closed)",
                "Simplify overlapping high-disjunction predicates so exact 64-bit diff completes within MAX_DIFF_CUBE_OPS.",
                "error",
                "7.5",
            );
            let fp = fnv1a_64_hex(&[self.arch.as_str(), "SDIFF002"]);
            results.push(json!({
                "ruleId": "SDIFF002",
                "ruleIndex": ridx,
                "level": "error",
                "message": {
                    "text": format!(
                        "Semantic policy diff degraded soundness ({} cube ops consumed); regression gate fails closed.",
                        self.cube_ops
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": head_uri },
                        "region": { "startLine": 1 }
                    }
                }],
                "partialFingerprints": { "seccompSynthDiff/v1": fp }
            }));
        }

        if let Some(ref dc) = self.default_action_change {
            if matches!(
                dc.kind,
                ChangeKind::ExecutionWidened | ChangeKind::EnforcementWeakened
            ) {
                let (level, sev) = if dc.kind == ChangeKind::ExecutionWidened {
                    ("error", "9.5")
                } else {
                    ("warning", "6.0")
                };
                let ridx = ensure_rule(
                    "SDIFF001",
                    "Seccomp policy widened relative to baseline",
                    "Tighten the head policy or explicitly review and accept the widened syscall surface.",
                    "error",
                    "9.0",
                );
                let from_s = dc.from.to_string();
                let to_s = dc.to.to_string();
                let fp = fnv1a_64_hex(&[
                    self.arch.as_str(),
                    "SDIFF001",
                    "default_action",
                    &from_s,
                    &to_s,
                ]);
                results.push(json!({
                    "ruleId": "SDIFF001",
                    "ruleIndex": ridx,
                    "level": level,
                    "message": {
                        "text": format!(
                            "default_action {:?}: {} -> {} (base={}, representative={} nr={})",
                            dc.kind, dc.from, dc.to, base_uri, dc.representative_syscall, dc.representative_nr
                        )
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": head_uri },
                            "region": { "startLine": 1 }
                        }
                    }],
                    "partialFingerprints": { "seccompSynthDiff/v1": fp },
                    "properties": { "security-severity": sev }
                }));
            }
        }

        for sd in &self.syscall_diffs {
            for tr in &sd.transitions {
                if !matches!(
                    tr.kind,
                    ChangeKind::ExecutionWidened | ChangeKind::EnforcementWeakened
                ) {
                    continue;
                }
                let level = if tr.kind == ChangeKind::ExecutionWidened {
                    "error"
                } else {
                    "warning"
                };
                let ridx = ensure_rule(
                    "SDIFF001",
                    "Seccomp policy widened relative to baseline",
                    "Tighten the head policy or explicitly review and accept the widened syscall surface.",
                    "error",
                    "9.0",
                );
                let from_s = tr.from.to_string();
                let to_s = tr.to.to_string();
                let fp = fnv1a_64_hex(&[
                    self.arch.as_str(),
                    "SDIFF001",
                    &sd.syscall_name,
                    &from_s,
                    &to_s,
                ]);
                let mut res_obj = Map::new();
                res_obj.insert("ruleId".into(), json!("SDIFF001"));
                res_obj.insert("ruleIndex".into(), json!(ridx));
                res_obj.insert("level".into(), json!(level));
                res_obj.insert(
                    "message".into(),
                    json!({
                        "text": format!(
                            "syscall '{}' (nr={}) {:?}: {} -> {} (compared against {})",
                            sd.syscall_name, sd.syscall, tr.kind, tr.from, tr.to, base_uri
                        )
                    }),
                );
                res_obj.insert(
                    "locations".into(),
                    json!([{
                        "physicalLocation": {
                            "artifactLocation": { "uri": head_uri },
                            "region": { "startLine": 1 }
                        }
                    }]),
                );
                res_obj.insert(
                    "partialFingerprints".into(),
                    json!({ "seccompSynthDiff/v1": fp }),
                );
                if let Some(args) = tr.witness_args {
                    let hex_args: Vec<String> = args.iter().map(|v| format!("{v:#x}")).collect();
                    res_obj.insert(
                        "properties".into(),
                        json!({ "witnessArgs": hex_args, "approximate": tr.approximate }),
                    );
                }
                results.push(Value::Object(res_obj));
            }
        }

        for f in &self.new_audit_findings {
            let level = match f.severity {
                AuditSeverity::Warning => "warning",
                AuditSeverity::High | AuditSeverity::Critical => "error",
            };
            let sev = match f.severity {
                AuditSeverity::Warning => "4.0",
                AuditSeverity::High => "7.5",
                AuditSeverity::Critical => "9.5",
            };
            let ridx = ensure_rule(&f.rule_id, &f.rule_id, &f.remediation, level, sev);
            let mut fp_parts: Vec<&str> = Vec::with_capacity(4 + f.chain_path.len());
            fp_parts.push(self.arch.as_str());
            fp_parts.push(&f.rule_id);
            fp_parts.push(f.syscall.as_deref().unwrap_or(""));
            for node in &f.chain_path {
                fp_parts.push(node.as_str());
            }
            let fp = fnv1a_64_hex(&fp_parts);
            let mut res_obj = Map::new();
            res_obj.insert("ruleId".into(), json!(f.rule_id));
            res_obj.insert("ruleIndex".into(), json!(ridx));
            res_obj.insert("level".into(), json!(level));
            res_obj.insert(
                "message".into(),
                json!({ "text": format!("New audit finding in head: {}", f.message) }),
            );
            res_obj.insert(
                "locations".into(),
                json!([{
                    "physicalLocation": {
                        "artifactLocation": { "uri": head_uri },
                        "region": { "startLine": f.line.unwrap_or(1) }
                    }
                }]),
            );
            res_obj.insert(
                "partialFingerprints".into(),
                json!({ "seccompSynthDiff/v1": fp }),
            );
            if let Some(args) = f.witness_args {
                let hex_args: Vec<String> = args.iter().map(|v| format!("{v:#x}")).collect();
                res_obj.insert("properties".into(), json!({ "witnessArgs": hex_args }));
            }
            results.push(Value::Object(res_obj));
        }

        let doc = json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "seccomp-synth",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://github.com/pb-commits-it/seccomp-synth",
                        "rules": rule_defs
                    }
                },
                "results": results
            }]
        });
        serde_json::to_string_pretty(&doc)
    }
}

/// Computes an exact, work-budgeted 64-bit semantic diff between `base` and `head` directly from
/// raw expanded rules (independent of `normalize_policy`), plus static audit & escape-graph
/// finding deltas.
pub fn diff_policies(
    base: &PolicyAst,
    head: &PolicyAst,
    options: DiffOptions,
) -> Result<DiffReport, DiffError> {
    if base.arch != head.arch {
        return Err(DiffError::ArchMismatch {
            base: base.arch,
            head: head.arch,
        });
    }
    let arch = base.arch;
    let base_expanded = base.expand_capabilities()?;
    let head_expanded = head.expand_capabilities()?;

    let mut base_by_nr: BTreeMap<u32, Vec<&PolicyRule>> = BTreeMap::new();
    let mut head_by_nr: BTreeMap<u32, Vec<&PolicyRule>> = BTreeMap::new();
    let mut all_nrs: BTreeSet<u32> = BTreeSet::new();

    for rule in &base_expanded {
        all_nrs.insert(rule.syscall);
        base_by_nr.entry(rule.syscall).or_default().push(rule);
    }
    for rule in &head_expanded {
        all_nrs.insert(rule.syscall);
        head_by_nr.entry(rule.syscall).or_default().push(rule);
    }

    let mut budget = options.max_cube_ops;
    let mut soundness_degraded = false;
    let mut syscall_diffs = Vec::new();

    for &nr in &all_nrs {
        let b_rules = base_by_nr.get(&nr).map_or(&[][..], Vec::as_slice);
        let h_rules = head_by_nr.get(&nr).map_or(&[][..], Vec::as_slice);

        let (base_part, base_deg) = build_partition(b_rules, base.default_action, &mut budget);
        let (head_part, head_deg) = build_partition(h_rules, head.default_action, &mut budget);
        if base_deg || head_deg {
            soundness_degraded = true;
        }

        let mut transitions = Vec::new();
        for (&a, base_set) in &base_part {
            for (&b, head_set) in &head_part {
                if a == b {
                    continue;
                }
                let kind = classify_transition(a, b);
                match base_set.intersect_budgeted(head_set, &mut budget) {
                    None => {
                        soundness_degraded = true;
                        transitions.push(ActionTransition {
                            from: a,
                            to: b,
                            kind,
                            witness_args: None,
                            approximate: true,
                        });
                    }
                    Some(inter) if !inter.is_empty() => {
                        let mut approximate = inter.truncated || base_deg || head_deg;
                        let candidate = inter.sample_witness();
                        let witness_args = match candidate {
                            Some(args) => {
                                let b_eval = eval_expanded_action(
                                    arch,
                                    base.default_action,
                                    b_rules,
                                    nr,
                                    &args,
                                );
                                let h_eval = eval_expanded_action(
                                    arch,
                                    head.default_action,
                                    h_rules,
                                    nr,
                                    &args,
                                );
                                if b_eval == a && h_eval == b {
                                    Some(args)
                                } else {
                                    // C6-b: witness self-verification failure MUST fail closed!
                                    approximate = true;
                                    soundness_degraded = true;
                                    None
                                }
                            }
                            None => {
                                approximate = true;
                                soundness_degraded = true;
                                None
                            }
                        };
                        transitions.push(ActionTransition {
                            from: a,
                            to: b,
                            kind,
                            witness_args,
                            approximate,
                        });
                    }
                    Some(_) => {}
                }
            }
        }

        if !transitions.is_empty() {
            let cname = syscall_name(arch, nr)
                .map(str::to_string)
                .unwrap_or_else(|| format!("nr_{nr}"));
            syscall_diffs.push(SyscallDiff {
                syscall: nr,
                syscall_name: cname,
                transitions,
            });
        }
    }

    let default_action_change = if base.default_action != head.default_action {
        let (rep_nr, rep_name) = pick_representative_unmentioned(arch, &all_nrs);
        Some(DefaultActionDiff {
            from: base.default_action,
            to: head.default_action,
            kind: classify_transition(base.default_action, head.default_action),
            representative_syscall: rep_name,
            representative_nr: rep_nr,
        })
    } else {
        None
    };

    let base_audit = audit_policy(base)?;
    let head_audit = audit_policy(head)?;
    let base_keys: BTreeSet<(String, Option<String>)> = base_audit
        .findings
        .iter()
        .map(|f| (f.rule_id.clone(), f.syscall.clone()))
        .collect();
    let head_keys: BTreeSet<(String, Option<String>)> = head_audit
        .findings
        .iter()
        .map(|f| (f.rule_id.clone(), f.syscall.clone()))
        .collect();

    let new_audit_findings: Vec<AuditFinding> = head_audit
        .findings
        .into_iter()
        .filter(|f| !base_keys.contains(&(f.rule_id.clone(), f.syscall.clone())))
        .collect();
    let resolved_audit_findings: Vec<AuditFinding> = base_audit
        .findings
        .into_iter()
        .filter(|f| !head_keys.contains(&(f.rule_id.clone(), f.syscall.clone())))
        .collect();

    Ok(DiffReport {
        arch,
        default_action_change,
        syscall_diffs,
        new_audit_findings,
        resolved_audit_findings,
        cube_ops: options.max_cube_ops.saturating_sub(budget),
        soundness_degraded,
    })
}

fn build_partition(
    rules: &[&PolicyRule],
    default_action: SeccompAction,
    budget: &mut usize,
) -> (BTreeMap<SeccompAction, ArgSet>, bool) {
    let mut parts: BTreeMap<SeccompAction, ArgSet> = BTreeMap::new();
    let mut degraded = false;

    let eff_len = rules
        .iter()
        .position(|r| r.predicate.is_none())
        .map_or(rules.len(), |idx| idx + 1);
    let eff = &rules[..eff_len];

    let mut remaining = ArgSet::top();
    for rule in eff {
        if *budget == 0 {
            degraded = true;
            merge_part_or_top(
                &mut parts,
                rule.action,
                ArgSet::top_truncated(),
                budget,
                &mut degraded,
            );
            continue;
        }
        let dom = match &rule.predicate {
            None => ArgSet::top(),
            Some(expr) => match expr_to_argset_budgeted(expr, budget) {
                Some(d) => {
                    if d.truncated {
                        degraded = true;
                    }
                    d
                }
                None => {
                    degraded = true;
                    ArgSet::top_truncated()
                }
            },
        };

        let hit = match remaining.intersect_budgeted(&dom, budget) {
            Some(h) => {
                if h.truncated {
                    degraded = true;
                }
                h
            }
            None => {
                degraded = true;
                ArgSet::top_truncated()
            }
        };

        if !hit.is_empty() {
            merge_part_or_top(&mut parts, rule.action, hit, budget, &mut degraded);
        }

        if dom.truncated {
            degraded = true;
            remaining.truncated = true;
        } else {
            match remaining.subtract_budgeted(&dom, budget) {
                Some(next) => {
                    if next.truncated {
                        degraded = true;
                    }
                    remaining = next;
                }
                None => {
                    degraded = true;
                    remaining.truncated = true;
                }
            }
        }

        if remaining.is_empty() && !remaining.truncated {
            break;
        }
    }

    if !remaining.is_empty() {
        merge_part_or_top(&mut parts, default_action, remaining, budget, &mut degraded);
    }

    (parts, degraded)
}

fn merge_part_or_top(
    parts: &mut BTreeMap<SeccompAction, ArgSet>,
    action: SeccompAction,
    addition: ArgSet,
    budget: &mut usize,
    degraded: &mut bool,
) {
    match parts.entry(action) {
        std::collections::btree_map::Entry::Vacant(v) => {
            if addition.truncated {
                *degraded = true;
            }
            v.insert(addition);
        }
        std::collections::btree_map::Entry::Occupied(mut o) => {
            match o.get().clone().union_budgeted(addition, budget) {
                Some(merged) => {
                    if merged.truncated {
                        *degraded = true;
                    }
                    *o.get_mut() = merged;
                }
                None => {
                    *degraded = true;
                    *o.get_mut() = ArgSet::top_truncated();
                }
            }
        }
    }
}

fn eval_expanded_action(
    arch: Arch,
    default_action: SeccompAction,
    rules_for_nr: &[&PolicyRule],
    nr: u32,
    args: &[u64; 6],
) -> SeccompAction {
    if arch.has_x32_abi() && nr >= X32_SYSCALL_BIT {
        return SeccompAction::KillProcess;
    }
    for rule in rules_for_nr {
        if rule.predicate.as_ref().is_none_or(|p| p.eval(args)) {
            return rule.action;
        }
    }
    default_action
}

const fn action_tier(action: SeccompAction) -> u8 {
    match action {
        SeccompAction::KillProcess => 0,
        SeccompAction::KillThread => 1,
        SeccompAction::Trap => 2,
        SeccompAction::Errno(_) => 3,
        SeccompAction::Log => 4,
        SeccompAction::Allow => 5,
    }
}

fn classify_transition(from: SeccompAction, to: SeccompAction) -> ChangeKind {
    if !from.permits_execution() && to.permits_execution() {
        return ChangeKind::ExecutionWidened;
    }
    if from.permits_execution() && !to.permits_execution() {
        return ChangeKind::Tightened;
    }
    if matches!((from, to), (SeccompAction::Errno(a), SeccompAction::Errno(b)) if a != b) {
        return ChangeKind::ErrnoChanged;
    }
    if action_tier(to) > action_tier(from) {
        ChangeKind::EnforcementWeakened
    } else {
        ChangeKind::Tightened
    }
}

fn pick_representative_unmentioned(arch: Arch, mentioned: &BTreeSet<u32>) -> (u32, String) {
    for &name in PRIORITY_DEFAULT_SYSCALLS {
        if let Some(nr) = syscall_number(arch, name) {
            if !mentioned.contains(&nr) {
                return (nr, name.to_string());
            }
        }
    }
    for &(nr, name) in all_syscalls(arch) {
        if !mentioned.contains(&nr) {
            return (nr, name.to_string());
        }
    }
    let upper = if arch.has_x32_abi() {
        X32_SYSCALL_BIT
    } else {
        u32::MAX
    };
    let mut cand = 462u32;
    while cand < upper {
        if !mentioned.contains(&cand) {
            return (cand, format!("nr_{cand}"));
        }
        cand += 1;
    }
    (462, "nr_462".to_string())
}

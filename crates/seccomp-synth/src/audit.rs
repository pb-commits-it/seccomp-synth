//! Static 64-bit interval/bitmask dead-rule prover, 16-rule kernel-escape auditor
//! (`SSA001`–`SSA016`), and 6-rule container escape-graph exposure analyzer (`SEG001`–`SEG006`).

pub mod domain;
pub(crate) mod expr;
pub mod graph;
mod rules;
pub(crate) mod sarif;

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::arch::Arch;
use crate::dsl::{DslError, PolicyAst};

pub use self::graph::{
    EscapeChain, EscapeEdge, EscapeGraph, EscapeNode, EscapeNodeKind, ESCAPE_GRAPH_RULE_IDS,
};

/// All 16 static audit rule identifiers (`SSA001`–`SSA016`), including fail-closed work-budget
/// exhaustion (`SSA016`, `High` severity at `1,000,000` cube ops).
pub const AUDIT_RULE_IDS: [&str; 16] = rules::AUDIT_RULE_IDS;

/// Finding severity for `SSA001`–`SSA016` and `SEG001`–`SEG006`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    /// Non-critical hygiene / reachability warning (`SSA001`, `SSA002`).
    Warning,
    /// High-risk privilege-escalation, hardening hole, or fail-closed work-budget exhaustion (`SSA007`, `SSA013`–`SSA016`).
    High,
    /// Critical container-escape, composite exposure chain, or seccomp-bypass vector (`SSA003`–`SSA006`, `SSA008`–`SSA012`, `SEG001`–`SEG006`).
    Critical,
}

impl fmt::Display for AuditSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Warning => "WARNING",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        })
    }
}

/// Single diagnostic produced by [`audit_policy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    /// Stable rule code (`SSA001`–`SSA016` or `SEG001`–`SEG006`).
    pub rule_id: String,
    /// Finding severity.
    pub severity: AuditSeverity,
    /// Syscall involved, if applicable.
    pub syscall: Option<String>,
    /// 1-based line number in the `.caps` file, if directly user-authored (`None` for bundles/OCI JSON).
    pub line: Option<usize>,
    /// Plain-language description of the finding.
    pub message: String,
    /// Actionable remediation guidance.
    pub remediation: String,
    /// Verified concrete 64-bit register witness `args[0..6]` permitting the flagged vector, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_args: Option<[u64; 6]>,
    /// Ordered escape-graph node IDs for composite exposure findings (`SEG001`–`SEG006`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain_path: Vec<String>,
}

impl AuditFinding {
    /// Constructs a finding with empty `witness_args` and `chain_path`.
    pub fn new(
        rule_id: impl Into<String>,
        severity: AuditSeverity,
        syscall: Option<String>,
        line: Option<usize>,
        message: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            severity,
            syscall,
            line,
            message: message.into(),
            remediation: remediation.into(),
            witness_args: None,
            chain_path: Vec::new(),
        }
    }
}

/// Complete static audit report for a `.caps` or imported OCI policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Target architecture audited.
    pub arch: Arch,
    /// Total expanded rules analyzed.
    pub rules_analyzed: usize,
    /// All triggered findings (`SSA001`–`SSA016` and `SEG001`–`SEG006`) in deterministic order.
    pub findings: Vec<AuditFinding>,
    /// Composite multi-syscall co-reachability container escape exposure graph.
    #[serde(default)]
    pub escape_graph: EscapeGraph,
}

impl AuditReport {
    /// Returns `true` if any finding has severity `High` or `Critical`.
    pub fn has_errors(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity >= AuditSeverity::High)
    }

    /// Returns `true` if any finding is present (including warnings).
    pub fn has_any(&self) -> bool {
        !self.findings.is_empty()
    }

    /// Formats the report as human-readable terminal text.
    pub fn to_text(&self) -> String {
        if self.findings.is_empty() {
            return format!(
                "PASS: {} rules analyzed for {}; 0 findings.\n",
                self.rules_analyzed, self.arch
            );
        }
        let mut out = format!(
            "AUDIT ({}, {} rules analyzed): {} finding(s)\n",
            self.arch,
            self.rules_analyzed,
            self.findings.len()
        );
        for f in &self.findings {
            let loc = f
                .line
                .map_or_else(|| "capability".into(), |l| format!("line {l}"));
            out.push_str(&format!(
                "  [{}] {} ({}): {}\n",
                f.severity, f.rule_id, loc, f.message
            ));
            if let Some(args) = f.witness_args {
                out.push_str(&format!(
                    "    witness: [{:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}]\n",
                    args[0], args[1], args[2], args[3], args[4], args[5]
                ));
            }
            if !f.chain_path.is_empty() {
                out.push_str(&format!("    chain: {}\n", f.chain_path.join(" -> ")));
            }
            out.push_str(&format!("    fix: {}\n", f.remediation));
        }
        out
    }

    /// Serializes the report as pretty-printed JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Serializes the report as a SARIF v2.1.0 JSON document.
    pub fn to_sarif_json(&self, artifact_uri: &str) -> Result<String, serde_json::Error> {
        sarif::to_sarif_json(self, artifact_uri)
    }
}

/// Deterministic work-budget telemetry returned by [`audit_policy_with_stats`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditStats {
    /// Total cube-pair operations consumed against `MAX_AUDIT_CUBE_OPS`.
    pub cube_ops: usize,
    /// `true` if analysis reached `MAX_AUDIT_CUBE_OPS` and fell back soundly with `SSA016`.
    pub budget_exhausted: bool,
}

/// Runs the exact 64-bit interval/bitmask static auditor (`SSA001`–`SSA016`) and container
/// escape-graph exposure analyzer (`SEG001`–`SEG006`) on `policy`, returning both the
/// [`AuditReport`] and deterministic [`AuditStats`].
pub fn audit_policy_with_stats(policy: &PolicyAst) -> Result<(AuditReport, AuditStats), DslError> {
    let expanded = policy.expand_capabilities()?;
    let (findings, escape_graph, stats) = rules::evaluate_rules(policy, &expanded);
    Ok((
        AuditReport {
            arch: policy.arch,
            rules_analyzed: expanded.len(),
            findings,
            escape_graph,
        },
        stats,
    ))
}

/// Runs the exact 64-bit interval/bitmask static auditor (`SSA001`–`SSA016` + `SEG001`–`SEG006`)
/// on `policy`.
pub fn audit_policy(policy: &PolicyAst) -> Result<AuditReport, DslError> {
    audit_policy_with_stats(policy).map(|(report, _)| report)
}

#[cfg(test)]
mod tests {
    use super::domain::{max_le, min_ge, U64Domain};

    #[test]
    fn min_ge_and_max_le_match_exhaustive_8bit_oracle() {
        for lo in 0u64..=31 {
            for ones in 0u64..=15 {
                for zeros in 0u64..=15 {
                    if (ones & zeros) != 0 {
                        assert_eq!(min_ge(lo, ones, zeros), None);
                        continue;
                    }
                    let expected_min = (lo..=63).find(|&x| (x & ones) == ones && (x & zeros) == 0);
                    assert_eq!(min_ge(lo, ones, zeros), expected_min);
                    let expected_max = (0..=lo)
                        .rev()
                        .find(|&x| (x & ones) == ones && (x & zeros) == 0);
                    assert_eq!(max_le(lo, ones, zeros), expected_max);
                }
            }
        }
        let mut d = U64Domain {
            lo: 16,
            hi: 31,
            must_be_one: 0,
            must_be_zero: 0x10,
        };
        assert!(!d.reduce());
    }

    #[test]
    fn subtract_is_exact_over_64bit_masks_with_more_than_32_bits() {
        let masks = [
            (0xAAAA_AAAA_FFFF_FFFFu64, 0x0000_0000_0000_5412u64),
            (0xFFFF_FFFF_FFFF_FFF0u64, 0x1234_5678_9ABC_DEF0u64),
            (0x5555_5555_5555_5555u64, 0x5555_0000_5555_0000u64),
        ];
        for (mask, val) in masks {
            let mut other = U64Domain {
                lo: 0,
                hi: u64::MAX,
                must_be_one: val,
                must_be_zero: mask & !val,
            };
            assert!(other.reduce());
            let pieces = U64Domain::TOP.subtract(other);
            assert!(pieces
                .iter()
                .all(|p| p.intersect(U64Domain::point(val)).is_none()));
            for bit in 0..64 {
                if ((mask >> bit) & 1) == 1 {
                    let probe = val ^ (1u64 << bit);
                    assert!(
                        pieces
                            .iter()
                            .any(|p| p.intersect(U64Domain::point(probe)).is_some()),
                        "missing residual value {probe:#x} for bit {bit}"
                    );
                }
            }
        }
    }
}

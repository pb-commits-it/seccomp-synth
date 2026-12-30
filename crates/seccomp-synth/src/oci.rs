//! Fail-closed OCI `LinuxSeccomp` JSON emitter (`runc`/`crun`/Docker/Podman compatible).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::arch::{syscall_name, Arch, X32_SYSCALL_BIT};
use crate::codegen::CompileError;
use crate::dsl::{ArgExpr, CmpOp, PolicyAst, PolicyRule, SeccompAction, SECCOMP_RET_KILL_PROCESS};
use crate::SeccompData;

const MAX_OCI_DNF_CLAUSES: usize = 64;

/// OCI Runtime Specification `LinuxSeccomp` profile (`seccomp.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciSeccomp {
    /// Default seccomp action (`SCMP_ACT_*`).
    pub default_action: String,
    /// Optional default errno return code when `defaultAction == "SCMP_ACT_ERRNO"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_errno_ret: Option<u16>,
    /// Allowed architectures (strictly excludes `SCMP_ARCH_X32` and `SCMP_ARCH_X86`).
    pub architectures: Vec<String>,
    /// Syscall rule entries.
    pub syscalls: Vec<OciSyscallRule>,
}

/// Single OCI `syscalls[]` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciSyscallRule {
    /// Syscall names matched by this rule.
    pub names: Vec<String>,
    /// Action taken on match (`SCMP_ACT_*`).
    pub action: String,
    /// Optional errno return code when `action == "SCMP_ACT_ERRNO"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errno_ret: Option<u16>,
    /// Conjunction of argument comparisons (strictly distinct `index` values).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<OciArgCmp>,
}

/// Single OCI `scmp_arg_cmp` predicate.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciArgCmp {
    /// Register index (`0..=5`).
    pub index: u8,
    /// First operand (or bitmask for `SCMP_CMP_MASKED_EQ`).
    pub value: u64,
    /// Second operand (expected masked value for `SCMP_CMP_MASKED_EQ`, else `0`).
    pub value_two: u64,
    /// OCI comparison operator (`SCMP_CMP_*`).
    pub op: String,
}

/// Lowers `policy` losslessly into an [`OciSeccomp`] struct, failing closed with
/// [`CompileError::UnsupportedInOciFormat`] if any predicate or rule ordering cannot be
/// represented exactly in OCI JSON.
pub fn compile_oci_seccomp(policy: &PolicyAst) -> Result<OciSeccomp, CompileError> {
    let expanded = policy.expand_capabilities()?;
    let (default_action, default_errno_ret) = oci_action(policy.default_action);

    let mut by_nr: BTreeMap<u32, Vec<&PolicyRule>> = BTreeMap::new();
    for rule in &expanded {
        by_nr.entry(rule.syscall).or_default().push(rule);
    }

    let mut uncond_groups: BTreeMap<(String, Option<u16>), Vec<String>> = BTreeMap::new();
    let mut predicated_rules: Vec<OciSyscallRule> = Vec::new();

    for (&nr, rules) in &by_nr {
        let Some(name) = syscall_name(policy.arch, nr) else {
            return Err(CompileError::UnsupportedInOciFormat {
                reason: format!(
                    "syscall number {nr} has no canonical name for {}",
                    policy.arch
                ),
            });
        };
        let eff_len = rules
            .iter()
            .position(|r| r.predicate.is_none())
            .map_or(rules.len(), |i| i + 1);
        let eff = &rules[..eff_len];
        let action = eff[0].action;
        if eff.iter().any(|r| r.action != action) {
            return Err(CompileError::UnsupportedInOciFormat {
                reason: format!(
                    "syscall '{name}' mixes ordered rules with differing actions; OCI syscalls[] cannot guarantee first-match-wins precedence"
                ),
            });
        }
        if action == policy.default_action {
            continue;
        }
        let (act_str, errno_ret) = oci_action(action);
        if eff.iter().any(|r| r.predicate.is_none()) {
            uncond_groups
                .entry((act_str, errno_ret))
                .or_default()
                .push(name.to_string());
            continue;
        }
        for rule in eff {
            let expr = rule.predicate.as_ref().expect("predicated rule");
            let clauses = lower_dnf(expr, false)?;
            for clause in clauses {
                predicated_rules.push(OciSyscallRule {
                    names: vec![name.to_string()],
                    action: act_str.clone(),
                    errno_ret,
                    args: clause,
                });
            }
        }
    }

    let mut syscalls = Vec::new();
    for ((action, errno_ret), mut names) in uncond_groups {
        names.sort();
        names.dedup();
        syscalls.push(OciSyscallRule {
            names,
            action,
            errno_ret,
            args: Vec::new(),
        });
    }
    syscalls.extend(predicated_rules);

    Ok(OciSeccomp {
        default_action,
        default_errno_ret,
        architectures: vec![policy.arch.oci_arch().to_string()],
        syscalls,
    })
}

/// Lowers `policy` to pretty-printed OCI `LinuxSeccomp` JSON (fail-closed).
pub fn compile_oci_json(policy: &PolicyAst) -> Result<String, CompileError> {
    let spec = compile_oci_seccomp(policy)?;
    serde_json::to_string_pretty(&spec).map_err(|e| CompileError::UnsupportedInOciFormat {
        reason: format!("JSON serialization error: {e}"),
    })
}

/// Reference evaluator for an [`OciSeccomp`] profile (used to verify lossless lowering).
pub fn eval_oci_seccomp(oci: &OciSeccomp, arch: Arch, data: &SeccompData) -> u32 {
    if data.arch != arch.audit_arch() || !oci.architectures.iter().any(|a| a == arch.oci_arch()) {
        return SECCOMP_RET_KILL_PROCESS;
    }
    let nr = data.nr as u32;
    if arch.has_x32_abi() && nr >= X32_SYSCALL_BIT {
        return SECCOMP_RET_KILL_PROCESS;
    }
    if let Some(name) = syscall_name(arch, nr) {
        for rule in &oci.syscalls {
            if rule.names.iter().any(|n| n == name)
                && rule.args.iter().all(|c| eval_oci_cmp(c, &data.args))
            {
                return oci_action_to_ret(&rule.action, rule.errno_ret);
            }
        }
    }
    oci_action_to_ret(&oci.default_action, oci.default_errno_ret)
}

fn lower_dnf(expr: &ArgExpr, neg: bool) -> Result<Vec<Vec<OciArgCmp>>, CompileError> {
    match expr {
        ArgExpr::Not(inner) => lower_dnf(inner, !neg),
        ArgExpr::Or(a, b) => {
            if neg {
                conj_dnf(lower_dnf(a, true)?, lower_dnf(b, true)?)
            } else {
                let mut out = lower_dnf(a, false)?;
                out.extend(lower_dnf(b, false)?);
                if out.len() > MAX_OCI_DNF_CLAUSES {
                    return Err(CompileError::UnsupportedInOciFormat {
                        reason: "predicate exceeds OCI DNF clause limit".into(),
                    });
                }
                Ok(out)
            }
        }
        ArgExpr::And(a, b) => {
            if neg {
                let mut out = lower_dnf(a, true)?;
                out.extend(lower_dnf(b, true)?);
                if out.len() > MAX_OCI_DNF_CLAUSES {
                    return Err(CompileError::UnsupportedInOciFormat {
                        reason: "predicate exceeds OCI DNF clause limit".into(),
                    });
                }
                Ok(out)
            } else {
                conj_dnf(lower_dnf(a, false)?, lower_dnf(b, false)?)
            }
        }
        ArgExpr::Cmp(c) => {
            let op = if neg { invert_op(c.op) } else { c.op };
            Ok(vec![vec![OciArgCmp {
                index: c.arg,
                value: c.value,
                value_two: 0,
                op: oci_cmp_op(op).into(),
            }]])
        }
        ArgExpr::MaskedEq { arg, mask, value } => {
            if neg {
                Err(CompileError::UnsupportedInOciFormat {
                    reason: format!("negated masked predicate on arg{arg} has no OCI SCMP_CMP_MASKED_NE operator"),
                })
            } else if (value & !mask) != 0 {
                Ok(Vec::new())
            } else {
                Ok(vec![vec![OciArgCmp {
                    index: *arg,
                    value: *mask,
                    value_two: *value,
                    op: "SCMP_CMP_MASKED_EQ".into(),
                }]])
            }
        }
        ArgExpr::MaskedNe { arg, mask, value } => {
            if neg {
                lower_dnf(
                    &ArgExpr::MaskedEq {
                        arg: *arg,
                        mask: *mask,
                        value: *value,
                    },
                    false,
                )
            } else {
                Err(CompileError::UnsupportedInOciFormat {
                    reason: format!(
                        "masked inequality on arg{arg} has no OCI SCMP_CMP_MASKED_NE operator"
                    ),
                })
            }
        }
    }
}

fn conj_dnf(
    a: Vec<Vec<OciArgCmp>>,
    b: Vec<Vec<OciArgCmp>>,
) -> Result<Vec<Vec<OciArgCmp>>, CompileError> {
    let mut out = Vec::new();
    for ca in &a {
        for cb in &b {
            let mut merged = ca.clone();
            for cmp in cb {
                if let Some(existing) = merged.iter().find(|x| x.index == cmp.index) {
                    if existing != cmp {
                        return Err(CompileError::UnsupportedInOciFormat {
                            reason: format!(
                                "conjunction combines multiple predicates on arg{}; OCI args[] requires distinct index entries per rule",
                                cmp.index
                            ),
                        });
                    }
                } else {
                    merged.push(cmp.clone());
                }
            }
            out.push(merged);
            if out.len() > MAX_OCI_DNF_CLAUSES {
                return Err(CompileError::UnsupportedInOciFormat {
                    reason: "conjunction exceeds OCI DNF clause limit".into(),
                });
            }
        }
    }
    Ok(out)
}

fn oci_action(action: SeccompAction) -> (String, Option<u16>) {
    match action {
        SeccompAction::Allow => ("SCMP_ACT_ALLOW".into(), None),
        SeccompAction::Errno(e) => ("SCMP_ACT_ERRNO".into(), Some(e)),
        SeccompAction::Trap => ("SCMP_ACT_TRAP".into(), None),
        SeccompAction::KillProcess => ("SCMP_ACT_KILL_PROCESS".into(), None),
        SeccompAction::KillThread => ("SCMP_ACT_KILL_THREAD".into(), None),
        SeccompAction::Log => ("SCMP_ACT_LOG".into(), None),
    }
}

fn oci_action_to_ret(act: &str, errno_ret: Option<u16>) -> u32 {
    match act {
        "SCMP_ACT_ALLOW" => SeccompAction::Allow.to_ret_u32(),
        "SCMP_ACT_ERRNO" => SeccompAction::Errno(errno_ret.unwrap_or(1)).to_ret_u32(),
        "SCMP_ACT_TRAP" => SeccompAction::Trap.to_ret_u32(),
        "SCMP_ACT_KILL_THREAD" => SeccompAction::KillThread.to_ret_u32(),
        "SCMP_ACT_LOG" => SeccompAction::Log.to_ret_u32(),
        _ => SeccompAction::KillProcess.to_ret_u32(),
    }
}

const fn invert_op(op: CmpOp) -> CmpOp {
    match op {
        CmpOp::Eq => CmpOp::Ne,
        CmpOp::Ne => CmpOp::Eq,
        CmpOp::Lt => CmpOp::Ge,
        CmpOp::Le => CmpOp::Gt,
        CmpOp::Gt => CmpOp::Le,
        CmpOp::Ge => CmpOp::Lt,
    }
}

const fn oci_cmp_op(op: CmpOp) -> &'static str {
    match op {
        CmpOp::Eq => "SCMP_CMP_EQ",
        CmpOp::Ne => "SCMP_CMP_NE",
        CmpOp::Lt => "SCMP_CMP_LT",
        CmpOp::Le => "SCMP_CMP_LE",
        CmpOp::Gt => "SCMP_CMP_GT",
        CmpOp::Ge => "SCMP_CMP_GE",
    }
}

fn eval_oci_cmp(c: &OciArgCmp, args: &[u64; 6]) -> bool {
    let v = args[c.index as usize];
    match c.op.as_str() {
        "SCMP_CMP_EQ" => v == c.value,
        "SCMP_CMP_NE" => v != c.value,
        "SCMP_CMP_LT" => v < c.value,
        "SCMP_CMP_LE" => v <= c.value,
        "SCMP_CMP_GT" => v > c.value,
        "SCMP_CMP_GE" => v >= c.value,
        "SCMP_CMP_MASKED_EQ" => (v & c.value) == c.value_two,
        _ => false,
    }
}

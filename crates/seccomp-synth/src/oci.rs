//! Fail-closed bidirectional OCI `LinuxSeccomp` JSON emitter & importer
//! (`runc`/`crun`/Docker/Podman compatible).

mod import;

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use crate::arch::{syscall_name, Arch};
use crate::codegen::CompileError;
use crate::dsl::{ArgExpr, CmpOp, PolicyAst, PolicyRule, SeccompAction, SECCOMP_RET_KILL_PROCESS};
use crate::SeccompData;

pub use self::import::{
    import_oci_json, import_oci_seccomp, CapPreset, ImportedOciPolicy, OciImportError,
    OciImportOptions, OciImportWarning, MAX_OCI_JSON_BYTES,
};

const MAX_OCI_DNF_CLAUSES: usize = 64;

pub(super) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Docker/Moby `archMap[]` entry pairing a 64-bit architecture with optional compat sub-arches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciArchMap {
    /// Primary OCI architecture token (e.g. `"SCMP_ARCH_X86_64"`).
    pub architecture: String,
    /// Optional compatibility sub-architectures (e.g. `"SCMP_ARCH_X86"`, `"SCMP_ARCH_X32"`).
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub sub_architectures: Vec<String>,
}

/// Docker/Moby `includes` / `excludes` conditional rule predicate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OciFilterCond {
    /// Required/excluded Linux capabilities (e.g. `"CAP_SYS_ADMIN"`).
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub caps: Vec<String>,
    /// Target architecture short names or `SCMP_ARCH_*` tokens (e.g. `"amd64"`, `"arm64"`).
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub arches: Vec<String>,
    /// Minimum Linux kernel version (`"<major>.<minor>"`, e.g. `"5.3"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_kernel: Option<String>,
}

/// OCI Runtime Specification `LinuxSeccomp` profile (`seccomp.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciSeccomp {
    /// Default seccomp action (`SCMP_ACT_*`).
    pub default_action: String,
    /// Optional default errno return code when `defaultAction == "SCMP_ACT_ERRNO"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_errno_ret: Option<u16>,
    /// Allowed architectures (strictly excludes `SCMP_ARCH_X32` and `SCMP_ARCH_X86` on export).
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub architectures: Vec<String>,
    /// Optional Docker/Moby `archMap[]` entries.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub arch_map: Vec<OciArchMap>,
    /// Optional `SECCOMP_FILTER_FLAG_*` flags.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub flags: Vec<String>,
    /// Optional user-space notification listener socket path (rejected fail-closed on import).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listener_path: Option<String>,
    /// Optional user-space notification metadata (rejected fail-closed on import).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listener_metadata: Option<String>,
    /// Syscall rule entries.
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub syscalls: Vec<OciSyscallRule>,
}

/// Single OCI `syscalls[]` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciSyscallRule {
    /// Syscall names matched by this rule.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub names: Vec<String>,
    /// Optional legacy single-syscall name field (Docker/Moby compatibility).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Action taken on match (`SCMP_ACT_*`).
    pub action: String,
    /// Optional errno return code when `action == "SCMP_ACT_ERRNO"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errno_ret: Option<u16>,
    /// Conjunction of argument comparisons (strictly distinct `index` values; accepts JSON `null`).
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub args: Vec<OciArgCmp>,
    /// Optional human-readable comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Optional Docker/Moby `includes` condition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub includes: Option<OciFilterCond>,
    /// Optional Docker/Moby `excludes` condition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excludes: Option<OciFilterCond>,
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
    #[serde(default)]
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
                    name: None,
                    action: act_str.clone(),
                    errno_ret,
                    args: clause,
                    comment: None,
                    includes: None,
                    excludes: None,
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
            name: None,
            action,
            errno_ret,
            args: Vec::new(),
            comment: None,
            includes: None,
            excludes: None,
        });
    }
    syscalls.extend(predicated_rules);

    Ok(OciSeccomp {
        default_action,
        default_errno_ret,
        architectures: vec![policy.arch.oci_arch().to_string()],
        arch_map: Vec::new(),
        flags: Vec::new(),
        listener_path: None,
        listener_metadata: None,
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

/// Checked reference evaluator for an [`OciSeccomp`] profile using the exact 6-step
/// `runc`/`libseccomp` resolution pass.
///
/// Preferred over [`eval_oci_seccomp`] for all assurance, auditing, and differential testing
/// callers because invalid or ambiguous profiles return `Err(OciImportError)` rather than
/// silently returning `SECCOMP_RET_KILL_PROCESS`.
pub fn eval_oci_seccomp_checked(
    oci: &OciSeccomp,
    options: &OciImportOptions,
    data: &SeccompData,
) -> Result<u32, OciImportError> {
    let imported = import_oci_seccomp(oci, options)?;
    Ok(imported.canonical.eval(data))
}

/// Legacy reference evaluator for an [`OciSeccomp`] profile (delegates to
/// [`eval_oci_seccomp_checked`] with default [`OciImportOptions::new`]).
///
/// # Assurance Warning
/// On profiles rejected by [`import_oci_seccomp`] (for example, `args[].index >= 6`, unsupported
/// `SCMP_ACT_NOTIFY`, or ambiguous precedence), this function fails closed by returning
/// [`SECCOMP_RET_KILL_PROCESS`] for every input without panicking. While fail-closed for
/// enforcement, an assurance caller could misread that as "everything blocked". Prefer
/// [`eval_oci_seccomp_checked`] whenever validation errors must be surfaced explicitly.
pub fn eval_oci_seccomp(oci: &OciSeccomp, arch: Arch, data: &SeccompData) -> u32 {
    eval_oci_seccomp_checked(oci, &OciImportOptions::new(arch), data)
        .unwrap_or(SECCOMP_RET_KILL_PROCESS)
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

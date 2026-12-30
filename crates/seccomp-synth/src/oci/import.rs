//! Fail-closed Docker/Moby & OCI Runtime Specification `LinuxSeccomp` (`seccomp.json`) importer
//! implementing a 6-step `runc`/`libseccomp` precedence resolution pass.
//!
//! # Upstream Reference Pin
//! Targets OCI Runtime Spec `v1.1`/`v1.2` (`LinuxSeccomp`), `runc` `v1.1.x`/`v1.2.x`
//! (`libcontainer/seccomp` `initSeccomp`/`matchCall`), `libseccomp` `v2.5.x` (`src/db.c` /
//! `src/api.c`), and Docker/Moby `profiles/seccomp` schema.
//!
//! # Documented Fail-Closed Divergences from `runc`/Moby/`libseccomp`
//! 1. **`ArchNotCovered`:** `runc` always registers the native architecture even when omitted
//!    from a non-empty `architectures`/`archMap`; `seccomp-synth` defaults empty architecture
//!    lists to `options.arch`, but fails closed with [`OciImportError::ArchNotCovered`] when a
//!    non-empty architecture list does not cover `options.arch`.
//! 2. **Merged `name`/`names` and `architectures`/`archMap`:** Moby rejects profiles setting
//!    both legacy `name` and `names`, or both `architectures` and `archMap`; `seccomp-synth`
//!    harmlessly merges both fields so legacy and modern fixtures import seamlessly.
//! 3. **Non-zero `valueTwo` on non-masked comparisons:** `libseccomp` ignores `valueTwo` when
//!    `op != "SCMP_CMP_MASKED_EQ"`; `seccomp-synth` fails closed with
//!    [`OciImportError::UnexpectedValueTwo`] to catch typos and malformed predicates.
//!
//! # Documented Asymmetries
//! 1. Linux 6.8 UAPI syscall tables stop at `nr 461`, so permissive OCI rules naming newer
//!    syscalls (`> 461`) are skipped with [`OciImportWarning::SyscallSkippedForArch`].
//! 2. In `.caps`, keyword `kill` maps to `KillProcess`, whereas OCI `"SCMP_ACT_KILL"` maps to
//!    `KillThread` (matching the OCI Runtime Spec and `libseccomp`).
//! 3. Static audit findings on imported OCI JSON profiles report `line: None` (JSON profiles
//!    have no per-rule `.caps` line numbers).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::arch::{syscall_name, syscall_number, Arch};
use crate::audit::domain::MAX_AUDIT_CUBE_OPS;
use crate::audit::expr::expr_to_argset_budgeted;
use crate::dsl::{
    ArgCmp, ArgExpr, CmpOp, DslError, PolicyAst, PolicyRule, RuleOrigin, SeccompAction, MAX_RULES,
};
use crate::ir::{normalize_policy, CanonicalPolicy};

use super::{
    deserialize_null_default, OciArchMap, OciArgCmp, OciFilterCond, OciSeccomp, OciSyscallRule,
};

/// Maximum accepted OCI `seccomp.json` source length (`4 MiB`).
pub const MAX_OCI_JSON_BYTES: usize = 4 * 1024 * 1024;

/// Standard 14 default Linux capabilities granted by Docker/Moby to unprivileged containers.
const DOCKER_DEFAULT_CAPS: &[&str] = &[
    "CAP_AUDIT_WRITE",
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_MKNOD",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_RAW",
    "CAP_SETFCAP",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
    "CAP_SYS_CHROOT",
];

const COMPAT_SUB_ARCHES: &[&str] = &["SCMP_ARCH_X86", "SCMP_ARCH_X32", "SCMP_ARCH_ARM"];

/// Capability preset used to evaluate Docker/Moby `includes`/`excludes.caps`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapPreset {
    /// Empty capability set (strict unprivileged container — narrower than Docker default).
    #[default]
    Unprivileged,
    /// Standard 14 Docker default capabilities (includes `CAP_SYS_CHROOT`, `CAP_NET_BIND_SERVICE`, etc.).
    DockerDefault,
}

impl CapPreset {
    /// Returns the baseline capability set granted by this preset.
    pub fn caps(self) -> BTreeSet<String> {
        match self {
            Self::Unprivileged => BTreeSet::new(),
            Self::DockerDefault => DOCKER_DEFAULT_CAPS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

/// Configuration options for fail-closed OCI/Docker `seccomp.json` import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OciImportOptions {
    /// Target 64-bit Linux architecture (`x86_64` or `aarch64`).
    pub arch: Arch,
    /// Optional policy name assigned to the imported [`PolicyAst`].
    pub policy_name: Option<String>,
    /// Baseline Linux capability preset for evaluating Moby `includes`/`excludes.caps`.
    pub cap_preset: CapPreset,
    /// Additional Linux capabilities granted atop `cap_preset`.
    pub extra_caps: BTreeSet<String>,
    /// Target Linux kernel `(major, minor)` for `includes`/`excludes.minKernel`
    /// (default: `Some((6, 8))`).
    pub kernel_version: Option<(u32, u32)>,
    /// Fail closed on compat sub-architectures (`SCMP_ARCH_X86`, `SCMP_ARCH_X32`, `SCMP_ARCH_ARM`).
    pub strict_arch: bool,
    /// Fail closed on unknown syscall names (even in permissive rules).
    pub strict_syscalls: bool,
    /// Fail closed on unknown JSON fields and unresolved `minKernel` conditions.
    pub strict_schema: bool,
}

impl OciImportOptions {
    /// Creates default import options for `arch` (`CapPreset::Unprivileged`, kernel `6.8`,
    /// non-strict warnings enabled).
    pub fn new(arch: Arch) -> Self {
        Self {
            arch,
            policy_name: None,
            cap_preset: CapPreset::Unprivileged,
            extra_caps: BTreeSet::new(),
            kernel_version: Some((6, 8)),
            strict_arch: false,
            strict_syscalls: false,
            strict_schema: false,
        }
    }

    /// Computes the effective Linux capability set (`cap_preset.caps() ∪ extra_caps`).
    pub fn effective_caps(&self) -> BTreeSet<String> {
        let mut caps = self.cap_preset.caps();
        caps.extend(self.extra_caps.iter().cloned());
        caps
    }
}

/// Non-fatal hygiene or fail-closed-narrowing warning emitted during OCI import.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OciImportWarning {
    /// Unrecognized JSON key encountered (rejected when `strict_schema` is enabled).
    UnknownField {
        /// JSON location path (e.g. `"syscalls[0]"`).
        path: String,
        /// Unrecognized field name.
        field: String,
    },
    /// Compat 32-bit/x32 sub-architecture stripped; its compat-ABI surface (e.g., i386
    /// `socketcall`/`ipc` multiplexers) is unaudited and blocked by the 64-bit cBPF prologue.
    StrippedCompatSubArch {
        /// Stripped OCI sub-architecture token.
        sub_arch: String,
    },
    /// Profile requests `SECCOMP_FILTER_FLAG_SPEC_ALLOW`, disabling Speculative Store Bypass mitigation.
    SpecAllowFlag,
    /// Permissive rule skipped because `options.kernel_version` is `None` and rule declares `minKernel`.
    SkippedUnresolvedMinKernel {
        /// Syscall names in the skipped rule.
        syscalls: Vec<String>,
        /// Unresolved `minKernel` string.
        min_kernel: String,
    },
    /// Rule skipped because its resolved action matches `defaultAction` (matching `runc` `matchCall`).
    SkippedDefaultActionRule {
        /// Syscall names in the skipped rule.
        syscalls: Vec<String>,
    },
    /// Syscall name absent from the Linux 6.8 UAPI table for `arch` was skipped.
    SyscallSkippedForArch {
        /// Target architecture.
        arch: Arch,
        /// Skipped syscall name.
        name: String,
    },
    /// Per `libseccomp` rule DB semantics, an unconditional rule subsumed one or more conditional
    /// rules with differing actions on the same syscall regardless of document order.
    UnconditionalSubsumedConditional {
        /// Canonical syscall name.
        syscall: String,
        /// Winning unconditional action.
        action: SeccompAction,
    },
}

impl fmt::Display for OciImportWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownField { path, field } => {
                write!(f, "unknown OCI JSON field '{field}' at {path} (ignored)")
            }
            Self::StrippedCompatSubArch { sub_arch } => write!(
                f,
                "stripped compat sub-architecture '{sub_arch}'; compat-ABI surface is unaudited and blocked by the 64-bit cBPF prologue"
            ),
            Self::SpecAllowFlag => write!(
                f,
                "profile sets SECCOMP_FILTER_FLAG_SPEC_ALLOW (disables Speculative Store Bypass mitigation)"
            ),
            Self::SkippedUnresolvedMinKernel {
                syscalls,
                min_kernel,
            } => write!(
                f,
                "omitted rule for {:?} due to unresolved minKernel '{min_kernel}' (no --kernel-version set)",
                syscalls
            ),
            Self::SkippedDefaultActionRule { syscalls } => write!(
                f,
                "skipped rule for {:?} matching defaultAction (matches runc matchCall)",
                syscalls
            ),
            Self::SyscallSkippedForArch { arch, name } => {
                write!(f, "skipped syscall '{name}' absent on {arch} (Linux 6.8 UAPI)")
            }
            Self::UnconditionalSubsumedConditional { syscall, action } => write!(
                f,
                "unconditional '{action}' on '{syscall}' subsumed conditional rules with differing actions (libseccomp precedence)"
            ),
        }
    }
}

/// Fail-closed error returned when an OCI `seccomp.json` profile is malformed or unrepresentable.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OciImportError {
    /// Input JSON exceeded [`MAX_OCI_JSON_BYTES`].
    #[error("OCI JSON input too large: {bytes} bytes exceeds limit of {max} bytes")]
    InputTooLarge {
        /// Observed byte length.
        bytes: usize,
        /// Configured cap.
        max: usize,
    },
    /// JSON deserialization failure.
    #[error("invalid OCI seccomp JSON: {message}")]
    InvalidJson {
        /// Underlying parser diagnostic.
        message: String,
    },
    /// Unknown JSON field encountered under `strict_schema`.
    #[error("unknown OCI JSON field '{field}' at {path} rejected under strict schema mode")]
    UnknownField {
        /// JSON location path.
        path: String,
        /// Unrecognized field name.
        field: String,
    },
    /// Profile configures `listenerPath` or `listenerMetadata` (user-space notification supervisor unsupported).
    #[error(
        "OCI seccomp listenerPath/listenerMetadata (user-space notify supervisor) is unsupported"
    )]
    UnsupportedListener,
    /// Unsupported or unknown `SCMP_ACT_*` action (e.g. `SCMP_ACT_NOTIFY`, `SCMP_ACT_TRACE`).
    #[error("unsupported or unknown OCI seccomp action '{action}'")]
    UnsupportedAction {
        /// Raw action string.
        action: String,
    },
    /// Unsupported or unknown `SECCOMP_FILTER_FLAG_*` entry.
    #[error("unsupported or unknown OCI seccomp filter flag '{flag}'")]
    UnsupportedFlag {
        /// Raw flag string.
        flag: String,
    },
    /// Non-empty `architectures`/`archMap` does not cover `options.arch`.
    #[error("OCI profile architectures do not cover target architecture {arch}")]
    ArchNotCovered {
        /// Requested target architecture.
        arch: Arch,
    },
    /// Compat sub-architecture rejected under `strict_arch`.
    #[error("compat sub-architecture '{sub_arch}' rejected under strict_arch mode")]
    CompatSubArchRejected {
        /// Rejected sub-architecture token.
        sub_arch: String,
    },
    /// Malformed `minKernel` string in `includes`/`excludes`.
    #[error("invalid minKernel version '{value}' (expected '<major>.<minor>[.<patch>]')")]
    InvalidMinKernel {
        /// Raw `minKernel` string.
        value: String,
    },
    /// Unresolved `minKernel` condition on a restrictive rule under permissive `defaultAction`
    /// (or under `strict_schema`).
    #[error("unresolved minKernel condition '{min_kernel}' for {syscalls:?} without target kernel_version")]
    UnresolvedKernelCondition {
        /// Syscall names affected.
        syscalls: Vec<String>,
        /// Unresolved `minKernel` string.
        min_kernel: String,
    },
    /// Argument register index outside `0..=5`.
    #[error("invalid OCI argument index {index} (expected 0..=5)")]
    InvalidArgIndex {
        /// Out-of-bounds register index.
        index: u8,
    },
    /// Unrecognized `SCMP_CMP_*` operator.
    #[error("unsupported OCI comparison operator '{op}'")]
    UnsupportedCmpOp {
        /// Raw operator string.
        op: String,
    },
    /// Non-zero `valueTwo` supplied for a non-`SCMP_CMP_MASKED_EQ` operator.
    #[error("unexpected non-zero valueTwo ({value_two}) for non-masked operator '{op}'")]
    UnexpectedValueTwo {
        /// Operator string.
        op: String,
        /// Non-zero `valueTwo`.
        value_two: u64,
    },
    /// Duplicate register `index` inside a single `args[]` conjunction (rejected fail-closed to
    /// prevent AND/OR semantic drift against `runc` decomposition).
    #[error("duplicate argument index {index} in single OCI args[] array (fail-closed)")]
    DuplicateArgIndex {
        /// Duplicated register index.
        index: u8,
    },
    /// Expanded syscall rule count exceeded `MAX_RULES`.
    #[error("expanded OCI rule count {count} exceeds limit of {max}")]
    TooManyRules {
        /// Observed rule count.
        count: usize,
        /// Configured cap.
        max: usize,
    },
    /// Unknown syscall name rejected under `strict_syscalls`.
    #[error("unknown syscall '{name}' for architecture {arch}")]
    UnknownSyscall {
        /// Target architecture.
        arch: Arch,
        /// Unrecognized syscall name.
        name: String,
    },
    /// Restrictive deny rule under permissive `defaultAction` names a syscall unrecognized on
    /// both `x86_64` and `aarch64` (fail-closed against typo-induced widening).
    #[error("unknown deny syscall '{name}' under permissive defaultAction (unrecognized on x86_64 and aarch64)")]
    UnknownDenySyscall {
        /// Unrecognized syscall name.
        name: String,
    },
    /// Two or more distinct unconditional actions target the same syscall.
    #[error("conflicting unconditional OCI actions on syscall '{syscall}'")]
    ConflictingUnconditionalRules {
        /// Syscall name.
        syscall: String,
    },
    /// Multiple conditional rules with differing actions on the same syscall overlap or exceed
    /// the disjointness verification budget (fail-closed).
    #[error(
        "ambiguous overlapping conditional OCI rules with differing actions on syscall '{syscall}'"
    )]
    AmbiguousPrecedence {
        /// Syscall name.
        syscall: String,
    },
    /// Canonical IR normalization error.
    #[error(transparent)]
    Dsl(#[from] DslError),
}

/// Output of importing a Docker/OCI `seccomp.json` profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedOciPolicy {
    /// Imported raw [`PolicyAst`] (preserves resolved rule list with `line: None` provenance).
    pub policy: PolicyAst,
    /// Normalized [`CanonicalPolicy`] ready for evaluation, auditing, diffing, or codegen.
    pub canonical: CanonicalPolicy,
    /// Effective Linux capability set evaluated against Moby `includes`/`excludes`.
    pub effective_caps: BTreeSet<String>,
    /// Non-fatal warnings emitted during import.
    pub warnings: Vec<OciImportWarning>,
}

/// Private raw deserialization mirrors carrying `#[serde(flatten)] extra` so unknown JSON keys
/// are detected deterministically without sacrificing `Eq`/`Hash` on public `Oci*` structs.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOciSeccomp {
    default_action: String,
    #[serde(default)]
    default_errno_ret: Option<u16>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    architectures: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    arch_map: Vec<RawOciArchMap>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    flags: Vec<String>,
    #[serde(default)]
    listener_path: Option<String>,
    #[serde(default)]
    listener_metadata: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    syscalls: Vec<RawOciSyscallRule>,
    #[serde(flatten)]
    extra: BTreeMap<String, IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOciArchMap {
    architecture: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    sub_architectures: Vec<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOciSyscallRule {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    names: Vec<String>,
    #[serde(default)]
    name: Option<String>,
    action: String,
    #[serde(default)]
    errno_ret: Option<u16>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    args: Vec<RawOciArgCmp>,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    includes: Option<OciFilterCond>,
    #[serde(default)]
    excludes: Option<OciFilterCond>,
    #[serde(flatten)]
    extra: BTreeMap<String, IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOciArgCmp {
    index: u8,
    value: u64,
    #[serde(default)]
    value_two: u64,
    op: String,
    #[serde(flatten)]
    extra: BTreeMap<String, IgnoredAny>,
}

/// Parses and imports a Docker/OCI `seccomp.json` string using the 6-step `runc`/`libseccomp`
/// fail-closed resolution pass.
pub fn import_oci_json(
    input: &str,
    options: &OciImportOptions,
) -> Result<ImportedOciPolicy, OciImportError> {
    if input.len() > MAX_OCI_JSON_BYTES {
        return Err(OciImportError::InputTooLarge {
            bytes: input.len(),
            max: MAX_OCI_JSON_BYTES,
        });
    }

    let raw: RawOciSeccomp =
        serde_json::from_str(input).map_err(|e| OciImportError::InvalidJson {
            message: e.to_string(),
        })?;

    let mut warnings = Vec::new();
    record_unknown_fields("seccomp", &raw.extra, options.strict_schema, &mut warnings)?;

    let mut arch_map = Vec::with_capacity(raw.arch_map.len());
    for (i, am) in raw.arch_map.into_iter().enumerate() {
        record_unknown_fields(
            &format!("archMap[{i}]"),
            &am.extra,
            options.strict_schema,
            &mut warnings,
        )?;
        arch_map.push(OciArchMap {
            architecture: am.architecture,
            sub_architectures: am.sub_architectures,
        });
    }

    let mut syscalls = Vec::with_capacity(raw.syscalls.len());
    for (i, rule) in raw.syscalls.into_iter().enumerate() {
        record_unknown_fields(
            &format!("syscalls[{i}]"),
            &rule.extra,
            options.strict_schema,
            &mut warnings,
        )?;
        let mut args = Vec::with_capacity(rule.args.len());
        for (j, arg) in rule.args.into_iter().enumerate() {
            record_unknown_fields(
                &format!("syscalls[{i}].args[{j}]"),
                &arg.extra,
                options.strict_schema,
                &mut warnings,
            )?;
            args.push(OciArgCmp {
                index: arg.index,
                value: arg.value,
                value_two: arg.value_two,
                op: arg.op,
            });
        }
        syscalls.push(OciSyscallRule {
            names: rule.names,
            name: rule.name,
            action: rule.action,
            errno_ret: rule.errno_ret,
            args,
            comment: rule.comment,
            includes: rule.includes,
            excludes: rule.excludes,
        });
    }

    let spec = OciSeccomp {
        default_action: raw.default_action,
        default_errno_ret: raw.default_errno_ret,
        architectures: raw.architectures,
        arch_map,
        flags: raw.flags,
        listener_path: raw.listener_path,
        listener_metadata: raw.listener_metadata,
        syscalls,
    };

    import_oci_seccomp_with_warnings(&spec, options, warnings)
}

/// Imports an already-deserialized [`OciSeccomp`] profile using the 6-step `runc`/`libseccomp`
/// fail-closed resolution pass.
pub fn import_oci_seccomp(
    spec: &OciSeccomp,
    options: &OciImportOptions,
) -> Result<ImportedOciPolicy, OciImportError> {
    import_oci_seccomp_with_warnings(spec, options, Vec::new())
}

fn import_oci_seccomp_with_warnings(
    spec: &OciSeccomp,
    options: &OciImportOptions,
    mut warnings: Vec<OciImportWarning>,
) -> Result<ImportedOciPolicy, OciImportError> {
    // Step 1: Schema & bounds validation.
    if spec.listener_path.is_some() || spec.listener_metadata.is_some() {
        return Err(OciImportError::UnsupportedListener);
    }

    let default_action = parse_oci_action(&spec.default_action, spec.default_errno_ret)?;

    for flag in &spec.flags {
        match flag.as_str() {
            "SECCOMP_FILTER_FLAG_TSYNC"
            | "SECCOMP_FILTER_FLAG_LOG"
            | "SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV" => {}
            "SECCOMP_FILTER_FLAG_SPEC_ALLOW" => {
                warnings.push(OciImportWarning::SpecAllowFlag);
            }
            _ => {
                return Err(OciImportError::UnsupportedFlag { flag: flag.clone() });
            }
        }
    }

    // Validate all rule actions and argument cmp schemas upfront so malformed fields
    // never slip through silently.
    let mut parsed_rule_actions = Vec::with_capacity(spec.syscalls.len());
    for rule in &spec.syscalls {
        let act = parse_oci_action(&rule.action, rule.errno_ret)?;
        for arg in &rule.args {
            validate_arg_cmp(arg)?;
        }
        parsed_rule_actions.push(act);
    }

    // Step 2: Architecture resolution (merging `architectures` and `archMap`).
    resolve_architectures(spec, options, &mut warnings)?;

    // Step 3..5: Moby `includes`/`excludes`, default-action skipping, syscall lookup & arg lowering.
    let effective_caps = options.effective_caps();
    let mut per_syscall: BTreeMap<u32, Vec<(SeccompAction, Option<ArgExpr>)>> = BTreeMap::new();
    let mut expanded_count = 0usize;

    for (rule, rule_action) in spec.syscalls.iter().zip(parsed_rule_actions) {
        let rule_names = collect_rule_names(rule);
        if rule_names.is_empty() {
            continue;
        }

        // Step 3: Moby includes/excludes evaluation (action-aware fail-closed).
        if !evaluate_filter_conds(
            rule,
            &rule_names,
            rule_action,
            default_action,
            &effective_caps,
            options,
            &mut warnings,
        )? {
            continue;
        }

        // Step 4: Default-action rule skipping (runc matchCall).
        if rule_action == default_action {
            warnings.push(OciImportWarning::SkippedDefaultActionRule {
                syscalls: rule_names.iter().map(|s| (*s).to_string()).collect(),
            });
            continue;
        }

        // Step 5: Duplicate-index rejection + conjunction lowering + syscall lookup.
        let predicate = lower_args_conjunction(&rule.args)?;
        let opposite_arch = match options.arch {
            Arch::X86_64 => Arch::Aarch64,
            Arch::Aarch64 => Arch::X86_64,
        };

        for name in rule_names {
            expanded_count += 1;
            if expanded_count > MAX_RULES {
                return Err(OciImportError::TooManyRules {
                    count: expanded_count,
                    max: MAX_RULES,
                });
            }

            if let Some(nr) = syscall_number(options.arch, name) {
                per_syscall
                    .entry(nr)
                    .or_default()
                    .push((rule_action, predicate.clone()));
            } else if options.strict_syscalls {
                return Err(OciImportError::UnknownSyscall {
                    arch: options.arch,
                    name: name.to_string(),
                });
            } else if !rule_action.permits_execution()
                && default_action.permits_execution()
                && syscall_number(opposite_arch, name).is_none()
            {
                return Err(OciImportError::UnknownDenySyscall {
                    name: name.to_string(),
                });
            } else {
                warnings.push(OciImportWarning::SyscallSkippedForArch {
                    arch: options.arch,
                    name: name.to_string(),
                });
            }
        }
    }

    // Step 6: Per-syscall libseccomp precedence reconciliation.
    let mut rules = Vec::new();
    let mut budget = MAX_AUDIT_CUBE_OPS;
    for (nr, entries) in per_syscall {
        let cname = syscall_name(options.arch, nr)
            .map(str::to_string)
            .unwrap_or_else(|| format!("nr_{nr}"));
        reconcile_syscall_entries(nr, &cname, entries, &mut budget, &mut warnings, &mut rules)?;
    }

    let policy = PolicyAst {
        name: options.policy_name.clone(),
        arch: options.arch,
        default_action,
        capabilities: Vec::new(),
        rules,
        weights: BTreeMap::new(),
    };
    let canonical = normalize_policy(&policy)?;

    Ok(ImportedOciPolicy {
        policy,
        canonical,
        effective_caps,
        warnings,
    })
}

fn record_unknown_fields(
    path: &str,
    extra: &BTreeMap<String, IgnoredAny>,
    strict_schema: bool,
    warnings: &mut Vec<OciImportWarning>,
) -> Result<(), OciImportError> {
    for field in extra.keys() {
        if strict_schema {
            return Err(OciImportError::UnknownField {
                path: path.to_string(),
                field: field.clone(),
            });
        }
        warnings.push(OciImportWarning::UnknownField {
            path: path.to_string(),
            field: field.clone(),
        });
    }
    Ok(())
}

pub(super) fn parse_oci_action(
    action: &str,
    errno_ret: Option<u16>,
) -> Result<SeccompAction, OciImportError> {
    match action {
        "SCMP_ACT_ALLOW" => Ok(SeccompAction::Allow),
        "SCMP_ACT_LOG" => Ok(SeccompAction::Log),
        "SCMP_ACT_ERRNO" => Ok(SeccompAction::Errno(errno_ret.unwrap_or(1))),
        "SCMP_ACT_TRAP" => Ok(SeccompAction::Trap),
        "SCMP_ACT_KILL" | "SCMP_ACT_KILL_THREAD" => Ok(SeccompAction::KillThread),
        "SCMP_ACT_KILL_PROCESS" => Ok(SeccompAction::KillProcess),
        _ => Err(OciImportError::UnsupportedAction {
            action: action.to_string(),
        }),
    }
}

fn validate_arg_cmp(arg: &OciArgCmp) -> Result<(), OciImportError> {
    if arg.index >= 6 {
        return Err(OciImportError::InvalidArgIndex { index: arg.index });
    }
    match arg.op.as_str() {
        "SCMP_CMP_MASKED_EQ" => Ok(()),
        "SCMP_CMP_EQ" | "SCMP_CMP_NE" | "SCMP_CMP_LT" | "SCMP_CMP_LE" | "SCMP_CMP_GT"
        | "SCMP_CMP_GE" => {
            if arg.value_two != 0 {
                return Err(OciImportError::UnexpectedValueTwo {
                    op: arg.op.clone(),
                    value_two: arg.value_two,
                });
            }
            Ok(())
        }
        _ => Err(OciImportError::UnsupportedCmpOp { op: arg.op.clone() }),
    }
}

fn resolve_architectures(
    spec: &OciSeccomp,
    options: &OciImportOptions,
    warnings: &mut Vec<OciImportWarning>,
) -> Result<(), OciImportError> {
    if spec.architectures.is_empty() && spec.arch_map.is_empty() {
        // Matching runc: empty architectures defaults to the native target arch.
        return Ok(());
    }

    let target_oci = options.arch.oci_arch();
    let mut covered = false;
    let mut seen_compat: BTreeSet<String> = BTreeSet::new();

    for arch_tok in &spec.architectures {
        if arch_tok == target_oci || arch_tok == "SCMP_ARCH_NATIVE" {
            covered = true;
        }
        if COMPAT_SUB_ARCHES.contains(&arch_tok.as_str()) {
            seen_compat.insert(arch_tok.clone());
        }
    }

    for entry in &spec.arch_map {
        if entry.architecture == target_oci || entry.architecture == "SCMP_ARCH_NATIVE" {
            covered = true;
            for sub in &entry.sub_architectures {
                if COMPAT_SUB_ARCHES.contains(&sub.as_str()) {
                    seen_compat.insert(sub.clone());
                }
            }
        }
    }

    if !covered {
        return Err(OciImportError::ArchNotCovered { arch: options.arch });
    }

    for sub_arch in seen_compat {
        if options.strict_arch {
            return Err(OciImportError::CompatSubArchRejected { sub_arch });
        }
        warnings.push(OciImportWarning::StrippedCompatSubArch { sub_arch });
    }

    Ok(())
}

fn collect_rule_names(rule: &OciSyscallRule) -> Vec<&str> {
    let mut out = Vec::with_capacity(rule.names.len() + usize::from(rule.name.is_some()));
    for n in &rule.names {
        if !n.is_empty() && !out.contains(&n.as_str()) {
            out.push(n.as_str());
        }
    }
    if let Some(ref single) = rule.name {
        if !single.is_empty() && !out.contains(&single.as_str()) {
            out.push(single.as_str());
        }
    }
    out
}

fn evaluate_filter_conds(
    rule: &OciSyscallRule,
    rule_names: &[&str],
    rule_action: SeccompAction,
    default_action: SeccompAction,
    effective_caps: &BTreeSet<String>,
    options: &OciImportOptions,
    warnings: &mut Vec<OciImportWarning>,
) -> Result<bool, OciImportError> {
    // 1. Evaluate `excludes`: drop if ANY cap matches OR arch matches OR kernel >= minKernel.
    if let Some(ref exc) = rule.excludes {
        if exc.caps.iter().any(|c| effective_caps.contains(c)) {
            return Ok(false);
        }
        if exc.arches.iter().any(|a| arch_matches(options.arch, a)) {
            return Ok(false);
        }
        if let Some(ref mk) = exc.min_kernel {
            let required = parse_min_kernel(mk)?;
            match options.kernel_version {
                Some(kv) => {
                    if kv >= required {
                        return Ok(false);
                    }
                }
                None => {
                    return handle_unresolved_min_kernel(
                        rule_names,
                        mk,
                        rule_action,
                        default_action,
                        options.strict_schema,
                        warnings,
                    );
                }
            }
        }
    }

    // 2. Evaluate `includes`: keep ONLY if ALL caps match AND (arches empty or arch matches)
    //    AND (minKernel absent or kernel >= minKernel).
    if let Some(ref inc) = rule.includes {
        if !inc.caps.iter().all(|c| effective_caps.contains(c)) {
            return Ok(false);
        }
        if !inc.arches.is_empty() && !inc.arches.iter().any(|a| arch_matches(options.arch, a)) {
            return Ok(false);
        }
        if let Some(ref mk) = inc.min_kernel {
            let required = parse_min_kernel(mk)?;
            match options.kernel_version {
                Some(kv) => {
                    if kv < required {
                        return Ok(false);
                    }
                }
                None => {
                    return handle_unresolved_min_kernel(
                        rule_names,
                        mk,
                        rule_action,
                        default_action,
                        options.strict_schema,
                        warnings,
                    );
                }
            }
        }
    }

    Ok(true)
}

fn handle_unresolved_min_kernel(
    rule_names: &[&str],
    min_kernel: &str,
    rule_action: SeccompAction,
    default_action: SeccompAction,
    strict_schema: bool,
    warnings: &mut Vec<OciImportWarning>,
) -> Result<bool, OciImportError> {
    let syscalls: Vec<String> = rule_names.iter().map(|s| (*s).to_string()).collect();
    if (!rule_action.permits_execution() && default_action.permits_execution()) || strict_schema {
        return Err(OciImportError::UnresolvedKernelCondition {
            syscalls,
            min_kernel: min_kernel.to_string(),
        });
    }
    warnings.push(OciImportWarning::SkippedUnresolvedMinKernel {
        syscalls,
        min_kernel: min_kernel.to_string(),
    });
    Ok(false)
}

fn arch_matches(arch: Arch, token: &str) -> bool {
    match arch {
        Arch::X86_64 => matches!(
            token.to_ascii_lowercase().as_str(),
            "amd64" | "x86_64" | "scmp_arch_x86_64"
        ),
        Arch::Aarch64 => matches!(
            token.to_ascii_lowercase().as_str(),
            "arm64" | "aarch64" | "scmp_arch_aarch64"
        ),
    }
}

fn parse_min_kernel(raw: &str) -> Result<(u32, u32), OciImportError> {
    let mut parts = raw.trim().split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| OciImportError::InvalidMinKernel {
            value: raw.to_string(),
        })?;
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| OciImportError::InvalidMinKernel {
            value: raw.to_string(),
        })?;
    if let Some(patch) = parts.next() {
        if patch.parse::<u32>().is_err() || parts.next().is_some() {
            return Err(OciImportError::InvalidMinKernel {
                value: raw.to_string(),
            });
        }
    }
    Ok((major, minor))
}

fn lower_args_conjunction(args: &[OciArgCmp]) -> Result<Option<ArgExpr>, OciImportError> {
    if args.is_empty() {
        return Ok(None);
    }
    let mut seen_idx = [false; 6];
    let mut leaves = Vec::with_capacity(args.len());
    for arg in args {
        if seen_idx[arg.index as usize] {
            return Err(OciImportError::DuplicateArgIndex { index: arg.index });
        }
        seen_idx[arg.index as usize] = true;
        let leaf = match arg.op.as_str() {
            "SCMP_CMP_EQ" => ArgExpr::Cmp(ArgCmp {
                arg: arg.index,
                op: CmpOp::Eq,
                value: arg.value,
            }),
            "SCMP_CMP_NE" => ArgExpr::Cmp(ArgCmp {
                arg: arg.index,
                op: CmpOp::Ne,
                value: arg.value,
            }),
            "SCMP_CMP_LT" => ArgExpr::Cmp(ArgCmp {
                arg: arg.index,
                op: CmpOp::Lt,
                value: arg.value,
            }),
            "SCMP_CMP_LE" => ArgExpr::Cmp(ArgCmp {
                arg: arg.index,
                op: CmpOp::Le,
                value: arg.value,
            }),
            "SCMP_CMP_GT" => ArgExpr::Cmp(ArgCmp {
                arg: arg.index,
                op: CmpOp::Gt,
                value: arg.value,
            }),
            "SCMP_CMP_GE" => ArgExpr::Cmp(ArgCmp {
                arg: arg.index,
                op: CmpOp::Ge,
                value: arg.value,
            }),
            "SCMP_CMP_MASKED_EQ" => ArgExpr::MaskedEq {
                arg: arg.index,
                mask: arg.value,
                value: arg.value_two,
            },
            other => {
                return Err(OciImportError::UnsupportedCmpOp {
                    op: other.to_string(),
                });
            }
        };
        leaves.push(leaf);
    }
    Ok(Some(fold_balanced_and(leaves)))
}

fn fold_balanced_and(mut items: Vec<ArgExpr>) -> ArgExpr {
    while items.len() > 1 {
        let mut next = Vec::with_capacity(items.len().div_ceil(2));
        let mut iter = items.into_iter();
        while let Some(a) = iter.next() {
            match iter.next() {
                Some(b) => next.push(ArgExpr::And(Box::new(a), Box::new(b))),
                None => next.push(a),
            }
        }
        items = next;
    }
    items.pop().expect("non-empty args")
}

fn reconcile_syscall_entries(
    nr: u32,
    cname: &str,
    entries: Vec<(SeccompAction, Option<ArgExpr>)>,
    budget: &mut usize,
    warnings: &mut Vec<OciImportWarning>,
    out_rules: &mut Vec<PolicyRule>,
) -> Result<(), OciImportError> {
    let origin = RuleOrigin::Capability("oci-import".to_string());
    let distinct_actions: BTreeSet<SeccompAction> = entries.iter().map(|(a, _)| *a).collect();

    if distinct_actions.len() == 1 {
        let action = *distinct_actions.iter().next().expect("non-empty");
        if entries.iter().any(|(_, p)| p.is_none()) {
            out_rules.push(PolicyRule {
                action,
                syscall: nr,
                syscall_name: cname.to_string(),
                predicate: None,
                origin,
            });
        } else {
            for (_, predicate) in entries {
                out_rules.push(PolicyRule {
                    action,
                    syscall: nr,
                    syscall_name: cname.to_string(),
                    predicate,
                    origin: origin.clone(),
                });
            }
        }
        return Ok(());
    }

    // Multiple distinct actions on the same syscall: apply exact libseccomp rule DB precedence.
    let uncond_actions: BTreeSet<SeccompAction> = entries
        .iter()
        .filter(|(_, p)| p.is_none())
        .map(|(a, _)| *a)
        .collect();

    if uncond_actions.len() >= 2 {
        return Err(OciImportError::ConflictingUnconditionalRules {
            syscall: cname.to_string(),
        });
    }

    if let Some(&winning_action) = uncond_actions.iter().next() {
        warnings.push(OciImportWarning::UnconditionalSubsumedConditional {
            syscall: cname.to_string(),
            action: winning_action,
        });
        out_rules.push(PolicyRule {
            action: winning_action,
            syscall: nr,
            syscall_name: cname.to_string(),
            predicate: None,
            origin,
        });
        return Ok(());
    }

    // All entries are conditional across multiple distinct actions: verify pairwise disjointness
    // via budgeted exact 64-bit ArgSet lowering; fail closed on overlap or truncation/budget exhaustion.
    let mut argsets = Vec::with_capacity(entries.len());
    for (_, pred) in &entries {
        let expr = pred.as_ref().expect("conditional entry");
        let Some(set) = expr_to_argset_budgeted(expr, budget) else {
            return Err(OciImportError::AmbiguousPrecedence {
                syscall: cname.to_string(),
            });
        };
        if set.truncated {
            return Err(OciImportError::AmbiguousPrecedence {
                syscall: cname.to_string(),
            });
        }
        argsets.push(set);
    }

    for i in 0..entries.len() {
        for j in (i + 1)..entries.len() {
            if entries[i].0 != entries[j].0 {
                match argsets[i].intersects_budgeted(&argsets[j], budget) {
                    Some(false) => {}
                    Some(true) | None => {
                        return Err(OciImportError::AmbiguousPrecedence {
                            syscall: cname.to_string(),
                        });
                    }
                }
            }
        }
    }

    for (action, predicate) in entries {
        out_rules.push(PolicyRule {
            action,
            syscall: nr,
            syscall_name: cname.to_string(),
            predicate,
            origin: origin.clone(),
        });
    }
    Ok(())
}

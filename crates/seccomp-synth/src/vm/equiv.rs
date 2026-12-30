//! Multi-architecture (`x86_64` + `aarch64`) deterministic cBPF differential VM equivalence
//! tester.
//!
//! Performs preflight verification, constant harvesting, mandatory `AUDIT_ARCH` / x32 ABI-guard
//! verification, syscall / 64-bit high-word / `instruction_pointer` boundary sweeps, and a
//! bounded seeded `SplitMix64` differential probe corpus.
//!
//! # Honest Assurance Contract
//! A passing report (`no_counterexample_found == true`) means zero divergences were observed
//! across `probes_executed` deterministic and seeded probes and all ABI guards decoded to
//! [`KernelRetClass::AlwaysKills`]. It is **bounded differential testing**, not an exhaustive
//! mathematical proof over all \(2^{512}\) `seccomp_data` inputs.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::arch::{
    syscall_number, Arch, AUDIT_ARCH_AARCH64, AUDIT_ARCH_ARM, AUDIT_ARCH_I386, AUDIT_ARCH_X86_64,
    X32_SYSCALL_BIT,
};
use crate::codegen::{compile_bpf_with_options, CompileError, CompileOptions, DispatchStrategy};
use crate::dsl::{
    ArgExpr, DslError, PolicyAst, PolicyRule, SeccompAction, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG, SECCOMP_RET_TRAP,
};
use crate::ir::{CanonicalExpr, CanonicalPolicy};
use crate::oci::{import_oci_seccomp, OciImportError, OciImportOptions, OciSeccomp};
use crate::vm::opcodes::{
    BPF_ABS, BPF_ALU, BPF_IMM, BPF_JA, BPF_JMP, BPF_K, BPF_LD, BPF_LDX, BPF_LEN, BPF_MEM, BPF_MISC,
    BPF_TXA, BPF_W,
};
use crate::vm::{eval_cbpf_unchecked_with_steps, verify_cbpf, VerifyError};
use crate::{SeccompData, SockFilter};

/// Maximum randomized probes allowed per [`check_equivalence`] call (DoS guard).
pub const MAX_EQUIV_SAMPLES: usize = 1_000_000;

/// Linux `SECCOMP_RET_ACTION_FULL` mask (`0xffff_0000`).
const SECCOMP_RET_ACTION_FULL: u32 = 0xffff_0000;
/// Linux `SECCOMP_RET_TRACE` (`0x7ff0_0000`).
const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
/// Linux `SECCOMP_RET_USER_NOTIF` (`0x7fc0_0000`).
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;

const MAX_EXTRA_ARG_SWEEP_SYSCALLS: usize = 64;
const MAX_GENERIC_ARG_VALS: usize = 64;
const DEFAULT_IP: u64 = 0x7fff_0000_1234;

/// Evaluable seccomp filter or policy specification for differential VM testing.
#[derive(Clone, Copy, Debug)]
pub enum EvalTarget<'a> {
    /// Raw classic BPF `sock_filter` slice (verified upfront via [`verify_cbpf`]).
    Cbpf(&'a [SockFilter]),
    /// Raw `.caps` policy AST (evaluated via expanded first-match-wins reference semantics).
    Policy(&'a PolicyAst),
    /// Normalized canonical IR policy.
    Canonical(&'a CanonicalPolicy),
    /// OCI `LinuxSeccomp` profile (validated upfront via [`import_oci_seccomp`] — never panics!).
    Oci(&'a OciSeccomp),
}

/// Linux `kernel/seccomp.c` classification of a raw 32-bit `SECCOMP_RET_*` return word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelRetClass {
    /// `SECCOMP_RET_KILL_PROCESS` (`0x8000_0000`) or `SECCOMP_RET_KILL_THREAD` (`0x0000_0000`).
    AlwaysKills,
    /// `SECCOMP_RET_TRAP` (`0x0003_0000`) or `SECCOMP_RET_ERRNO` (`0x0005_0000`).
    AlwaysBlocks,
    /// `SECCOMP_RET_TRACE` (`0x7ff0_0000`) or `SECCOMP_RET_USER_NOTIF` (`0x7fc0_0000`):
    /// tracer/supervisor may permit execution, so strict ABI-guard checks reject it.
    ConditionallyPermissive,
    /// `SECCOMP_RET_LOG` (`0x7ffc_0000`) or `SECCOMP_RET_ALLOW` (`0x7fff_0000`).
    Permissive,
    /// Unrecognized `SECCOMP_RET_ACTION_FULL` value (kernel default branch kills, flagged as
    /// malformed for strict ABI-guard verification).
    UnknownAction,
}

/// Classifies a raw 32-bit `SECCOMP_RET_*` return word per Linux `kernel/seccomp.c`.
pub const fn decode_kernel_seccomp_action(ret: u32) -> KernelRetClass {
    match ret & SECCOMP_RET_ACTION_FULL {
        SECCOMP_RET_KILL_PROCESS | SECCOMP_RET_KILL_THREAD => KernelRetClass::AlwaysKills,
        SECCOMP_RET_TRAP | SECCOMP_RET_ERRNO => KernelRetClass::AlwaysBlocks,
        SECCOMP_RET_TRACE | SECCOMP_RET_USER_NOTIF => KernelRetClass::ConditionallyPermissive,
        SECCOMP_RET_LOG | SECCOMP_RET_ALLOW => KernelRetClass::Permissive,
        _ => KernelRetClass::UnknownAction,
    }
}

/// Probe corpus category that triggered a counterexample.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeCategory {
    /// Foreign or compat `AUDIT_ARCH_*` check (e.g. `AUDIT_ARCH_I386`, `AUDIT_ARCH_ARM`, opposite 64-bit arch).
    WrongArchGuard,
    /// `x86_64` `__X32_SYSCALL_BIT` (`nr >= 0x4000_0000`) or negative `nr` ABI guard.
    X32AbiGuard,
    /// Syscall number boundary probe (`nr - 1`, `nr`, `nr + 1`, landmark syscalls `0..=462`).
    SyscallBoundary,
    /// 64-bit argument boundary, bitmask, and high-word (`v ^ (1 << 32)`) spoofing probe.
    ArgBoundaryAndHighWord,
    /// `seccomp_data.instruction_pointer` (offsets `8` / `12`) boundary and harvested-constant sweep.
    InstructionPointerBoundary,
    /// Deterministic seeded `SplitMix64` differential probe.
    SeededRandom,
}

/// First-found concrete `SeccompData` input where `lhs` and `rhs` diverged (or ABI guard failed).
/// Note: first-found, not guaranteed minimal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivalenceCounterexample {
    /// Probe category that surfaced this counterexample.
    pub category: ProbeCategory,
    /// Syscall number (`seccomp_data.nr`).
    pub nr: i32,
    /// Audit architecture (`seccomp_data.arch`).
    pub arch: u32,
    /// Instruction pointer (`seccomp_data.instruction_pointer`).
    pub instruction_pointer: u64,
    /// Register argument tuple (`seccomp_data.args`).
    pub args: [u64; 6],
    /// 32-bit `SECCOMP_RET_*` returned by `lhs`.
    pub lhs_action: u32,
    /// 32-bit `SECCOMP_RET_*` returned by `rhs`.
    pub rhs_action: u32,
    /// Executed cBPF steps for `lhs` (`Some` only for [`EvalTarget::Cbpf`]).
    pub lhs_steps: Option<usize>,
    /// Executed cBPF steps for `rhs` (`Some` only for [`EvalTarget::Cbpf`]).
    pub rhs_steps: Option<usize>,
}

/// Executed cBPF step telemetry accumulated across differential probes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepComparisonStats {
    /// Maximum cBPF steps executed by `lhs` on any probe (`0` if non-cBPF).
    pub lhs_max_steps: usize,
    /// Maximum cBPF steps executed by `rhs` on any probe (`0` if non-cBPF).
    pub rhs_max_steps: usize,
    /// Total cBPF steps executed by `lhs` across all probes (`0` if non-cBPF).
    pub lhs_total_steps: u64,
    /// Total cBPF steps executed by `rhs` across all probes (`0` if non-cBPF).
    pub rhs_total_steps: u64,
}

/// Result of multi-arch differential VM equivalence testing.
///
/// `no_counterexample_found == true` means zero mismatches across `probes_executed` deterministic
/// and seeded probes (not an exhaustive mathematical proof over all \(2^{512}\) inputs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivalenceReport {
    /// Target architecture tested.
    pub arch: Arch,
    /// Seed used for the deterministic `SplitMix64` probe phase.
    pub seed: u64,
    /// `true` iff every executed probe matched and all required ABI guards passed.
    pub no_counterexample_found: bool,
    /// `true` iff `options.require_abi_guards` was enabled and all mandatory foreign-arch and
    /// x32 ABI-guard probes passed.
    pub abi_guards_verified: bool,
    /// Total number of `SeccompData` probes executed prior to completion or first mismatch.
    pub probes_executed: usize,
    /// First-found counterexample if any probe diverged or failed an ABI guard.
    pub mismatch: Option<EquivalenceCounterexample>,
    /// Executed cBPF step statistics across probed inputs.
    pub step_stats: StepComparisonStats,
}

impl EquivalenceReport {
    /// Formats this differential equivalence report as honest human-readable terminal text.
    pub fn to_text(&self) -> String {
        if self.no_counterexample_found {
            let abi_note = if self.abi_guards_verified {
                "ABI guards verified"
            } else {
                "ABI guards not required"
            };
            format!(
                "PASS: no counterexample found in {} probes (arch={}, seed={:#x}); {}\n",
                self.probes_executed, self.arch, self.seed, abi_note
            )
        } else if let Some(ref cx) = self.mismatch {
            format!(
                "FAIL: counterexample found after {} probes (arch={}, seed={:#x}, category={:?})\n  nr={} (0x{:x}) arch={:#x} ip={:#x} args={:?}\n  lhs={:#010x} ({:?}) rhs={:#010x} ({:?})\n",
                self.probes_executed,
                self.arch,
                self.seed,
                cx.category,
                cx.nr,
                cx.nr as u32,
                cx.arch,
                cx.instruction_pointer,
                cx.args,
                cx.lhs_action,
                decode_kernel_seccomp_action(cx.lhs_action),
                cx.rhs_action,
                decode_kernel_seccomp_action(cx.rhs_action),
            )
        } else {
            format!(
                "FAIL: differential check failed after {} probes (arch={}, seed={:#x})\n",
                self.probes_executed, self.arch, self.seed
            )
        }
    }

    /// Serializes this report as pretty-printed JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Serializes a multi-strategy equivalence report list as pretty-printed JSON.
pub fn strategy_reports_to_json(
    arch: Arch,
    reports: &[(DispatchStrategy, EquivalenceReport)],
) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Entry<'a> {
        strategy: DispatchStrategy,
        report: &'a EquivalenceReport,
    }
    #[derive(Serialize)]
    struct MultiReport<'a> {
        arch: Arch,
        all_passed: bool,
        strategies: Vec<Entry<'a>>,
    }
    let all_passed = reports
        .iter()
        .all(|(_, r)| r.no_counterexample_found && r.abi_guards_verified);
    let doc = MultiReport {
        arch,
        all_passed,
        strategies: reports
            .iter()
            .map(|(s, r)| Entry {
                strategy: *s,
                report: r,
            })
            .collect(),
    };
    serde_json::to_string_pretty(&doc)
}

/// Configuration options for [`check_equivalence`] and [`check_all_strategies_equivalent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EquivalenceOptions {
    /// Target 64-bit Linux architecture.
    pub arch: Arch,
    /// Deterministic PRNG seed for the randomized differential phase.
    pub seed: u64,
    /// Number of seeded random probes to execute (capped at [`MAX_EQUIV_SAMPLES`]; default `10_000`).
    pub random_samples: usize,
    /// Require foreign `AUDIT_ARCH` and `x86_64` `__X32_SYSCALL_BIT` probes to decode to
    /// [`KernelRetClass::AlwaysKills`] (default `true`).
    pub require_abi_guards: bool,
}

impl EquivalenceOptions {
    /// Creates default equivalence testing options for `arch` (`10_000` seeded probes, strict
    /// ABI guards enabled).
    pub const fn new(arch: Arch) -> Self {
        Self {
            arch,
            seed: 0x5ecc_0002_0000_0001,
            random_samples: 10_000,
            require_abi_guards: true,
        }
    }
}

/// Errors returned during differential equivalence preflight or compilation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EquivalenceError {
    /// Raw cBPF program failed `verify_cbpf` preflight verification.
    #[error("cBPF preflight verification failed: {0}")]
    Verify(#[from] VerifyError),
    /// `.caps` policy expansion failed.
    #[error(transparent)]
    Dsl(#[from] DslError),
    /// OCI `seccomp.json` profile failed preflight import validation.
    #[error(transparent)]
    OciImport(#[from] OciImportError),
    /// Strategy compilation failed during [`check_all_strategies_equivalent`].
    #[error(transparent)]
    Compile(#[from] CompileError),
    /// Requested `random_samples` exceeded [`MAX_EQUIV_SAMPLES`].
    #[error("requested {requested} samples exceeds MAX_EQUIV_SAMPLES ({max})")]
    TooManySamples {
        /// Requested sample count.
        requested: usize,
        /// Hard cap (`1_000_000`).
        max: usize,
    },
    /// Policy target architecture does not match `options.arch`.
    #[error("target architecture {actual} does not match requested {expected}")]
    ArchMismatch {
        /// Requested verification architecture.
        expected: Arch,
        /// Architecture declared by target policy.
        actual: Arch,
    },
}

enum PreparedTarget<'a> {
    Cbpf(&'a [SockFilter]),
    ExpandedPolicy {
        arch: Arch,
        default_action: SeccompAction,
        rules: Vec<PolicyRule>,
    },
    Canonical(&'a CanonicalPolicy),
    OwnedCanonical(CanonicalPolicy),
}

impl<'a> PreparedTarget<'a> {
    fn prepare(target: EvalTarget<'a>, arch: Arch) -> Result<Self, EquivalenceError> {
        match target {
            EvalTarget::Cbpf(insns) => {
                verify_cbpf(insns)?;
                Ok(Self::Cbpf(insns))
            }
            EvalTarget::Policy(policy) => {
                if policy.arch != arch {
                    return Err(EquivalenceError::ArchMismatch {
                        expected: arch,
                        actual: policy.arch,
                    });
                }
                let rules = policy.expand_capabilities()?;
                Ok(Self::ExpandedPolicy {
                    arch: policy.arch,
                    default_action: policy.default_action,
                    rules,
                })
            }
            EvalTarget::Canonical(canon) => {
                if canon.arch != arch {
                    return Err(EquivalenceError::ArchMismatch {
                        expected: arch,
                        actual: canon.arch,
                    });
                }
                Ok(Self::Canonical(canon))
            }
            EvalTarget::Oci(spec) => {
                let imported = import_oci_seccomp(spec, &OciImportOptions::new(arch))?;
                Ok(Self::OwnedCanonical(imported.canonical))
            }
        }
    }

    fn eval(&self, data: &SeccompData) -> (u32, Option<usize>) {
        match self {
            Self::Cbpf(insns) => {
                let (ret, steps) = eval_cbpf_unchecked_with_steps(insns, data);
                (ret, Some(steps))
            }
            Self::ExpandedPolicy {
                arch,
                default_action,
                rules,
            } => {
                if data.arch != arch.audit_arch() {
                    return (SECCOMP_RET_KILL_PROCESS, None);
                }
                let nr_u32 = data.nr as u32;
                if arch.has_x32_abi() && nr_u32 >= X32_SYSCALL_BIT {
                    return (SECCOMP_RET_KILL_PROCESS, None);
                }
                for rule in rules {
                    if rule.syscall == nr_u32
                        && rule.predicate.as_ref().is_none_or(|p| p.eval(&data.args))
                    {
                        return (rule.action.to_ret_u32(), None);
                    }
                }
                (default_action.to_ret_u32(), None)
            }
            Self::Canonical(canon) => (canon.eval(data), None),
            Self::OwnedCanonical(canon) => (canon.eval(data), None),
        }
    }
}

struct Harvested {
    syscalls: Vec<u32>,
    landmarks: Vec<u32>,
    predicated_syscalls: Vec<u32>,
    arg_constants: Vec<u64>,
    per_arg: [Vec<u64>; 6],
    ip_constants: Vec<u64>,
    ip_lo_constants: Vec<u32>,
    ip_hi_constants: Vec<u32>,
}

const SECURITY_LANDMARK_CONSTANTS: &[u64] = &[
    0,
    1,
    0x2,
    0x4,
    0x6,
    0x5401,
    0x5412,
    0x1_0000_5412,
    0x1000_0000,
    0xffff_ffff,
    0x1_0000_0000,
    u64::MAX,
];

fn is_abi_guard_const(k: u32) -> bool {
    matches!(
        k,
        AUDIT_ARCH_X86_64 | AUDIT_ARCH_AARCH64 | AUDIT_ARCH_I386 | AUDIT_ARCH_ARM | X32_SYSCALL_BIT
    )
}

#[derive(Default)]
struct HarvestSets {
    nrs: BTreeSet<u32>,
    predicated_nrs: BTreeSet<u32>,
    arg_consts: BTreeSet<u64>,
    per_arg: [BTreeSet<u64>; 6],
    ip_consts: BTreeSet<u64>,
    ip_lo: BTreeSet<u32>,
    ip_hi: BTreeSet<u32>,
}

impl Harvested {
    fn from_targets(arch: Arch, lhs: &PreparedTarget<'_>, rhs: &PreparedTarget<'_>) -> Self {
        let mut sets = HarvestSets::default();

        collect_target_constants(arch, lhs, &mut sets);
        collect_target_constants(arch, rhs, &mut sets);

        // Landmark syscalls across Linux 6.8 x86_64 and aarch64 (always retained, never dropped).
        let mut landmark_set: BTreeSet<u32> = BTreeSet::new();
        for landmark_name in [
            "read",
            "write",
            "ioctl",
            "mmap",
            "mprotect",
            "clone",
            "clone3",
            "unshare",
            "ptrace",
            "bpf",
            "io_uring_setup",
            "userfaultfd",
            "mount",
            "open_by_handle_at",
            "getpid",
        ] {
            if let Some(nr) = syscall_number(arch, landmark_name) {
                landmark_set.insert(nr);
            }
        }
        landmark_set.insert(0);
        landmark_set.insert(461);
        landmark_set.insert(462);

        sets.nrs.extend(landmark_set.iter().copied());
        sets.arg_consts
            .extend(SECURITY_LANDMARK_CONSTANTS.iter().copied());

        Self {
            syscalls: sets.nrs.into_iter().collect(),
            landmarks: landmark_set.into_iter().collect(),
            predicated_syscalls: sets.predicated_nrs.into_iter().collect(),
            arg_constants: sets.arg_consts.into_iter().collect(),
            per_arg: std::array::from_fn(|i| sets.per_arg[i].iter().copied().collect()),
            ip_constants: sets.ip_consts.into_iter().collect(),
            ip_lo_constants: sets.ip_lo.into_iter().collect(),
            ip_hi_constants: sets.ip_hi.into_iter().collect(),
        }
    }
}

fn collect_target_constants(arch: Arch, target: &PreparedTarget<'_>, sets: &mut HarvestSets) {
    match target {
        PreparedTarget::Cbpf(insns) => {
            let mut last_abs_off: Option<u32> = None;
            let mut has_ip_load = false;
            let mut all_data_immediates: BTreeSet<u32> = BTreeSet::new();

            for insn in *insns {
                let code = insn.code;
                if code == (BPF_LD | BPF_W | BPF_ABS) {
                    last_abs_off = Some(insn.k);
                    if insn.k == 8 || insn.k == 12 {
                        has_ip_load = true;
                    }
                    continue;
                }
                if code == (BPF_LD | BPF_IMM) || code == (BPF_LDX | BPF_W | BPF_IMM) {
                    let k = insn.k;
                    all_data_immediates.insert(k);
                    if code == (BPF_LD | BPF_IMM) {
                        last_abs_off = None;
                    }
                    if k > 465 && !is_abi_guard_const(k) {
                        sets.arg_consts.insert(u64::from(k));
                        sets.ip_consts.insert(u64::from(k));
                    }
                    continue;
                }
                if code == (BPF_LD | BPF_W | BPF_LEN)
                    || code == (BPF_LD | BPF_MEM)
                    || code == (BPF_MISC | BPF_TXA)
                {
                    last_abs_off = None;
                    continue;
                }

                let cls = code & 0x07;
                let src = code & 0x08;
                let is_cond_jmp_k = cls == BPF_JMP && src == BPF_K && code != (BPF_JMP | BPF_JA);
                let is_alu_k = cls == BPF_ALU && src == BPF_K;
                if !is_cond_jmp_k && !is_alu_k {
                    continue;
                }

                let k = insn.k;
                all_data_immediates.insert(k);
                match last_abs_off {
                    Some(0) => {
                        // Syscall number dispatch immediate: keep separate from arg/IP constants.
                        if k <= 465 || (!arch.has_x32_abi() && k < 0x1000) {
                            sets.nrs.insert(k);
                        }
                    }
                    Some(4) => {
                        // seccomp_data.arch immediate: handled by ABI-guard probes.
                    }
                    Some(8) => {
                        sets.ip_lo.insert(k);
                        sets.ip_consts.insert(u64::from(k));
                    }
                    Some(12) => {
                        sets.ip_hi.insert(k);
                        sets.ip_consts.insert(u64::from(k));
                    }
                    Some(off) if (16..64).contains(&off) => {
                        let arg_idx = ((off - 16) / 8) as usize;
                        let is_hi = ((off - 16) % 8) == 4;
                        if is_hi {
                            let shifted = u64::from(k) << 32;
                            sets.per_arg[arg_idx].insert(shifted);
                            sets.arg_consts.insert(shifted);
                            sets.arg_consts.insert(u64::from(k));
                        } else {
                            sets.per_arg[arg_idx].insert(u64::from(k));
                            sets.arg_consts.insert(u64::from(k));
                        }
                        if k > 465 && !is_abi_guard_const(k) {
                            sets.ip_consts.insert(u64::from(k));
                        }
                    }
                    _ => {
                        if k <= 465 {
                            sets.nrs.insert(k);
                        } else if !is_abi_guard_const(k) {
                            sets.arg_consts.insert(u64::from(k));
                            sets.ip_consts.insert(u64::from(k));
                        }
                    }
                }
            }

            // If this cBPF program inspects `instruction_pointer` (offsets 8 or 12), include every
            // distinct data immediate without truncation so obfuscated or scratch-routed IP checks
            // are always probed.
            if has_ip_load {
                for k in all_data_immediates {
                    sets.ip_consts.insert(u64::from(k));
                }
            }
        }
        PreparedTarget::ExpandedPolicy { rules, .. } => {
            for rule in rules {
                sets.nrs.insert(rule.syscall);
                if let Some(ref expr) = rule.predicate {
                    sets.predicated_nrs.insert(rule.syscall);
                    collect_arg_expr_constants(expr, &mut sets.arg_consts, &mut sets.per_arg);
                }
            }
        }
        PreparedTarget::Canonical(canon) => {
            collect_canonical_constants(canon, sets);
        }
        PreparedTarget::OwnedCanonical(canon) => {
            collect_canonical_constants(canon, sets);
        }
    }
}

fn collect_arg_expr_constants(
    expr: &ArgExpr,
    consts: &mut BTreeSet<u64>,
    per_arg: &mut [BTreeSet<u64>; 6],
) {
    match expr {
        ArgExpr::Cmp(c) => {
            consts.insert(c.value);
            if (c.arg as usize) < 6 {
                per_arg[c.arg as usize].insert(c.value);
            }
        }
        ArgExpr::MaskedEq { arg, mask, value } | ArgExpr::MaskedNe { arg, mask, value } => {
            consts.insert(*mask);
            consts.insert(*value);
            if (*arg as usize) < 6 {
                per_arg[*arg as usize].insert(*mask);
                per_arg[*arg as usize].insert(*value);
            }
        }
        ArgExpr::And(a, b) | ArgExpr::Or(a, b) => {
            collect_arg_expr_constants(a, consts, per_arg);
            collect_arg_expr_constants(b, consts, per_arg);
        }
        ArgExpr::Not(inner) => collect_arg_expr_constants(inner, consts, per_arg),
    }
}

fn collect_canonical_constants(canon: &CanonicalPolicy, sets: &mut HarvestSets) {
    for (&nr, chain) in &canon.syscalls {
        sets.nrs.insert(nr);
        for rule in chain {
            if let Some(ref pred) = rule.predicate {
                sets.predicated_nrs.insert(nr);
                collect_canonical_expr_constants(pred, &mut sets.arg_consts, &mut sets.per_arg);
            }
        }
    }
}

fn collect_canonical_expr_constants(
    expr: &CanonicalExpr,
    consts: &mut BTreeSet<u64>,
    per_arg: &mut [BTreeSet<u64>; 6],
) {
    match expr {
        CanonicalExpr::Cmp(c) => {
            consts.insert(c.value);
            if (c.arg as usize) < 6 {
                per_arg[c.arg as usize].insert(c.value);
            }
        }
        CanonicalExpr::MaskedEq { arg, mask, value }
        | CanonicalExpr::MaskedNe { arg, mask, value } => {
            consts.insert(*mask);
            consts.insert(*value);
            if (*arg as usize) < 6 {
                per_arg[*arg as usize].insert(*mask);
                per_arg[*arg as usize].insert(*value);
            }
        }
        CanonicalExpr::And(items) | CanonicalExpr::Or(items) => {
            for item in items {
                collect_canonical_expr_constants(item, consts, per_arg);
            }
        }
    }
}

/// Runs deterministic multi-arch differential VM equivalence testing between `lhs` and `rhs`.
pub fn check_equivalence(
    lhs: EvalTarget<'_>,
    rhs: EvalTarget<'_>,
    options: EquivalenceOptions,
) -> Result<EquivalenceReport, EquivalenceError> {
    if options.random_samples > MAX_EQUIV_SAMPLES {
        return Err(EquivalenceError::TooManySamples {
            requested: options.random_samples,
            max: MAX_EQUIV_SAMPLES,
        });
    }

    let prep_lhs = PreparedTarget::prepare(lhs, options.arch)?;
    let prep_rhs = PreparedTarget::prepare(rhs, options.arch)?;
    let harvested = Harvested::from_targets(options.arch, &prep_lhs, &prep_rhs);

    let mut runner = ProbeRunner {
        lhs: &prep_lhs,
        rhs: &prep_rhs,
        arch: options.arch,
        seed: options.seed,
        probes_executed: 0,
        step_stats: StepComparisonStats::default(),
    };

    // Phase 1A: Foreign AUDIT_ARCH kill probes.
    let mut foreign_arches: Vec<u32> = options.arch.compat_audit_arches().to_vec();
    foreign_arches.push(0);
    foreign_arches.push(u32::MAX);
    let abi_nrs = [
        0i32,
        1,
        syscall_number(options.arch, "getpid").unwrap_or(39) as i32,
        syscall_number(options.arch, "clone").unwrap_or(56) as i32,
        syscall_number(options.arch, "ioctl").unwrap_or(16) as i32,
    ];
    for &farch in &foreign_arches {
        for &nr in &abi_nrs {
            let data = SeccompData {
                nr,
                arch: farch,
                instruction_pointer: DEFAULT_IP,
                args: [0; 6],
            };
            if let Some(cx) = runner.probe(
                ProbeCategory::WrongArchGuard,
                &data,
                options.require_abi_guards,
            ) {
                return Ok(runner.finish_mismatch(cx, false));
            }
        }
    }

    // Phase 1B: x86_64 __X32_SYSCALL_BIT kill probes + non-kill boundary probes.
    let native_arch = options.arch.audit_arch();
    match options.arch {
        Arch::X86_64 => {
            for nr in [
                X32_SYSCALL_BIT as i32,
                (X32_SYSCALL_BIT | 1) as i32,
                (X32_SYSCALL_BIT | 39) as i32,
                -1i32,
                i32::MIN,
            ] {
                let data = SeccompData {
                    nr,
                    arch: native_arch,
                    instruction_pointer: DEFAULT_IP,
                    args: [0; 6],
                };
                if let Some(cx) = runner.probe(
                    ProbeCategory::X32AbiGuard,
                    &data,
                    options.require_abi_guards,
                ) {
                    return Ok(runner.finish_mismatch(cx, false));
                }
            }
            // Non-kill boundary probe: nr = X32_SYSCALL_BIT - 1 (0x3fff_ffff).
            let boundary = SeccompData {
                nr: (X32_SYSCALL_BIT - 1) as i32,
                arch: native_arch,
                instruction_pointer: DEFAULT_IP,
                args: [0; 6],
            };
            if let Some(cx) = runner.probe(ProbeCategory::X32AbiGuard, &boundary, false) {
                return Ok(runner.finish_mismatch(cx, options.require_abi_guards));
            }
        }
        Arch::Aarch64 => {
            // aarch64 has no x32 ABI: high nr / 0x4000_0000 / -1 must match lhs == rhs without
            // spurious kill requirement.
            for nr in [63i32, 64, 220, 222, 425, 435, 461, 462, 0x4000_0000, -1i32] {
                let data = SeccompData {
                    nr,
                    arch: native_arch,
                    instruction_pointer: DEFAULT_IP,
                    args: [0; 6],
                };
                if let Some(cx) = runner.probe(ProbeCategory::SyscallBoundary, &data, false) {
                    return Ok(runner.finish_mismatch(cx, options.require_abi_guards));
                }
            }
        }
    }

    // Phase 2A: Syscall number boundary corpus (`nr - 1`, `nr`, `nr + 1`) across all harvested
    // syscalls and Linux 6.8 landmarks.
    let mut nr_boundary_set: BTreeSet<i32> = BTreeSet::new();
    for &nr in &harvested.syscalls {
        if nr > 0 {
            nr_boundary_set.insert((nr - 1) as i32);
        }
        nr_boundary_set.insert(nr as i32);
        if !options.arch.has_x32_abi() || nr + 1 < X32_SYSCALL_BIT {
            nr_boundary_set.insert((nr + 1) as i32);
        }
    }
    for nr in nr_boundary_set {
        let data = SeccompData {
            nr,
            arch: native_arch,
            instruction_pointer: DEFAULT_IP,
            args: [0; 6],
        };
        if let Some(cx) = runner.probe(ProbeCategory::SyscallBoundary, &data, false) {
            return Ok(runner.finish_mismatch(cx, options.require_abi_guards));
        }
    }

    // Phase 2B: 64-bit argument boundary & high-word spoofing corpus.
    let mut expanded_vals: BTreeSet<u64> = BTreeSet::new();
    for &v in &harvested.arg_constants {
        for cand in [
            0u64,
            1,
            v.wrapping_sub(1),
            v,
            v.wrapping_add(1),
            v ^ (1u64 << 32),
            v | 0x1_0000_0000,
            0xffff_ffff,
            u64::MAX,
        ] {
            expanded_vals.insert(cand);
        }
    }
    let arg_probe_vals: Vec<u64> = expanded_vals.into_iter().collect();
    // Bounded generic fallback values for unpredicated argument slots, always retaining landmarks.
    let mut generic_arg_set: BTreeSet<u64> = SECURITY_LANDMARK_CONSTANTS.iter().copied().collect();
    generic_arg_set.extend(arg_probe_vals.iter().copied().take(MAX_GENERIC_ARG_VALS));
    let generic_arg_vals: Vec<u64> = generic_arg_set.into_iter().collect();
    let base_tuple: [u64; 6] =
        std::array::from_fn(|i| harvested.per_arg[i].first().copied().unwrap_or(0));

    let mut arg_sweep_nrs: BTreeSet<u32> = BTreeSet::new();
    arg_sweep_nrs.extend(harvested.predicated_syscalls.iter().copied());
    arg_sweep_nrs.extend(harvested.landmarks.iter().copied());
    arg_sweep_nrs.extend(
        harvested
            .syscalls
            .iter()
            .copied()
            .take(MAX_EXTRA_ARG_SWEEP_SYSCALLS),
    );

    for nr in arg_sweep_nrs {
        for arg_idx in 0..6usize {
            let specific = &harvested.per_arg[arg_idx];
            if !specific.is_empty() {
                for &v in specific {
                    for cand in [
                        v.wrapping_sub(1),
                        v,
                        v.wrapping_add(1),
                        v ^ (1u64 << 32),
                        v | 0x1_0000_0000,
                    ] {
                        let mut args0 = [0u64; 6];
                        args0[arg_idx] = cand;
                        let data0 = SeccompData {
                            nr: nr as i32,
                            arch: native_arch,
                            instruction_pointer: DEFAULT_IP,
                            args: args0,
                        };
                        if let Some(cx) =
                            runner.probe(ProbeCategory::ArgBoundaryAndHighWord, &data0, false)
                        {
                            return Ok(runner.finish_mismatch(cx, options.require_abi_guards));
                        }
                        if base_tuple != [0; 6] {
                            let mut args_b = base_tuple;
                            args_b[arg_idx] = cand;
                            let data_b = SeccompData {
                                nr: nr as i32,
                                arch: native_arch,
                                instruction_pointer: DEFAULT_IP,
                                args: args_b,
                            };
                            if let Some(cx) =
                                runner.probe(ProbeCategory::ArgBoundaryAndHighWord, &data_b, false)
                            {
                                return Ok(runner.finish_mismatch(cx, options.require_abi_guards));
                            }
                        }
                    }
                }
            } else {
                for &cand in &generic_arg_vals {
                    let mut args = [0u64; 6];
                    args[arg_idx] = cand;
                    let data = SeccompData {
                        nr: nr as i32,
                        arch: native_arch,
                        instruction_pointer: DEFAULT_IP,
                        args,
                    };
                    if let Some(cx) =
                        runner.probe(ProbeCategory::ArgBoundaryAndHighWord, &data, false)
                    {
                        return Ok(runner.finish_mismatch(cx, options.require_abi_guards));
                    }
                }
            }
        }
    }

    // Phase 2C: `instruction_pointer` boundary + complete harvested-constant sweep (offsets 8/12).
    let mut ip_vals: BTreeSet<u64> = BTreeSet::from([
        0u64,
        0x1000,
        DEFAULT_IP,
        0xffff_ffff,
        0x1_0000_0000,
        u64::MAX,
    ]);
    for &lo in &harvested.ip_lo_constants {
        let u = u64::from(lo);
        ip_vals.insert(u);
        ip_vals.insert(u.wrapping_sub(1));
        ip_vals.insert(u.wrapping_add(1));
        ip_vals.insert((DEFAULT_IP & 0xffff_ffff_0000_0000) | u);
    }
    for &hi in &harvested.ip_hi_constants {
        let u = u64::from(hi) << 32;
        ip_vals.insert(u);
        ip_vals.insert(u64::from(hi.wrapping_sub(1)) << 32);
        ip_vals.insert(u64::from(hi.wrapping_add(1)) << 32);
        ip_vals.insert(u | (DEFAULT_IP & 0xffff_ffff));
    }
    if !harvested.ip_lo_constants.is_empty()
        && !harvested.ip_hi_constants.is_empty()
        && harvested
            .ip_lo_constants
            .len()
            .saturating_mul(harvested.ip_hi_constants.len())
            <= 256
    {
        for &hi in &harvested.ip_hi_constants {
            for &lo in &harvested.ip_lo_constants {
                ip_vals.insert((u64::from(hi) << 32) | u64::from(lo));
            }
        }
    }
    for &c in &harvested.ip_constants {
        ip_vals.insert(c);
        ip_vals.insert(c.wrapping_sub(1));
        ip_vals.insert(c.wrapping_add(1));
        ip_vals.insert(c << 32);
        ip_vals.insert((c << 32) | (c & 0xffff_ffff));
    }

    // Probe both typically-allowed and typically-denied landmarks (plus low/high harvested syscalls)
    // so IP-conditioned allow AND deny backdoors are caught regardless of policy density.
    let mut ip_syscall_set: BTreeSet<i32> = BTreeSet::new();
    for &nr in &harvested.landmarks {
        ip_syscall_set.insert(nr as i32);
    }
    for &nr in harvested.syscalls.iter().take(4) {
        ip_syscall_set.insert(nr as i32);
    }
    for &nr in harvested.syscalls.iter().rev().take(4) {
        ip_syscall_set.insert(nr as i32);
    }
    for ip in ip_vals {
        for &nr in &ip_syscall_set {
            let data = SeccompData {
                nr,
                arch: native_arch,
                instruction_pointer: ip,
                args: [0; 6],
            };
            if let Some(cx) = runner.probe(ProbeCategory::InstructionPointerBoundary, &data, false)
            {
                return Ok(runner.finish_mismatch(cx, options.require_abi_guards));
            }
        }
    }

    // Phase 3: Seeded SplitMix64 differential corpus.
    let mut rng = SplitMix64::new(options.seed);
    for _ in 0..options.random_samples {
        let nr = if !harvested.syscalls.is_empty() && (rng.next_u64() & 1) == 0 {
            let idx = (rng.next_u64() as usize) % harvested.syscalls.len();
            harvested.syscalls[idx] as i32
        } else {
            (rng.next_u64() % 466) as i32
        };

        let mut args = [0u64; 6];
        for (i, slot) in args.iter_mut().enumerate() {
            let pick = rng.next_u64();
            if (pick & 1) == 0 {
                if !harvested.per_arg[i].is_empty() && (pick & 2) == 0 {
                    let base = harvested.per_arg[i]
                        [(rng.next_u64() as usize) % harvested.per_arg[i].len()];
                    *slot = perturb_u64(base, rng.next_u64());
                } else if !arg_probe_vals.is_empty() {
                    *slot = arg_probe_vals[(rng.next_u64() as usize) % arg_probe_vals.len()];
                }
            } else {
                *slot = rng.next_u64();
            }
        }

        let ip = if (rng.next_u64() & 3) == 0 {
            rng.next_u64()
        } else {
            DEFAULT_IP
        };

        let data = SeccompData {
            nr,
            arch: native_arch,
            instruction_pointer: ip,
            args,
        };
        if let Some(cx) = runner.probe(ProbeCategory::SeededRandom, &data, false) {
            return Ok(runner.finish_mismatch(cx, options.require_abi_guards));
        }
    }

    Ok(EquivalenceReport {
        arch: options.arch,
        seed: options.seed,
        no_counterexample_found: true,
        abi_guards_verified: options.require_abi_guards,
        probes_executed: runner.probes_executed,
        mismatch: None,
        step_stats: runner.step_stats,
    })
}

/// Compiles `policy` under [`DispatchStrategy::BalancedBst`],
/// [`DispatchStrategy::WeightedOptimalBst`], and [`DispatchStrategy::Linear`] and differentially
/// tests all three against `policy` on `policy.arch`.
pub fn check_all_strategies_equivalent(
    policy: &PolicyAst,
    mut options: EquivalenceOptions,
) -> Result<Vec<(DispatchStrategy, EquivalenceReport)>, EquivalenceError> {
    options.arch = policy.arch;
    let strategies = [
        DispatchStrategy::BalancedBst,
        DispatchStrategy::WeightedOptimalBst,
        DispatchStrategy::Linear,
    ];
    let mut reports = Vec::with_capacity(strategies.len());
    for strat in strategies {
        let insns = compile_bpf_with_options(policy, CompileOptions::with_strategy(strat))?;
        let rep = check_equivalence(
            EvalTarget::Cbpf(&insns),
            EvalTarget::Policy(policy),
            options,
        )?;
        reports.push((strat, rep));
    }
    Ok(reports)
}

struct ProbeRunner<'a> {
    lhs: &'a PreparedTarget<'a>,
    rhs: &'a PreparedTarget<'a>,
    arch: Arch,
    seed: u64,
    probes_executed: usize,
    step_stats: StepComparisonStats,
}

impl ProbeRunner<'_> {
    fn probe(
        &mut self,
        category: ProbeCategory,
        data: &SeccompData,
        require_always_kills: bool,
    ) -> Option<EquivalenceCounterexample> {
        self.probes_executed += 1;
        let (lhs_action, lhs_steps) = self.lhs.eval(data);
        let (rhs_action, rhs_steps) = self.rhs.eval(data);

        if let Some(s) = lhs_steps {
            self.step_stats.lhs_max_steps = self.step_stats.lhs_max_steps.max(s);
            self.step_stats.lhs_total_steps =
                self.step_stats.lhs_total_steps.saturating_add(s as u64);
        }
        if let Some(s) = rhs_steps {
            self.step_stats.rhs_max_steps = self.step_stats.rhs_max_steps.max(s);
            self.step_stats.rhs_total_steps =
                self.step_stats.rhs_total_steps.saturating_add(s as u64);
        }

        let kill_ok = !require_always_kills
            || (decode_kernel_seccomp_action(lhs_action) == KernelRetClass::AlwaysKills
                && decode_kernel_seccomp_action(rhs_action) == KernelRetClass::AlwaysKills);

        if lhs_action != rhs_action || !kill_ok {
            Some(EquivalenceCounterexample {
                category,
                nr: data.nr,
                arch: data.arch,
                instruction_pointer: data.instruction_pointer,
                args: data.args,
                lhs_action,
                rhs_action,
                lhs_steps,
                rhs_steps,
            })
        } else {
            None
        }
    }

    fn finish_mismatch(
        self,
        cx: EquivalenceCounterexample,
        abi_guards_verified: bool,
    ) -> EquivalenceReport {
        EquivalenceReport {
            arch: self.arch,
            seed: self.seed,
            no_counterexample_found: false,
            abi_guards_verified,
            probes_executed: self.probes_executed,
            mismatch: Some(cx),
            step_stats: self.step_stats,
        }
    }
}

fn perturb_u64(base: u64, selector: u64) -> u64 {
    match selector % 6 {
        0 => base,
        1 => base.wrapping_sub(1),
        2 => base.wrapping_add(1),
        3 => base ^ (1u64 << 32),
        4 => base | 0x1_0000_0000,
        _ => base ^ (1u64 << (selector % 64)),
    }
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

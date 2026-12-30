//! Balanced-BST `sock_filter` cBPF compiler with mandatory `AUDIT_ARCH` and x32 guards.

mod bst;
mod emit;
mod predicates;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::arch::{Arch, X32_SYSCALL_BIT};
use crate::dsl::{DslError, PolicyAst, PolicyRule, SECCOMP_RET_KILL_PROCESS};
use crate::ir::{normalize_policy, CanonicalPolicy};
use crate::vm::opcodes::{BPF_JEQ, BPF_JGE, BPF_JMP, BPF_K};
use crate::vm::VerifyError;
use crate::SockFilter;

use self::bst::{
    build_intervals, emit_balanced_bst, emit_linear_dispatch, emit_weighted_optimal_bst,
};
use self::emit::RevEmitter;

/// Syscall dispatch strategy used by [`compile_bpf_with_options`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchStrategy {
    /// Weighted Optimal BST when `policy.weights` is non-empty, else Balanced BST.
    #[default]
    Auto,
    /// Unweighted `O(log2 N)` interval-coalescing balanced BST.
    BalancedBst,
    /// Call-frequency weighted Optimal BST DP.
    WeightedOptimalBst,
    /// Baseline `O(N)` linear `BPF_JEQ` chain (for comparative benchmarking).
    Linear,
}

/// Compilation options for [`compile_bpf_with_options`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct CompileOptions {
    /// Dispatch table strategy.
    pub strategy: DispatchStrategy,
    /// When `true`, normalizes the policy through [`crate::ir::normalize_policy`] before
    /// emitting cBPF. Defaults to `false` to preserve raw-AST compilation semantics.
    pub normalize: bool,
}

impl CompileOptions {
    /// Constructs compilation options with the given dispatch `strategy` and `normalize = false`.
    pub const fn with_strategy(strategy: DispatchStrategy) -> Self {
        Self {
            strategy,
            normalize: false,
        }
    }

    /// Sets whether canonical IR normalization runs prior to cBPF code generation.
    pub const fn with_normalize(mut self, normalize: bool) -> Self {
        self.normalize = normalize;
        self
    }
}

/// Errors returned while compiling a `.caps` policy to cBPF or OCI JSON.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// Capability expansion failed.
    #[error(transparent)]
    Dsl(#[from] DslError),
    /// Generated filter exceeded `BPF_MAXINSNS` (4096).
    #[error("compiled cBPF filter has {len} instructions, exceeding BPF_MAXINSNS ({max})")]
    ExceedsMaxInsns {
        /// Generated instruction count.
        len: usize,
        /// Kernel cap (`4096`).
        max: usize,
    },
    /// Internal verification invariant failed.
    #[error("internal cBPF verification failed: {0}")]
    VerificationFailed(VerifyError),
    /// Predicate or rule ordering cannot be lowered losslessly to OCI `LinuxSeccomp` JSON.
    #[error("cannot lower policy losslessly to OCI seccomp.json: {reason}")]
    UnsupportedInOciFormat {
        /// Explanation of why lossless OCI lowering is impossible.
        reason: String,
    },
}

/// Exact structural and path-length metrics for a compiled dispatch strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchMetrics {
    /// Total `sock_filter` instructions emitted.
    pub insn_count: usize,
    /// Exact best-case executed instruction path length.
    pub min_path_len: usize,
    /// Exact worst-case executed instruction path length across all DAG paths.
    pub max_path_len: usize,
    /// Number of `BPF_JA` >255-offset trampolines emitted.
    pub ja_trampolines: usize,
}

/// Compiles `policy` under `strategy` and returns its verified [`DispatchMetrics`].
pub fn measure_dispatch_metrics(
    policy: &PolicyAst,
    strategy: DispatchStrategy,
) -> Result<DispatchMetrics, CompileError> {
    let insns = compile_bpf_with_options(policy, CompileOptions::with_strategy(strategy))?;
    let stats = crate::vm::verify_cbpf(&insns).map_err(CompileError::VerificationFailed)?;
    Ok(DispatchMetrics {
        insn_count: stats.insn_count,
        min_path_len: stats.min_path_len,
        max_path_len: stats.max_path_len,
        ja_trampolines: stats.ja_trampolines,
    })
}

/// Compiles `policy` into a verified `sock_filter` cBPF program using [`DispatchStrategy::Auto`].
pub fn compile_bpf(policy: &PolicyAst) -> Result<Vec<SockFilter>, CompileError> {
    compile_bpf_with_options(policy, CompileOptions::default())
}

/// Compiles `policy` into a baseline `O(N)` linear `sock_filter` cBPF program.
pub fn compile_bpf_linear(policy: &PolicyAst) -> Result<Vec<SockFilter>, CompileError> {
    compile_bpf_with_options(
        policy,
        CompileOptions::with_strategy(DispatchStrategy::Linear),
    )
}

/// Compiles a pre-normalized [`CanonicalPolicy`] into a verified `sock_filter` cBPF program.
pub fn compile_canonical_bpf(
    policy: &CanonicalPolicy,
    options: CompileOptions,
) -> Result<Vec<SockFilter>, CompileError> {
    let ast = policy.to_policy_ast();
    compile_bpf_raw(&ast, options.strategy)
}

/// Compiles `policy` into a verified `sock_filter` cBPF program with explicit options.
pub fn compile_bpf_with_options(
    policy: &PolicyAst,
    options: CompileOptions,
) -> Result<Vec<SockFilter>, CompileError> {
    if options.normalize {
        let canonical = normalize_policy(policy)?;
        return compile_canonical_bpf(&canonical, options);
    }
    compile_bpf_raw(policy, options.strategy)
}

fn compile_bpf_raw(
    policy: &PolicyAst,
    requested_strategy: DispatchStrategy,
) -> Result<Vec<SockFilter>, CompileError> {
    let expanded = policy.expand_capabilities()?;
    let mut clusters: BTreeMap<u32, Vec<&PolicyRule>> = BTreeMap::new();
    for rule in &expanded {
        clusters.entry(rule.syscall).or_default().push(rule);
    }

    let mut em = RevEmitter::new();
    let default_ret = policy.default_action.to_ret_u32();
    let default_sink = em.sink(default_ret);
    let max_nr = if policy.arch.has_x32_abi() {
        X32_SYSCALL_BIT - 1
    } else {
        u32::MAX
    };

    let strategy = match requested_strategy {
        DispatchStrategy::Auto => {
            if policy.weights.is_empty() {
                DispatchStrategy::BalancedBst
            } else {
                DispatchStrategy::WeightedOptimalBst
            }
        }
        other => other,
    };

    let root = match strategy {
        DispatchStrategy::Linear => emit_linear_dispatch(&mut em, &clusters, default_sink, max_nr),
        DispatchStrategy::BalancedBst => {
            let ivs = build_intervals(
                &mut em,
                &clusters,
                &policy.weights,
                default_ret,
                default_sink,
                max_nr,
            );
            emit_balanced_bst(&mut em, &ivs)
        }
        DispatchStrategy::WeightedOptimalBst => {
            let ivs = build_intervals(
                &mut em,
                &clusters,
                &policy.weights,
                default_ret,
                default_sink,
                max_nr,
            );
            emit_weighted_optimal_bst(&mut em, &ivs)
        }
        DispatchStrategy::Auto => unreachable!(),
    };

    emit_security_prologue(&mut em, policy.arch, root);
    em.finish()
}

/// Emits the mandatory hardwired `AUDIT_ARCH` + `__X32_SYSCALL_BIT` prologue at `insns 0..4`.
fn emit_security_prologue(em: &mut RevEmitter, arch: Arch, dispatch_root: usize) {
    if em.has_overflowed() {
        return;
    }
    match arch {
        Arch::X86_64 => {
            // Final order (insns 0..=4):
            //   0: LD  W ABS 4             (arch)
            //   1: JEQ AUDIT_ARCH_X86_64   (true -> 2, false -> 4)
            //   2: LD  W ABS 0             (nr)
            //   3: JGE 0x4000_0000         (true -> 4, false -> dispatch_root)
            //   4: RET SECCOMP_RET_KILL_PROCESS
            let kill = em.emit_inline_ret(SECCOMP_RET_KILL_PROCESS);
            let x32_check = em.emit_jump(
                BPF_JMP | BPF_JGE | BPF_K,
                X32_SYSCALL_BIT,
                kill,
                dispatch_root,
            );
            let ld_nr = em.emit_ld_abs(0, x32_check);
            let arch_check =
                em.emit_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.audit_arch(), ld_nr, kill);
            em.emit_ld_abs(4, arch_check);
        }
        Arch::Aarch64 => {
            // Final order (insns 0..=3):
            //   0: LD  W ABS 4             (arch)
            //   1: JEQ AUDIT_ARCH_AARCH64  (true -> 3, false -> 2)
            //   2: RET SECCOMP_RET_KILL_PROCESS
            //   3: LD  W ABS 0             (nr) -> dispatch_root
            let ld_nr = em.emit_ld_abs(0, dispatch_root);
            let kill = em.emit_inline_ret(SECCOMP_RET_KILL_PROCESS);
            let arch_check =
                em.emit_jump(BPF_JMP | BPF_JEQ | BPF_K, arch.audit_arch(), ld_nr, kill);
            em.emit_ld_abs(4, arch_check);
        }
    }
}

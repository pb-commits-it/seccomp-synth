//! `seccomp-synth`: Syscall-trace and capability-manifest compiler to `seccomp-bpf`.
//!
//! Pure-Rust compiler, 64-bit interval/bitmask static auditor, balanced BST cBPF
//! code generator, and cBPF verifier/interpreter with zero `libseccomp` C dependency.

#![deny(missing_docs)]
#![deny(unsafe_code)]

pub mod arch;
pub mod audit;
pub mod codegen;
pub mod diff;
pub mod dsl;
pub mod format;
pub mod ir;
pub mod linux_exec;
pub mod oci;
pub mod trace_ingest;
pub mod vm;

pub use crate::arch::Arch;
pub use crate::audit::{
    audit_policy, audit_policy_with_stats, AuditFinding, AuditReport, AuditSeverity, AuditStats,
    EscapeChain, EscapeEdge, EscapeGraph, EscapeNode, EscapeNodeKind, AUDIT_RULE_IDS,
    ESCAPE_GRAPH_RULE_IDS,
};
pub use crate::codegen::{
    compile_bpf, compile_bpf_linear, compile_bpf_with_options, compile_canonical_bpf,
    measure_dispatch_metrics, CompileError, CompileOptions, DispatchMetrics, DispatchStrategy,
};
pub use crate::diff::{
    diff_policies, ActionTransition, ChangeKind, DefaultActionDiff, DiffError, DiffOptions,
    DiffReport, SyscallDiff, MAX_DIFF_CUBE_OPS,
};
pub use crate::dsl::{parse_caps, PolicyAst, PolicyRule, SeccompAction};
pub use crate::format::{decode_raw_bpf, disassemble_cbpf, emit_c_header, encode_raw_bpf};
pub use crate::ir::{
    normalize_policy, CanonicalExpr, CanonicalPolicy, CanonicalRule, MAX_CANONICAL_RULE_EXPR_NODES,
};
pub use crate::linux_exec::{exec_under_filter, install_seccomp_filter, ExecError};
pub use crate::oci::{
    compile_oci_json, compile_oci_seccomp, eval_oci_seccomp_checked, import_oci_json,
    import_oci_seccomp, CapPreset, ImportedOciPolicy, OciArchMap, OciFilterCond, OciImportError,
    OciImportOptions, OciImportWarning, OciSeccomp, MAX_OCI_JSON_BYTES,
};
pub use crate::trace_ingest::{
    learn_from_trace, learn_from_traces, LearnOptions, LearnedTrace, TraceError,
    MAX_LEARNED_DISJUNCTS,
};
pub use crate::vm::{
    check_all_strategies_equivalent, check_equivalence, decode_kernel_seccomp_action, eval_cbpf,
    reference_spec_eval, verify_cbpf, EquivalenceCounterexample, EquivalenceError,
    EquivalenceOptions, EquivalenceReport, EvalTarget, KernelRetClass, ProbeCategory,
    StepComparisonStats, VerifyError, VerifyStats, MAX_EQUIV_SAMPLES,
};

/// Linux kernel `struct sock_filter` wire layout (8 bytes, host/little-endian).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SockFilter {
    /// Classic BPF opcode (`BPF_LD | ...`, `BPF_JMP | ...`, `BPF_ALU | ...`, `BPF_RET | ...`).
    pub code: u16,
    /// Relative forward jump offset when branch predicate is true (`0..=255`).
    pub jt: u8,
    /// Relative forward jump offset when branch predicate is false (`0..=255`).
    pub jf: u8,
    /// Multi-purpose 32-bit immediate / offset field.
    pub k: u32,
}

/// Linux kernel `struct seccomp_data` input layout passed to seccomp cBPF filters (64 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeccompData {
    /// System call number (offset `0`).
    pub nr: i32,
    /// Audit architecture constant (`AUDIT_ARCH_X86_64` or `AUDIT_ARCH_AARCH64`, offset `4`).
    pub arch: u32,
    /// CPU instruction pointer at syscall entry (offset `8`).
    pub instruction_pointer: u64,
    /// Up to 6 scalar syscall register arguments (offset `16..64`).
    pub args: [u64; 6],
}

/// Maximum number of instructions permitted by Linux `seccomp(2)` (`BPF_MAXINSNS`).
pub const BPF_MAXINSNS: usize = 4096;

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn wire_layouts_match_linux_uapi() {
        assert_eq!(size_of::<SockFilter>(), 8);
        assert_eq!(size_of::<SeccompData>(), 64);
        assert_eq!(offset_of!(SeccompData, nr), 0);
        assert_eq!(offset_of!(SeccompData, arch), 4);
        assert_eq!(offset_of!(SeccompData, instruction_pointer), 8);
        assert_eq!(offset_of!(SeccompData, args), 16);
    }
}

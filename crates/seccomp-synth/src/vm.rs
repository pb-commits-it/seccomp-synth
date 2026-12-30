//! Pure-Rust deterministic classic BPF (cBPF) verifier, interpreter, and spec oracle.

pub mod equiv;
pub mod opcodes;
mod verify;

use crate::arch::X32_SYSCALL_BIT;
use crate::dsl::{DslError, PolicyAst, SECCOMP_RET_KILL_PROCESS};
use crate::{SeccompData, SockFilter};

pub use self::equiv::{
    check_all_strategies_equivalent, check_equivalence, decode_kernel_seccomp_action,
    EquivalenceCounterexample, EquivalenceError, EquivalenceOptions, EquivalenceReport, EvalTarget,
    KernelRetClass, ProbeCategory, StepComparisonStats, MAX_EQUIV_SAMPLES,
};
use self::opcodes::*;
pub use self::verify::{verify_cbpf, VerifyError, VerifyStats};

/// Serializes `SeccompData` to its exact 64-byte little-endian kernel layout.
pub fn seccomp_data_to_bytes(data: &SeccompData) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[0..4].copy_from_slice(&data.nr.to_le_bytes());
    out[4..8].copy_from_slice(&data.arch.to_le_bytes());
    out[8..16].copy_from_slice(&data.instruction_pointer.to_le_bytes());
    for (i, arg) in data.args.iter().enumerate() {
        let base = 16 + i * 8;
        out[base..base + 8].copy_from_slice(&arg.to_le_bytes());
    }
    out
}

/// Verifies and evaluates `insns` against `data`, returning the `SECCOMP_RET_*` action.
pub fn eval_cbpf(insns: &[SockFilter], data: &SeccompData) -> Result<u32, VerifyError> {
    eval_cbpf_with_steps(insns, data).map(|(ret, _)| ret)
}

/// Evaluates a verified cBPF program without re-running `verify_cbpf` (for tight benchmarks).
/// Caller must ensure `verify_cbpf(insns).is_ok()`.
pub fn eval_cbpf_unchecked_with_steps(insns: &[SockFilter], data: &SeccompData) -> (u32, usize) {
    let raw = seccomp_data_to_bytes(data);
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem = [0u32; 16];
    let mut pc: usize = 0;
    let mut steps: usize = 0;

    loop {
        let insn = insns[pc];
        steps += 1;
        let code = insn.code;
        match code {
            c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                let off = insn.k as usize;
                a = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
                pc += 1;
            }
            c if c == (BPF_LD | BPF_W | BPF_LEN) => {
                a = SECCOMP_DATA_LEN;
                pc += 1;
            }
            c if c == (BPF_LD | BPF_IMM) => {
                a = insn.k;
                pc += 1;
            }
            c if c == (BPF_LD | BPF_MEM) => {
                a = mem[insn.k as usize];
                pc += 1;
            }
            c if c == (BPF_LDX | BPF_W | BPF_IMM) => {
                x = insn.k;
                pc += 1;
            }
            c if c == (BPF_LDX | BPF_W | BPF_LEN) => {
                x = SECCOMP_DATA_LEN;
                pc += 1;
            }
            c if c == (BPF_LDX | BPF_MEM) => {
                x = mem[insn.k as usize];
                pc += 1;
            }
            c if c == BPF_ST => {
                mem[insn.k as usize] = a;
                pc += 1;
            }
            c if c == BPF_STX => {
                mem[insn.k as usize] = x;
                pc += 1;
            }
            c if c == (BPF_MISC | BPF_TAX) => {
                x = a;
                pc += 1;
            }
            c if c == (BPF_MISC | BPF_TXA) => {
                a = x;
                pc += 1;
            }
            c if (c & 0x07) == BPF_ALU => {
                let rhs = if (c & 0x08) == BPF_X { x } else { insn.k };
                a = match c & 0xf0 {
                    BPF_ADD => a.wrapping_add(rhs),
                    BPF_SUB => a.wrapping_sub(rhs),
                    BPF_MUL => a.wrapping_mul(rhs),
                    BPF_DIV => {
                        if rhs == 0 {
                            return (0, steps);
                        }
                        a / rhs
                    }
                    BPF_OR => a | rhs,
                    BPF_AND => a & rhs,
                    BPF_LSH => a.wrapping_shl(rhs & 31),
                    BPF_RSH => a.wrapping_shr(rhs & 31),
                    BPF_NEG => a.wrapping_neg(),
                    BPF_MOD => {
                        if rhs == 0 {
                            return (0, steps);
                        }
                        a % rhs
                    }
                    BPF_XOR => a ^ rhs,
                    _ => unreachable!("verified opcode"),
                };
                pc += 1;
            }
            c if c == (BPF_JMP | BPF_JA) => {
                pc += 1 + insn.k as usize;
            }
            c if verify::is_cond_jmp(c) => {
                let rhs = if (c & 0x08) == BPF_X { x } else { insn.k };
                let cond = match c & 0xf0 {
                    BPF_JEQ => a == rhs,
                    BPF_JGT => a > rhs,
                    BPF_JGE => a >= rhs,
                    BPF_JSET => (a & rhs) != 0,
                    _ => unreachable!("verified jmp"),
                };
                pc += 1 + if cond {
                    insn.jt as usize
                } else {
                    insn.jf as usize
                };
            }
            c if c == (BPF_RET | BPF_K) => return (insn.k, steps),
            c if c == (BPF_RET | BPF_A) => return (a, steps),
            _ => unreachable!("verified opcode"),
        }
    }
}

/// Verifies and evaluates `insns` against `data`, returning `(SECCOMP_RET_*, steps_executed)`.
pub fn eval_cbpf_with_steps(
    insns: &[SockFilter],
    data: &SeccompData,
) -> Result<(u32, usize), VerifyError> {
    verify_cbpf(insns)?;
    Ok(eval_cbpf_unchecked_with_steps(insns, data))
}

/// Independent high-level reference oracle for `.caps` policy semantics.
pub fn reference_spec_eval(policy: &PolicyAst, data: &SeccompData) -> Result<u32, DslError> {
    if data.arch != policy.arch.audit_arch() {
        return Ok(SECCOMP_RET_KILL_PROCESS);
    }
    let nr_u32 = data.nr as u32;
    if policy.arch.has_x32_abi() && nr_u32 >= X32_SYSCALL_BIT {
        return Ok(SECCOMP_RET_KILL_PROCESS);
    }
    let expanded = policy.expand_capabilities()?;
    for rule in &expanded {
        if rule.syscall == nr_u32 {
            let matched = rule.predicate.as_ref().is_none_or(|p| p.eval(&data.args));
            if matched {
                return Ok(rule.action.to_ret_u32());
            }
        }
    }
    Ok(policy.default_action.to_ret_u32())
}

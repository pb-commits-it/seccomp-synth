//! Strict Linux `seccomp_check_filter`-faithful DAG verifier and exact path-length analyzer.

use thiserror::Error;

use crate::{SockFilter, BPF_MAXINSNS};

use super::opcodes::*;

/// Errors returned by [`verify_cbpf`] and [`super::eval_cbpf`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Program contains 0 instructions.
    #[error("cBPF program is empty")]
    EmptyProgram,
    /// Program exceeds `BPF_MAXINSNS` (4096).
    #[error("cBPF program has {len} instructions, exceeding BPF_MAXINSNS ({max})")]
    ExceedsMaxInsns {
        /// Observed length.
        len: usize,
        /// Limit (`4096`).
        max: usize,
    },
    /// Final instruction is not `BPF_RET`.
    #[error("last instruction (pc={pc}) is not BPF_RET")]
    LastNotRet {
        /// Index of the final instruction.
        pc: usize,
    },
    /// Forward jump lands outside program bounds.
    #[error("jump at pc={pc} targets out-of-bounds pc={target} (len={len})")]
    OutOfBoundsJump {
        /// Jumping instruction index.
        pc: usize,
        /// Computed target index.
        target: usize,
        /// Program length.
        len: usize,
    },
    /// `BPF_LD | BPF_W | BPF_ABS` offset is unaligned or outside `seccomp_data` (64 bytes).
    #[error("invalid seccomp_data load offset {offset} at pc={pc}")]
    InvalidSeccompLoad {
        /// Instruction index.
        pc: usize,
        /// Immediate byte offset `k`.
        offset: u32,
    },
    /// Constant division or modulo by zero.
    #[error("division or modulo by zero at pc={pc}")]
    DivisionByZero {
        /// Instruction index.
        pc: usize,
    },
    /// Shift amount >= 32 bits.
    #[error("shift amount {shift} >= 32 at pc={pc}")]
    InvalidShift {
        /// Instruction index.
        pc: usize,
        /// Shift immediate `k`.
        shift: u32,
    },
    /// Scratch slot `M[k]` out of range `0..16`.
    #[error("scratch memory index {slot} >= 16 at pc={pc}")]
    InvalidScratchSlot {
        /// Instruction index.
        pc: usize,
        /// Immediate slot index `k`.
        slot: u32,
    },
    /// Scratch slot `M[k]` read before being initialized on all reaching paths (`check_load_and_stores`).
    #[error("uninitialized scratch memory read M[{slot}] at pc={pc}")]
    UninitializedScratchRead {
        /// Instruction index.
        pc: usize,
        /// Immediate slot index `k`.
        slot: u32,
    },
    /// Instruction opcode is not accepted by Linux `seccomp_check_filter`.
    #[error("unsupported cBPF opcode {code:#06x} at pc={pc}")]
    UnsupportedOpcode {
        /// Instruction index.
        pc: usize,
        /// Raw opcode.
        code: u16,
    },
}

/// Exact structural and path-length statistics computed by [`verify_cbpf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyStats {
    /// Total instructions in the program.
    pub insn_count: usize,
    /// Minimum executed instruction count from `pc = 0` to a `BPF_RET`.
    pub min_path_len: usize,
    /// Exact worst-case executed instruction count across all DAG paths from `pc = 0`.
    pub max_path_len: usize,
    /// Number of instructions reachable from `pc = 0`.
    pub reachable_insns: usize,
    /// Number of unconditional `BPF_JA` trampoline instructions.
    pub ja_trampolines: usize,
}

/// Verifies that `insns` satisfies Linux `seccomp_check_filter` invariants and computes exact
/// worst-case / best-case DAG path lengths.
pub fn verify_cbpf(insns: &[SockFilter]) -> Result<VerifyStats, VerifyError> {
    let len = insns.len();
    if len == 0 {
        return Err(VerifyError::EmptyProgram);
    }
    if len > BPF_MAXINSNS {
        return Err(VerifyError::ExceedsMaxInsns {
            len,
            max: BPF_MAXINSNS,
        });
    }
    if !matches!(insns[len - 1].code, c if c == (BPF_RET | BPF_K) || c == (BPF_RET | BPF_A)) {
        return Err(VerifyError::LastNotRet { pc: len - 1 });
    }

    let mut succ: Vec<[Option<usize>; 2]> = vec![[None, None]; len];
    let mut ja_trampolines = 0usize;

    for (pc, insn) in insns.iter().enumerate() {
        let code = insn.code;
        match code {
            c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                if insn.k >= SECCOMP_DATA_LEN || (insn.k & 3) != 0 {
                    return Err(VerifyError::InvalidSeccompLoad { pc, offset: insn.k });
                }
                succ[pc][0] = Some(next_pc(pc, 0, len)?);
            }
            c if c == (BPF_LD | BPF_W | BPF_LEN)
                || c == (BPF_LD | BPF_IMM)
                || c == (BPF_LDX | BPF_W | BPF_IMM)
                || c == (BPF_LDX | BPF_W | BPF_LEN)
                || c == (BPF_MISC | BPF_TAX)
                || c == (BPF_MISC | BPF_TXA) =>
            {
                succ[pc][0] = Some(next_pc(pc, 0, len)?);
            }
            c if c == (BPF_LD | BPF_MEM)
                || c == (BPF_LDX | BPF_MEM)
                || c == BPF_ST
                || c == BPF_STX =>
            {
                if insn.k >= BPF_MEMWORDS {
                    return Err(VerifyError::InvalidScratchSlot { pc, slot: insn.k });
                }
                succ[pc][0] = Some(next_pc(pc, 0, len)?);
            }
            c if (c & 0x07) == BPF_ALU => {
                validate_alu(pc, insn)?;
                succ[pc][0] = Some(next_pc(pc, 0, len)?);
            }
            c if c == (BPF_JMP | BPF_JA) => {
                ja_trampolines += 1;
                succ[pc][0] = Some(next_pc(pc, insn.k as usize, len)?);
            }
            c if is_cond_jmp(c) => {
                succ[pc][0] = Some(next_pc(pc, insn.jt as usize, len)?);
                succ[pc][1] = Some(next_pc(pc, insn.jf as usize, len)?);
            }
            c if c == (BPF_RET | BPF_K) || c == (BPF_RET | BPF_A) => {}
            _ => return Err(VerifyError::UnsupportedOpcode { pc, code }),
        }
    }

    // Reverse topological DP (all edges strictly increase pc).
    let mut min_dp = vec![1usize; len];
    let mut max_dp = vec![1usize; len];
    for pc in (0..len).rev() {
        match succ[pc] {
            [None, None] => {
                min_dp[pc] = 1;
                max_dp[pc] = 1;
            }
            [Some(a), None] => {
                min_dp[pc] = 1 + min_dp[a];
                max_dp[pc] = 1 + max_dp[a];
            }
            [Some(a), Some(b)] => {
                min_dp[pc] = 1 + min_dp[a].min(min_dp[b]);
                max_dp[pc] = 1 + max_dp[a].max(max_dp[b]);
            }
            [None, Some(b)] => {
                min_dp[pc] = 1 + min_dp[b];
                max_dp[pc] = 1 + max_dp[b];
            }
        }
    }

    // Forward topological dataflow: reachability + definitely-initialized M[0..16] check
    // matching Linux kernel `check_load_and_stores` (`net/core/filter.c`).
    let mut init_in: Vec<Option<u16>> = vec![None; len];
    init_in[0] = Some(0);
    for pc in 0..len {
        let Some(mut mask) = init_in[pc] else {
            continue;
        };
        let insn = insns[pc];
        match insn.code {
            c if c == (BPF_LD | BPF_MEM) || c == (BPF_LDX | BPF_MEM) => {
                if (mask & (1u16 << insn.k)) == 0 {
                    return Err(VerifyError::UninitializedScratchRead { pc, slot: insn.k });
                }
            }
            c if c == BPF_ST || c == BPF_STX => {
                mask |= 1u16 << insn.k;
            }
            _ => {}
        }
        for v in succ[pc].into_iter().flatten() {
            init_in[v] = Some(match init_in[v] {
                None => mask,
                Some(prev) => prev & mask,
            });
        }
    }
    let reachable_insns = init_in.into_iter().filter(|x| x.is_some()).count();

    Ok(VerifyStats {
        insn_count: len,
        min_path_len: min_dp[0],
        max_path_len: max_dp[0],
        reachable_insns,
        ja_trampolines,
    })
}

fn next_pc(pc: usize, rel: usize, len: usize) -> Result<usize, VerifyError> {
    let target =
        pc.checked_add(1)
            .and_then(|x| x.checked_add(rel))
            .ok_or(VerifyError::OutOfBoundsJump {
                pc,
                target: usize::MAX,
                len,
            })?;
    if target >= len {
        Err(VerifyError::OutOfBoundsJump { pc, target, len })
    } else {
        Ok(target)
    }
}

pub(super) fn is_cond_jmp(code: u16) -> bool {
    matches!(
        code,
        c if c == (BPF_JMP | BPF_JEQ | BPF_K)
            || c == (BPF_JMP | BPF_JEQ | BPF_X)
            || c == (BPF_JMP | BPF_JGT | BPF_K)
            || c == (BPF_JMP | BPF_JGT | BPF_X)
            || c == (BPF_JMP | BPF_JGE | BPF_K)
            || c == (BPF_JMP | BPF_JGE | BPF_X)
            || c == (BPF_JMP | BPF_JSET | BPF_K)
            || c == (BPF_JMP | BPF_JSET | BPF_X)
    )
}

fn validate_alu(pc: usize, insn: &SockFilter) -> Result<(), VerifyError> {
    let op = insn.code & 0xf0;
    let src = insn.code & 0x08;
    if insn.code == (BPF_ALU | BPF_NEG) {
        return Ok(());
    }
    if (insn.code & !0xf8 & !0x07) != 0 {
        return Err(VerifyError::UnsupportedOpcode {
            pc,
            code: insn.code,
        });
    }
    match op {
        BPF_ADD | BPF_SUB | BPF_MUL | BPF_OR | BPF_AND | BPF_XOR => Ok(()),
        BPF_DIV => {
            if src == BPF_K && insn.k == 0 {
                Err(VerifyError::DivisionByZero { pc })
            } else {
                Ok(())
            }
        }
        BPF_LSH | BPF_RSH => {
            if src == BPF_K && insn.k >= 32 {
                Err(VerifyError::InvalidShift { pc, shift: insn.k })
            } else {
                Ok(())
            }
        }
        _ => Err(VerifyError::UnsupportedOpcode {
            pc,
            code: insn.code,
        }),
    }
}

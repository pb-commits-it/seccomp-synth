//! Reverse-order DAG cBPF emitter with return-sink deduplication, early `BPF_MAXINSNS` cap,
//! and `>255` `BPF_JA` trampolines.

use std::collections::BTreeMap;

use crate::vm::opcodes::{BPF_ABS, BPF_JA, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W};
use crate::vm::verify_cbpf;
use crate::{SockFilter, BPF_MAXINSNS};

use super::CompileError;

/// Emits forward-only cBPF DAGs in reverse order so exact forward jump distances are known
/// immediately without backpatching or `u8` overflow bugs.
pub(super) struct RevEmitter {
    rev: Vec<SockFilter>,
    sinks: BTreeMap<u32, usize>,
    overflow_len: Option<usize>,
}

impl RevEmitter {
    pub(super) fn new() -> Self {
        Self {
            rev: Vec::new(),
            sinks: BTreeMap::new(),
            overflow_len: None,
        }
    }

    /// Returns `true` once the emitter has exceeded `BPF_MAXINSNS` (callers short-circuit).
    pub(super) fn has_overflowed(&self) -> bool {
        self.overflow_len.is_some()
    }

    /// Returns the reverse-order position of a deduplicated `BPF_RET | BPF_K` sink.
    pub(super) fn sink(&mut self, ret_val: u32) -> usize {
        if self.has_overflowed() {
            return 0;
        }
        if let Some(&pos) = self.sinks.get(&ret_val) {
            return pos;
        }
        let pos = self.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_val,
        });
        if !self.has_overflowed() {
            self.sinks.insert(ret_val, pos);
        }
        pos
    }

    /// Emits a fresh non-deduplicated `BPF_RET | BPF_K` (used in the fixed prologue).
    pub(super) fn emit_inline_ret(&mut self, ret_val: u32) -> usize {
        if self.has_overflowed() {
            return 0;
        }
        self.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_val,
        })
    }

    /// Pushes a single instruction and returns its reverse-order index (short-circuits past cap).
    pub(super) fn push(&mut self, insn: SockFilter) -> usize {
        if let Some(len) = self.overflow_len.as_mut() {
            *len = len.saturating_add(1);
            return self.rev.len().saturating_sub(1);
        }
        if self.rev.len() >= BPF_MAXINSNS {
            self.overflow_len = Some(self.rev.len() + 1);
            return self.rev.len().saturating_sub(1);
        }
        let pos = self.rev.len();
        self.rev.push(insn);
        pos
    }

    /// Ensures the next pushed instruction falls directly into `target` (emitting `BPF_JA` only
    /// if `target` is not the most recently emitted instruction).
    pub(super) fn ensure_fallthrough(&mut self, target: usize) -> usize {
        if self.has_overflowed() || self.rev.len() == target + 1 {
            return target;
        }
        let cur = self.rev.len();
        debug_assert!(target < cur);
        let rel = (cur - target - 1) as u32;
        self.push(SockFilter {
            code: BPF_JMP | BPF_JA,
            jt: 0,
            jf: 0,
            k: rel,
        })
    }

    /// Emits `BPF_LD | BPF_W | BPF_ABS` loading byte offset `off`, flowing into `next`.
    pub(super) fn emit_ld_abs(&mut self, off: u32, next: usize) -> usize {
        if self.has_overflowed() {
            return 0;
        }
        self.ensure_fallthrough(next);
        if self.has_overflowed() {
            return 0;
        }
        self.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: off,
        })
    }

    /// Emits a non-branch ALU instruction flowing into `next`.
    pub(super) fn emit_alu_k(&mut self, code: u16, k: u32, next: usize) -> usize {
        if self.has_overflowed() {
            return 0;
        }
        self.ensure_fallthrough(next);
        if self.has_overflowed() {
            return 0;
        }
        self.push(SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        })
    }

    /// Emits a conditional jump `code` with immediate `k`, inserting 0, 1, or 2 `BPF_JA`
    /// trampolines automatically whenever `jt > 255` or `jf > 255`.
    pub(super) fn emit_jump(&mut self, code: u16, k: u32, tgt_t: usize, tgt_f: usize) -> usize {
        if self.has_overflowed() {
            return 0;
        }
        if tgt_t == tgt_f {
            return tgt_t;
        }
        let cur = self.rev.len();
        debug_assert!(tgt_t < cur && tgt_f < cur);
        let dt = cur - tgt_t - 1;
        let df = cur - tgt_f - 1;

        if dt <= 255 && df <= 255 {
            self.push(SockFilter {
                code,
                jt: dt as u8,
                jf: df as u8,
                k,
            })
        } else if dt > 255 && df <= 254 {
            let ja_t = self.push(SockFilter {
                code: BPF_JMP | BPF_JA,
                jt: 0,
                jf: 0,
                k: dt as u32,
            });
            if self.has_overflowed() {
                return 0;
            }
            let jmp_pos = self.rev.len();
            let jt = (jmp_pos - ja_t - 1) as u8;
            let jf = (jmp_pos - tgt_f - 1) as u8;
            self.push(SockFilter { code, jt, jf, k })
        } else if dt <= 254 && df > 255 {
            let ja_f = self.push(SockFilter {
                code: BPF_JMP | BPF_JA,
                jt: 0,
                jf: 0,
                k: df as u32,
            });
            if self.has_overflowed() {
                return 0;
            }
            let jmp_pos = self.rev.len();
            let jt = (jmp_pos - tgt_t - 1) as u8;
            let jf = (jmp_pos - ja_f - 1) as u8;
            self.push(SockFilter { code, jt, jf, k })
        } else {
            let ja_f_off = (self.rev.len() - tgt_f - 1) as u32;
            let ja_f = self.push(SockFilter {
                code: BPF_JMP | BPF_JA,
                jt: 0,
                jf: 0,
                k: ja_f_off,
            });
            if self.has_overflowed() {
                return 0;
            }
            let ja_t_off = (self.rev.len() - tgt_t - 1) as u32;
            let ja_t = self.push(SockFilter {
                code: BPF_JMP | BPF_JA,
                jt: 0,
                jf: 0,
                k: ja_t_off,
            });
            if self.has_overflowed() {
                return 0;
            }
            let jmp_pos = self.rev.len();
            let jt = (jmp_pos - ja_t - 1) as u8;
            let jf = (jmp_pos - ja_f - 1) as u8;
            self.push(SockFilter { code, jt, jf, k })
        }
    }

    /// Reverses the buffer into final program order, enforces `BPF_MAXINSNS`, and self-verifies.
    pub(super) fn finish(mut self) -> Result<Vec<SockFilter>, CompileError> {
        if let Some(len) = self.overflow_len {
            return Err(CompileError::ExceedsMaxInsns {
                len,
                max: BPF_MAXINSNS,
            });
        }
        if self.rev.len() > BPF_MAXINSNS {
            return Err(CompileError::ExceedsMaxInsns {
                len: self.rev.len(),
                max: BPF_MAXINSNS,
            });
        }
        self.rev.reverse();
        verify_cbpf(&self.rev).map_err(CompileError::VerificationFailed)?;
        Ok(self.rev)
    }
}

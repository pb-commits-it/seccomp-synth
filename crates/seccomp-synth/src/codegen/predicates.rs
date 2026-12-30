//! Exact 64-bit `(hi32, lo32)` argument predicate and rule-chain cBPF code generation.

use crate::dsl::{ArgCmp, ArgExpr, CmpOp, PolicyRule};
use crate::vm::opcodes::{BPF_ALU, BPF_AND, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_JSET, BPF_K};

use super::emit::RevEmitter;

/// Emits a syscall's ordered first-match-wins rule chain falling through to `default_sink`.
pub(super) fn emit_rule_chain(
    em: &mut RevEmitter,
    rules: &[&PolicyRule],
    default_sink: usize,
) -> usize {
    // Truncate after the first unconditional rule (subsequent rules for this nr are unreachable).
    let effective_len = rules
        .iter()
        .position(|r| r.predicate.is_none())
        .map_or(rules.len(), |idx| idx + 1);
    let mut fallthrough = default_sink;
    for rule in rules[..effective_len].iter().rev() {
        if em.has_overflowed() {
            return 0;
        }
        let action_sink = em.sink(rule.action.to_ret_u32());
        fallthrough = match &rule.predicate {
            None => action_sink,
            Some(expr) => emit_expr(em, expr, action_sink, fallthrough),
        };
    }
    fallthrough
}

/// Emits exact 64-bit predicate evaluation branching to `on_true` or `on_false`.
pub(super) fn emit_expr(
    em: &mut RevEmitter,
    expr: &ArgExpr,
    on_true: usize,
    on_false: usize,
) -> usize {
    if em.has_overflowed() || on_true == on_false {
        return on_true;
    }
    match expr {
        ArgExpr::Not(inner) => emit_expr(em, inner, on_false, on_true),
        ArgExpr::And(a, b) => {
            let b_entry = emit_expr(em, b, on_true, on_false);
            emit_expr(em, a, b_entry, on_false)
        }
        ArgExpr::Or(a, b) => {
            let b_entry = emit_expr(em, b, on_true, on_false);
            emit_expr(em, a, on_true, b_entry)
        }
        ArgExpr::Cmp(c) => emit_cmp(em, *c, on_true, on_false),
        ArgExpr::MaskedEq { arg, mask, value } => {
            emit_masked_eq(em, *arg, *mask, *value, on_true, on_false)
        }
        ArgExpr::MaskedNe { arg, mask, value } => {
            emit_masked_eq(em, *arg, *mask, *value, on_false, on_true)
        }
    }
}

fn arg_offsets(arg: u8) -> (u32, u32) {
    let base = 16 + u32::from(arg) * 8;
    (base, base + 4) // (lo32, hi32) on little-endian Linux (x86_64 & aarch64)
}

fn emit_cmp(em: &mut RevEmitter, c: ArgCmp, on_true: usize, on_false: usize) -> usize {
    let (lo_off, hi_off) = arg_offsets(c.arg);
    let v_lo = c.value as u32;
    let v_hi = (c.value >> 32) as u32;

    match c.op {
        CmpOp::Eq => {
            let lo_jmp = em.emit_jump(BPF_JMP | BPF_JEQ | BPF_K, v_lo, on_true, on_false);
            let lo_entry = em.emit_ld_abs(lo_off, lo_jmp);
            let hi_jmp = em.emit_jump(BPF_JMP | BPF_JEQ | BPF_K, v_hi, lo_entry, on_false);
            em.emit_ld_abs(hi_off, hi_jmp)
        }
        CmpOp::Ne => emit_cmp(em, ArgCmp { op: CmpOp::Eq, ..c }, on_false, on_true),
        CmpOp::Gt => {
            let lo_jmp = em.emit_jump(BPF_JMP | BPF_JGT | BPF_K, v_lo, on_true, on_false);
            let lo_entry = em.emit_ld_abs(lo_off, lo_jmp);
            let hi_eq = em.emit_jump(BPF_JMP | BPF_JEQ | BPF_K, v_hi, lo_entry, on_false);
            let hi_gt = em.emit_jump(BPF_JMP | BPF_JGT | BPF_K, v_hi, on_true, hi_eq);
            em.emit_ld_abs(hi_off, hi_gt)
        }
        CmpOp::Ge => {
            let lo_jmp = em.emit_jump(BPF_JMP | BPF_JGE | BPF_K, v_lo, on_true, on_false);
            let lo_entry = em.emit_ld_abs(lo_off, lo_jmp);
            let hi_eq = em.emit_jump(BPF_JMP | BPF_JEQ | BPF_K, v_hi, lo_entry, on_false);
            let hi_gt = em.emit_jump(BPF_JMP | BPF_JGT | BPF_K, v_hi, on_true, hi_eq);
            em.emit_ld_abs(hi_off, hi_gt)
        }
        CmpOp::Lt => emit_cmp(em, ArgCmp { op: CmpOp::Ge, ..c }, on_false, on_true),
        CmpOp::Le => emit_cmp(em, ArgCmp { op: CmpOp::Gt, ..c }, on_false, on_true),
    }
}

fn emit_masked_eq(
    em: &mut RevEmitter,
    arg: u8,
    mask: u64,
    value: u64,
    on_true: usize,
    on_false: usize,
) -> usize {
    if (value & !mask) != 0 {
        return on_false;
    }
    let (lo_off, hi_off) = arg_offsets(arg);
    let m_lo = mask as u32;
    let m_hi = (mask >> 32) as u32;
    let v_lo = value as u32;
    let v_hi = (value >> 32) as u32;

    let lo_entry = if m_lo == 0 {
        on_true
    } else if v_lo == 0 {
        let jset = em.emit_jump(BPF_JMP | BPF_JSET | BPF_K, m_lo, on_false, on_true);
        em.emit_ld_abs(lo_off, jset)
    } else {
        let jeq = em.emit_jump(BPF_JMP | BPF_JEQ | BPF_K, v_lo, on_true, on_false);
        let and = em.emit_alu_k(BPF_ALU | BPF_AND | BPF_K, m_lo, jeq);
        em.emit_ld_abs(lo_off, and)
    };

    if m_hi == 0 {
        lo_entry
    } else if v_hi == 0 {
        let jset = em.emit_jump(BPF_JMP | BPF_JSET | BPF_K, m_hi, on_false, lo_entry);
        em.emit_ld_abs(hi_off, jset)
    } else {
        let jeq = em.emit_jump(BPF_JMP | BPF_JEQ | BPF_K, v_hi, lo_entry, on_false);
        let and = em.emit_alu_k(BPF_ALU | BPF_AND | BPF_K, m_hi, jeq);
        em.emit_ld_abs(hi_off, and)
    }
}

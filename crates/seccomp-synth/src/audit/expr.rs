//! Lowers `.caps` `ArgExpr` boolean predicates into sound budgeted `ArgSet` cube unions.

use crate::dsl::{ArgCmp, ArgExpr, CmpOp};

use super::domain::{ArgCube, ArgSet, U64Domain};

/// Converts an `ArgExpr` into a reduced DNF [`ArgSet`], debiting `budget` on every cube op.
/// Returns `None` if `budget` is exhausted so callers can fail closed with a sound fallback.
pub fn expr_to_argset_budgeted(expr: &ArgExpr, budget: &mut usize) -> Option<ArgSet> {
    eval_expr(expr, false, budget)
}

fn eval_expr(expr: &ArgExpr, negated: bool, budget: &mut usize) -> Option<ArgSet> {
    if *budget == 0 {
        return None;
    }
    match expr {
        ArgExpr::Not(inner) => eval_expr(inner, !negated, budget),
        ArgExpr::And(a, b) => {
            if negated {
                let la = eval_expr(a, true, budget)?;
                let lb = eval_expr(b, true, budget)?;
                la.union_budgeted(lb, budget)
            } else {
                let la = eval_expr(a, false, budget)?;
                let lb = eval_expr(b, false, budget)?;
                la.intersect_budgeted(&lb, budget)
            }
        }
        ArgExpr::Or(a, b) => {
            if negated {
                let la = eval_expr(a, true, budget)?;
                let lb = eval_expr(b, true, budget)?;
                la.intersect_budgeted(&lb, budget)
            } else {
                let la = eval_expr(a, false, budget)?;
                let lb = eval_expr(b, false, budget)?;
                la.union_budgeted(lb, budget)
            }
        }
        ArgExpr::Cmp(c) => {
            let op = if negated { invert_op(c.op) } else { c.op };
            Some(cmp_to_argset(ArgCmp {
                arg: c.arg,
                op,
                value: c.value,
            }))
        }
        ArgExpr::MaskedEq { arg, mask, value } => {
            if negated {
                masked_ne_to_argset(*arg, *mask, *value, budget)
            } else {
                Some(masked_eq_to_argset(*arg, *mask, *value))
            }
        }
        ArgExpr::MaskedNe { arg, mask, value } => {
            if negated {
                Some(masked_eq_to_argset(*arg, *mask, *value))
            } else {
                masked_ne_to_argset(*arg, *mask, *value, budget)
            }
        }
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

fn single_dim(arg: u8, mut dom: U64Domain) -> ArgSet {
    if !dom.reduce() {
        return ArgSet::empty();
    }
    let mut cube = ArgCube::TOP;
    cube.0[arg as usize] = dom;
    ArgSet {
        cubes: vec![cube],
        truncated: false,
    }
}

fn cmp_to_argset(c: ArgCmp) -> ArgSet {
    match c.op {
        CmpOp::Eq => single_dim(c.arg, U64Domain::point(c.value)),
        CmpOp::Ne => {
            let mut out = ArgSet::empty();
            if c.value > 0 {
                out = out.union(single_dim(
                    c.arg,
                    U64Domain {
                        lo: 0,
                        hi: c.value - 1,
                        must_be_one: 0,
                        must_be_zero: 0,
                    },
                ));
            }
            if c.value < u64::MAX {
                out = out.union(single_dim(
                    c.arg,
                    U64Domain {
                        lo: c.value + 1,
                        hi: u64::MAX,
                        must_be_one: 0,
                        must_be_zero: 0,
                    },
                ));
            }
            out
        }
        CmpOp::Lt => {
            if c.value == 0 {
                ArgSet::empty()
            } else {
                single_dim(
                    c.arg,
                    U64Domain {
                        lo: 0,
                        hi: c.value - 1,
                        must_be_one: 0,
                        must_be_zero: 0,
                    },
                )
            }
        }
        CmpOp::Le => single_dim(
            c.arg,
            U64Domain {
                lo: 0,
                hi: c.value,
                must_be_one: 0,
                must_be_zero: 0,
            },
        ),
        CmpOp::Gt => {
            if c.value == u64::MAX {
                ArgSet::empty()
            } else {
                single_dim(
                    c.arg,
                    U64Domain {
                        lo: c.value + 1,
                        hi: u64::MAX,
                        must_be_one: 0,
                        must_be_zero: 0,
                    },
                )
            }
        }
        CmpOp::Ge => single_dim(
            c.arg,
            U64Domain {
                lo: c.value,
                hi: u64::MAX,
                must_be_one: 0,
                must_be_zero: 0,
            },
        ),
    }
}

fn masked_eq_to_argset(arg: u8, mask: u64, value: u64) -> ArgSet {
    if (value & !mask) != 0 {
        return ArgSet::empty();
    }
    single_dim(
        arg,
        U64Domain {
            lo: 0,
            hi: u64::MAX,
            must_be_one: value,
            must_be_zero: mask & !value,
        },
    )
}

fn masked_ne_to_argset(arg: u8, mask: u64, value: u64, budget: &mut usize) -> Option<ArgSet> {
    if (value & !mask) != 0 {
        return Some(ArgSet::top());
    }
    if mask == 0 {
        return Some(ArgSet::empty());
    }
    let eq = masked_eq_to_argset(arg, mask, value);
    ArgSet::top().subtract_budgeted(&eq, budget)
}

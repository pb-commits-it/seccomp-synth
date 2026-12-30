//! Canonical, Negation-Normal-Form (NNF), constant-folded seccomp policy intermediate
//! representation (`CanonicalPolicy`) and semantics-preserving normalizer.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::arch::{syscall_name, Arch, X32_SYSCALL_BIT};
use crate::dsl::{
    ArgCmp, ArgExpr, CmpOp, DslError, PolicyAst, PolicyRule, RuleOrigin, SeccompAction,
    MAX_EXPR_DEPTH, MAX_EXPR_NODES, SECCOMP_RET_KILL_PROCESS,
};
use crate::SeccompData;

/// Maximum combined predicate nodes allowed when coalescing adjacent same-action rules
/// so `to_caps_string()` always re-parses cleanly below `MAX_EXPR_NODES` (`2048`) and
/// `MAX_EXPR_DEPTH` (`64`).
pub const MAX_CANONICAL_RULE_EXPR_NODES: usize = 512;

/// Negation-Normal-Form (NNF), constant-folded, canonically sorted 64-bit argument predicate.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CanonicalExpr {
    /// Scalar 64-bit unsigned comparison (`argN <op> val`).
    Cmp(ArgCmp),
    /// Masked equality (`(argN & mask) == value`), guaranteed `(value & !mask) == 0`
    /// and `mask != 0 && mask != u64::MAX`.
    MaskedEq {
        /// Register index (`0..=5`).
        arg: u8,
        /// Non-trivial 64-bit bitmask (`!= 0`, `!= u64::MAX`).
        mask: u64,
        /// Expected masked value (`(value & !mask) == 0`).
        value: u64,
    },
    /// Masked inequality (`(argN & mask) != value`), guaranteed `(value & !mask) == 0`
    /// and `mask != 0 && mask != u64::MAX`.
    MaskedNe {
        /// Register index (`0..=5`).
        arg: u8,
        /// Non-trivial 64-bit bitmask (`!= 0`, `!= u64::MAX`).
        mask: u64,
        /// Disallowed masked value (`(value & !mask) == 0`).
        value: u64,
    },
    /// Flattened, sorted, deduplicated conjunction (`len >= 2`).
    And(Vec<CanonicalExpr>),
    /// Flattened, sorted, deduplicated disjunction (`len >= 2`).
    Or(Vec<CanonicalExpr>),
}

impl CanonicalExpr {
    /// Evaluates the canonical predicate on the 6 scalar syscall register arguments.
    pub fn eval(&self, args: &[u64; 6]) -> bool {
        match self {
            Self::Cmp(c) => {
                let v = args[c.arg as usize];
                match c.op {
                    CmpOp::Eq => v == c.value,
                    CmpOp::Ne => v != c.value,
                    CmpOp::Lt => v < c.value,
                    CmpOp::Le => v <= c.value,
                    CmpOp::Gt => v > c.value,
                    CmpOp::Ge => v >= c.value,
                }
            }
            Self::MaskedEq { arg, mask, value } => (args[*arg as usize] & *mask) == *value,
            Self::MaskedNe { arg, mask, value } => (args[*arg as usize] & *mask) != *value,
            Self::And(items) => items.iter().all(|e| e.eval(args)),
            Self::Or(items) => items.iter().any(|e| e.eval(args)),
        }
    }

    /// Returns the exact logical negation in canonical NNF (a closed involution on normalized
    /// expressions: `e.negate().negate() == e`).
    pub fn negate(&self) -> Self {
        match self {
            Self::Cmp(c) => Self::Cmp(ArgCmp {
                arg: c.arg,
                op: invert_op(c.op),
                value: c.value,
            }),
            Self::MaskedEq { arg, mask, value } => Self::MaskedNe {
                arg: *arg,
                mask: *mask,
                value: *value,
            },
            Self::MaskedNe { arg, mask, value } => Self::MaskedEq {
                arg: *arg,
                mask: *mask,
                value: *value,
            },
            Self::And(items) => {
                let mut negated: Vec<Self> = items.iter().map(Self::negate).collect();
                negated.sort();
                Self::Or(negated)
            }
            Self::Or(items) => {
                let mut negated: Vec<Self> = items.iter().map(Self::negate).collect();
                negated.sort();
                Self::And(negated)
            }
        }
    }

    /// Returns the equivalent binary-tree AST node count (`1` per leaf, `k - 1` per `k`-ary
    /// `And`/`Or`), matching the parser's `MAX_EXPR_NODES` accounting.
    pub fn node_count(&self) -> usize {
        match self {
            Self::Cmp(_) | Self::MaskedEq { .. } | Self::MaskedNe { .. } => 1,
            Self::And(items) | Self::Or(items) => {
                let child_sum: usize = items.iter().map(Self::node_count).sum();
                child_sum.saturating_add(items.len().saturating_sub(1))
            }
        }
    }

    /// Reconstructs a balanced [`ArgExpr`] tree with depth `<= ceil(log2(K))` per associative
    /// group.
    pub fn to_arg_expr(&self) -> ArgExpr {
        match self {
            Self::Cmp(c) => ArgExpr::Cmp(*c),
            Self::MaskedEq { arg, mask, value } => ArgExpr::MaskedEq {
                arg: *arg,
                mask: *mask,
                value: *value,
            },
            Self::MaskedNe { arg, mask, value } => ArgExpr::MaskedNe {
                arg: *arg,
                mask: *mask,
                value: *value,
            },
            Self::And(items) => {
                let leaves: Vec<ArgExpr> = items.iter().map(Self::to_arg_expr).collect();
                fold_balanced(leaves, |a, b| ArgExpr::And(Box::new(a), Box::new(b)))
            }
            Self::Or(items) => {
                let leaves: Vec<ArgExpr> = items.iter().map(Self::to_arg_expr).collect();
                fold_balanced(leaves, |a, b| ArgExpr::Or(Box::new(a), Box::new(b)))
            }
        }
    }
}

impl fmt::Display for CanonicalExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_arg_expr())
    }
}

/// Single canonical first-match-wins rule for one syscall number.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CanonicalRule {
    /// Action executed when `predicate` matches.
    pub action: SeccompAction,
    /// Target syscall number.
    pub syscall: u32,
    /// Canonical syscall table name for the policy's `Arch` (or `nr_<N>` for unnamed syscalls).
    pub syscall_name: String,
    /// Simplified NNF predicate (`None` means unconditional match).
    pub predicate: Option<CanonicalExpr>,
    /// Deduplicated source provenance(s) in deterministic first-seen order.
    pub origins: Vec<RuleOrigin>,
}

/// Expanded, NNF-normalized, deterministically ordered seccomp policy IR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalPolicy {
    /// Optional policy identifier.
    pub name: Option<String>,
    /// Target Linux architecture.
    pub arch: Arch,
    /// Action returned when no rule matches (arch/x32 mismatch always kills process).
    pub default_action: SeccompAction,
    /// Ordered per-syscall rule chains keyed by sorted syscall number.
    pub syscalls: BTreeMap<u32, Vec<CanonicalRule>>,
    /// Call-frequency weights retained for Optimal BST DP.
    pub weights: BTreeMap<u32, u64>,
}

impl CanonicalPolicy {
    /// Exact semantic oracle for this canonical policy, enforcing the mandatory `AUDIT_ARCH`
    /// and `x86_64` `__X32_SYSCALL_BIT` kill guards.
    pub fn eval(&self, data: &SeccompData) -> u32 {
        if data.arch != self.arch.audit_arch() {
            return SECCOMP_RET_KILL_PROCESS;
        }
        let nr_u32 = data.nr as u32;
        if self.arch.has_x32_abi() && nr_u32 >= X32_SYSCALL_BIT {
            return SECCOMP_RET_KILL_PROCESS;
        }
        if let Some(chain) = self.syscalls.get(&nr_u32) {
            for rule in chain {
                let matched = rule.predicate.as_ref().is_none_or(|p| p.eval(&data.args));
                if matched {
                    return rule.action.to_ret_u32();
                }
            }
        }
        self.default_action.to_ret_u32()
    }

    /// Structural equality across `arch`, `default_action`, `weights`, and per-syscall
    /// `(action, syscall, syscall_name, predicate)` **modulo `origins`** (and policy `name`).
    pub fn semantic_eq(&self, other: &Self) -> bool {
        if self.arch != other.arch
            || self.default_action != other.default_action
            || self.weights != other.weights
            || self.syscalls.len() != other.syscalls.len()
        {
            return false;
        }
        self.syscalls
            .iter()
            .zip(other.syscalls.iter())
            .all(|((nr_a, ca), (nr_b, cb))| {
                nr_a == nr_b
                    && ca.len() == cb.len()
                    && ca.iter().zip(cb.iter()).all(|(a, b)| {
                        a.action == b.action
                            && a.syscall == b.syscall
                            && a.syscall_name == b.syscall_name
                            && a.predicate == b.predicate
                    })
            })
    }

    /// Direct IR-to-IR canonical pass preserving deduplicated `origins` so
    /// `canonical.renormalize() == canonical` holds under strict `PartialEq`.
    pub fn renormalize(&self) -> Self {
        let mut syscalls = BTreeMap::new();
        for (&nr, chain) in &self.syscalls {
            let canon_name = canonical_syscall_name(self.arch, nr);
            let mut normalized_chain = Vec::with_capacity(chain.len());
            for rule in chain {
                let pred = match &rule.predicate {
                    None => TriExpr::True,
                    Some(e) => renormalize_expr(e),
                };
                let predicate = match pred {
                    TriExpr::False => continue,
                    TriExpr::True => None,
                    TriExpr::Expr(ce) => Some(ce),
                };
                let mut origins = Vec::new();
                merge_origins(&mut origins, &rule.origins);
                normalized_chain.push(CanonicalRule {
                    action: rule.action,
                    syscall: nr,
                    syscall_name: canon_name.clone(),
                    predicate,
                    origins,
                });
            }
            let final_chain = canonicalize_rule_chain(normalized_chain, self.default_action);
            if !final_chain.is_empty() {
                syscalls.insert(nr, final_chain);
            }
        }
        Self {
            name: self.name.clone(),
            arch: self.arch,
            default_action: self.default_action,
            syscalls,
            weights: self.weights.clone(),
        }
    }

    /// Reconstructs a deterministic [`PolicyAst`] with balanced [`ArgExpr`] trees.
    pub fn to_policy_ast(&self) -> PolicyAst {
        let mut rules = Vec::new();
        for chain in self.syscalls.values() {
            for rule in chain {
                let origin = rule
                    .origins
                    .first()
                    .cloned()
                    .unwrap_or(RuleOrigin::User { line: 1 });
                rules.push(PolicyRule {
                    action: rule.action,
                    syscall: rule.syscall,
                    syscall_name: rule.syscall_name.clone(),
                    predicate: rule.predicate.as_ref().map(CanonicalExpr::to_arg_expr),
                    origin,
                });
            }
        }
        PolicyAst {
            name: self.name.clone(),
            arch: self.arch,
            default_action: self.default_action,
            capabilities: Vec::new(),
            rules,
            weights: self.weights.clone(),
        }
    }

    /// Serializes this canonical policy to deterministic `.caps` syntax with flat associative
    /// `&&`/`||` formatting so re-parsing stays well below `MAX_EXPR_DEPTH` and `MAX_EXPR_NODES`.
    pub fn to_caps_string(&self) -> String {
        self.to_policy_ast().to_caps_string()
    }

    /// Returns the total number of canonical rules across all syscalls.
    pub fn rule_count(&self) -> usize {
        self.syscalls.values().map(Vec::len).sum()
    }
}

/// Normalizes a [`PolicyAst`] into a semantics-preserving [`CanonicalPolicy`].
///
/// Passes:
/// 1. Expand capability bundles with bounded AST node/depth validation.
/// 2. Push `Not` inward to leaves via De Morgan + exact duals (NNF).
/// 3. Exact 64-bit algebraic leaf folding (`0`/`u64::MAX` bounds, trivial/impossible masks).
/// 4. Flatten nested `And`/`Or`, absorb identity/annihilator, sort, dedup, fold `e && !e` / `e || !e`.
/// 5. Fixpoint per-syscall rule-chain canonicalization (drop `False`, truncate after unconditional,
///    coalesce adjacent same-action rules up to `MAX_CANONICAL_RULE_EXPR_NODES`, pop trailing
///    `default_action` rules).
pub fn normalize_policy(policy: &PolicyAst) -> Result<CanonicalPolicy, DslError> {
    let expanded = policy.expand_capabilities()?;
    let mut raw_by_nr: BTreeMap<u32, Vec<CanonicalRule>> = BTreeMap::new();

    for rule in expanded {
        let line = match rule.origin {
            RuleOrigin::User { line } => line,
            RuleOrigin::Capability(_) => 1,
        };
        let predicate = match &rule.predicate {
            None => None,
            Some(expr) => {
                let mut nodes = 0usize;
                match normalize_arg_expr(expr, false, 0, &mut nodes, line)? {
                    TriExpr::False => continue,
                    TriExpr::True => None,
                    TriExpr::Expr(ce) => Some(ce),
                }
            }
        };
        let canon_name = canonical_syscall_name(policy.arch, rule.syscall);
        raw_by_nr
            .entry(rule.syscall)
            .or_default()
            .push(CanonicalRule {
                action: rule.action,
                syscall: rule.syscall,
                syscall_name: canon_name,
                predicate,
                origins: vec![rule.origin],
            });
    }

    let mut syscalls = BTreeMap::new();
    for (nr, chain) in raw_by_nr {
        let final_chain = canonicalize_rule_chain(chain, policy.default_action);
        if !final_chain.is_empty() {
            syscalls.insert(nr, final_chain);
        }
    }

    Ok(CanonicalPolicy {
        name: policy.name.clone(),
        arch: policy.arch,
        default_action: policy.default_action,
        syscalls,
        weights: policy.weights.clone(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TriExpr {
    True,
    False,
    Expr(CanonicalExpr),
}

fn canonical_syscall_name(arch: Arch, nr: u32) -> String {
    syscall_name(arch, nr)
        .map(str::to_string)
        .unwrap_or_else(|| format!("nr_{nr}"))
}

fn normalize_arg_expr(
    expr: &ArgExpr,
    negated: bool,
    depth: usize,
    nodes: &mut usize,
    line: usize,
) -> Result<TriExpr, DslError> {
    if depth > MAX_EXPR_DEPTH {
        return Err(DslError::ExpressionTooDeep {
            line,
            max: MAX_EXPR_DEPTH,
        });
    }
    *nodes += 1;
    if *nodes > MAX_EXPR_NODES {
        return Err(DslError::ExpressionTooDeep {
            line,
            max: MAX_EXPR_NODES,
        });
    }
    match expr {
        ArgExpr::Not(inner) => normalize_arg_expr(inner, !negated, depth + 1, nodes, line),
        ArgExpr::And(a, b) => {
            let la = normalize_arg_expr(a, negated, depth + 1, nodes, line)?;
            let lb = normalize_arg_expr(b, negated, depth + 1, nodes, line)?;
            if negated {
                Ok(make_or(vec![la, lb]))
            } else {
                Ok(make_and(vec![la, lb]))
            }
        }
        ArgExpr::Or(a, b) => {
            let la = normalize_arg_expr(a, negated, depth + 1, nodes, line)?;
            let lb = normalize_arg_expr(b, negated, depth + 1, nodes, line)?;
            if negated {
                Ok(make_and(vec![la, lb]))
            } else {
                Ok(make_or(vec![la, lb]))
            }
        }
        ArgExpr::Cmp(c) => {
            if c.arg >= 6 {
                return Err(DslError::Syntax {
                    line,
                    message: format!("argument index {} out of range (expected 0..=5)", c.arg),
                });
            }
            let op = if negated { invert_op(c.op) } else { c.op };
            Ok(fold_cmp(ArgCmp {
                arg: c.arg,
                op,
                value: c.value,
            }))
        }
        ArgExpr::MaskedEq { arg, mask, value } => {
            if *arg >= 6 {
                return Err(DslError::Syntax {
                    line,
                    message: format!("argument index {arg} out of range (expected 0..=5)"),
                });
            }
            if negated {
                Ok(fold_masked_ne(*arg, *mask, *value))
            } else {
                Ok(fold_masked_eq(*arg, *mask, *value))
            }
        }
        ArgExpr::MaskedNe { arg, mask, value } => {
            if *arg >= 6 {
                return Err(DslError::Syntax {
                    line,
                    message: format!("argument index {arg} out of range (expected 0..=5)"),
                });
            }
            if negated {
                Ok(fold_masked_eq(*arg, *mask, *value))
            } else {
                Ok(fold_masked_ne(*arg, *mask, *value))
            }
        }
    }
}

fn renormalize_expr(expr: &CanonicalExpr) -> TriExpr {
    match expr {
        CanonicalExpr::Cmp(c) => fold_cmp(*c),
        CanonicalExpr::MaskedEq { arg, mask, value } => fold_masked_eq(*arg, *mask, *value),
        CanonicalExpr::MaskedNe { arg, mask, value } => fold_masked_ne(*arg, *mask, *value),
        CanonicalExpr::And(items) => make_and(items.iter().map(renormalize_expr).collect()),
        CanonicalExpr::Or(items) => make_or(items.iter().map(renormalize_expr).collect()),
    }
}

fn fold_cmp(c: ArgCmp) -> TriExpr {
    match (c.op, c.value) {
        (CmpOp::Lt, 0) | (CmpOp::Gt, u64::MAX) => TriExpr::False,
        (CmpOp::Ge, 0) | (CmpOp::Le, u64::MAX) => TriExpr::True,
        (CmpOp::Le, 0) | (CmpOp::Lt, 1) => TriExpr::Expr(CanonicalExpr::Cmp(ArgCmp {
            arg: c.arg,
            op: CmpOp::Eq,
            value: 0,
        })),
        (CmpOp::Gt, 0) | (CmpOp::Ge, 1) => TriExpr::Expr(CanonicalExpr::Cmp(ArgCmp {
            arg: c.arg,
            op: CmpOp::Ne,
            value: 0,
        })),
        (CmpOp::Ge, u64::MAX) => TriExpr::Expr(CanonicalExpr::Cmp(ArgCmp {
            arg: c.arg,
            op: CmpOp::Eq,
            value: u64::MAX,
        })),
        (CmpOp::Gt, v) if v == u64::MAX - 1 => TriExpr::Expr(CanonicalExpr::Cmp(ArgCmp {
            arg: c.arg,
            op: CmpOp::Eq,
            value: u64::MAX,
        })),
        (CmpOp::Lt, u64::MAX) => TriExpr::Expr(CanonicalExpr::Cmp(ArgCmp {
            arg: c.arg,
            op: CmpOp::Ne,
            value: u64::MAX,
        })),
        (CmpOp::Le, v) if v == u64::MAX - 1 => TriExpr::Expr(CanonicalExpr::Cmp(ArgCmp {
            arg: c.arg,
            op: CmpOp::Ne,
            value: u64::MAX,
        })),
        _ => TriExpr::Expr(CanonicalExpr::Cmp(c)),
    }
}

fn fold_masked_eq(arg: u8, mask: u64, value: u64) -> TriExpr {
    if (value & !mask) != 0 {
        return TriExpr::False;
    }
    if mask == 0 {
        return TriExpr::True;
    }
    if mask == u64::MAX {
        return TriExpr::Expr(CanonicalExpr::Cmp(ArgCmp {
            arg,
            op: CmpOp::Eq,
            value,
        }));
    }
    TriExpr::Expr(CanonicalExpr::MaskedEq { arg, mask, value })
}

fn fold_masked_ne(arg: u8, mask: u64, value: u64) -> TriExpr {
    if (value & !mask) != 0 {
        return TriExpr::True;
    }
    if mask == 0 {
        return TriExpr::False;
    }
    if mask == u64::MAX {
        return TriExpr::Expr(CanonicalExpr::Cmp(ArgCmp {
            arg,
            op: CmpOp::Ne,
            value,
        }));
    }
    TriExpr::Expr(CanonicalExpr::MaskedNe { arg, mask, value })
}

fn make_and(items: Vec<TriExpr>) -> TriExpr {
    let mut flat = Vec::new();
    for item in items {
        match item {
            TriExpr::False => return TriExpr::False,
            TriExpr::True => {}
            TriExpr::Expr(CanonicalExpr::And(sub)) => flat.extend(sub),
            TriExpr::Expr(e) => flat.push(e),
        }
    }
    flat.sort();
    flat.dedup();
    for e in &flat {
        if flat.binary_search(&e.negate()).is_ok() {
            return TriExpr::False;
        }
    }
    match flat.len() {
        0 => TriExpr::True,
        1 => TriExpr::Expr(flat.pop().expect("single element")),
        _ => TriExpr::Expr(CanonicalExpr::And(flat)),
    }
}

fn make_or(items: Vec<TriExpr>) -> TriExpr {
    let mut flat = Vec::new();
    for item in items {
        match item {
            TriExpr::True => return TriExpr::True,
            TriExpr::False => {}
            TriExpr::Expr(CanonicalExpr::Or(sub)) => flat.extend(sub),
            TriExpr::Expr(e) => flat.push(e),
        }
    }
    flat.sort();
    flat.dedup();
    for e in &flat {
        if flat.binary_search(&e.negate()).is_ok() {
            return TriExpr::True;
        }
    }
    match flat.len() {
        0 => TriExpr::False,
        1 => TriExpr::Expr(flat.pop().expect("single element")),
        _ => TriExpr::Expr(CanonicalExpr::Or(flat)),
    }
}

/// Fixpoint per-syscall rule-chain canonicalization (F2: iterated until convergence so
/// `e || !e -> True` truncation and the 512-node cap always achieve strict `renormalize()`
/// idempotence).
fn canonicalize_rule_chain(
    mut chain: Vec<CanonicalRule>,
    default_action: SeccompAction,
) -> Vec<CanonicalRule> {
    loop {
        let before = chain.clone();

        // 1. Truncate any rule following the first unconditional rule (`predicate.is_none()`).
        if let Some(pos) = chain.iter().position(|r| r.predicate.is_none()) {
            chain.truncate(pos + 1);
        }

        // 2. Coalesce strictly adjacent rules with identical SeccompAction within node cap.
        let mut merged: Vec<CanonicalRule> = Vec::with_capacity(chain.len());
        for rule in chain {
            if let Some(last) = merged.last_mut() {
                if last.action == rule.action {
                    match (&last.predicate, &rule.predicate) {
                        (None, _) => {
                            merge_origins(&mut last.origins, &rule.origins);
                            continue;
                        }
                        (Some(_), None) => {
                            // `p || True == True` (0 nodes): unconditionally merges.
                            last.predicate = None;
                            merge_origins(&mut last.origins, &rule.origins);
                            continue;
                        }
                        (Some(p1), Some(p2)) => {
                            if p1.node_count().saturating_add(p2.node_count()) <= MAX_EXPR_NODES * 2
                            {
                                match make_or(vec![
                                    TriExpr::Expr(p1.clone()),
                                    TriExpr::Expr(p2.clone()),
                                ]) {
                                    TriExpr::True => {
                                        last.predicate = None;
                                        merge_origins(&mut last.origins, &rule.origins);
                                        continue;
                                    }
                                    TriExpr::False => {
                                        continue;
                                    }
                                    TriExpr::Expr(combined)
                                        if combined.node_count()
                                            <= MAX_CANONICAL_RULE_EXPR_NODES =>
                                    {
                                        last.predicate = Some(combined);
                                        merge_origins(&mut last.origins, &rule.origins);
                                        continue;
                                    }
                                    TriExpr::Expr(_) => {}
                                }
                            }
                        }
                    }
                }
            }
            merged.push(rule);
        }

        // 3. Pop trailing rules whose action equals `default_action`.
        while merged.last().is_some_and(|r| r.action == default_action) {
            merged.pop();
        }

        chain = merged;
        if chain == before {
            break;
        }
    }
    chain
}

fn merge_origins(dst: &mut Vec<RuleOrigin>, src: &[RuleOrigin]) {
    for origin in src {
        if !dst.contains(origin) {
            dst.push(origin.clone());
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

fn fold_balanced<F>(mut items: Vec<ArgExpr>, combine: F) -> ArgExpr
where
    F: Fn(ArgExpr, ArgExpr) -> ArgExpr + Copy,
{
    debug_assert!(!items.is_empty());
    while items.len() > 1 {
        let mut next = Vec::with_capacity(items.len().div_ceil(2));
        let mut iter = items.into_iter();
        while let Some(a) = iter.next() {
            match iter.next() {
                Some(b) => next.push(combine(a, b)),
                None => next.push(a),
            }
        }
        items = next;
    }
    items.pop().expect("non-empty expression list")
}

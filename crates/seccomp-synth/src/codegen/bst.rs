//! Interval-coalescing Balanced BST, Weighted Optimal BST DP, and Linear dispatch emitters.

use std::collections::BTreeMap;

use crate::dsl::PolicyRule;
use crate::vm::opcodes::{BPF_JEQ, BPF_JGE, BPF_JMP, BPF_K};

use super::emit::RevEmitter;
use super::predicates::emit_rule_chain;

/// Contiguous syscall-number interval `[lo, hi]` with a pre-emitted target entry point.
#[derive(Clone, Copy, Debug)]
pub(super) struct Interval {
    pub lo: u32,
    pub hi: u32,
    pub target: usize,
    pub unconditional_ret: Option<u32>,
    pub weight: u64,
}

/// Builds a coalesced partition of `[0, max_nr]` from grouped syscall rule chains.
pub(super) fn build_intervals(
    em: &mut RevEmitter,
    clusters: &BTreeMap<u32, Vec<&PolicyRule>>,
    weights: &BTreeMap<u32, u64>,
    default_ret: u32,
    default_sink: usize,
    max_nr: u32,
) -> Vec<Interval> {
    let mut raw: Vec<Interval> = Vec::new();
    for (&nr, rules) in clusters {
        if em.has_overflowed() {
            break;
        }
        if nr > max_nr {
            continue;
        }
        let target = emit_rule_chain(em, rules, default_sink);
        let unconditional_ret = rules
            .first()
            .filter(|r| r.predicate.is_none())
            .map(|r| r.action.to_ret_u32());
        let w = weights.get(&nr).copied().unwrap_or(1);
        // Coalesce adjacent syscalls sharing an identical unconditional return action.
        if let (Some(prev), Some(ret_v)) = (raw.last_mut(), unconditional_ret) {
            if prev.unconditional_ret == Some(ret_v) && prev.hi.checked_add(1) == Some(nr) {
                prev.hi = nr;
                prev.weight = prev.weight.saturating_add(w);
                continue;
            }
        }
        raw.push(Interval {
            lo: nr,
            hi: nr,
            target,
            unconditional_ret,
            weight: w,
        });
    }

    // Fill gaps with default_sink intervals to partition [0, max_nr] completely.
    let gap_w = if weights.is_empty() { 1 } else { 0 };
    let mut full = Vec::with_capacity(raw.len() * 2 + 1);
    let mut cursor = 0u32;
    let mut finished = false;
    for iv in raw {
        if iv.lo > cursor {
            push_coalesced(
                &mut full,
                Interval {
                    lo: cursor,
                    hi: iv.lo - 1,
                    target: default_sink,
                    unconditional_ret: Some(default_ret),
                    weight: gap_w,
                },
            );
        }
        push_coalesced(&mut full, iv);
        match iv.hi.checked_add(1) {
            Some(next) if next <= max_nr => cursor = next,
            _ => {
                finished = true;
                break;
            }
        }
    }
    if !finished && cursor <= max_nr {
        push_coalesced(
            &mut full,
            Interval {
                lo: cursor,
                hi: max_nr,
                target: default_sink,
                unconditional_ret: Some(default_ret),
                weight: gap_w,
            },
        );
    }
    full
}

fn push_coalesced(out: &mut Vec<Interval>, iv: Interval) {
    if let (Some(prev), Some(ret_v)) = (out.last_mut(), iv.unconditional_ret) {
        if prev.unconditional_ret == Some(ret_v) && prev.hi.checked_add(1) == Some(iv.lo) {
            prev.hi = iv.hi;
            prev.weight = prev.weight.saturating_add(iv.weight);
            return;
        }
    }
    out.push(iv);
}

fn can_jeq_peephole(slice: &[Interval]) -> bool {
    slice.len() == 3 && slice[1].lo == slice[1].hi && slice[0].target == slice[2].target
}

/// Emits an `O(log2 K)` balanced binary search tree over contiguous intervals.
pub(super) fn emit_balanced_bst(em: &mut RevEmitter, slice: &[Interval]) -> usize {
    if em.has_overflowed() {
        return 0;
    }
    if slice.len() == 1 {
        return slice[0].target;
    }
    if can_jeq_peephole(slice) {
        return em.emit_jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            slice[1].lo,
            slice[1].target,
            slice[0].target,
        );
    }
    let mid = choose_balanced_split(slice);
    let right = emit_balanced_bst(em, &slice[mid..]);
    let left = emit_balanced_bst(em, &slice[..mid]);
    em.emit_jump(BPF_JMP | BPF_JGE | BPF_K, slice[mid].lo, right, left)
}

fn choose_balanced_split(slice: &[Interval]) -> usize {
    let n = slice.len();
    let mid = n / 2;
    if n == 6 && can_jeq_peephole(&slice[0..3]) && can_jeq_peephole(&slice[3..6]) {
        return 3;
    }
    if n == 5 {
        if can_jeq_peephole(&slice[0..3]) {
            return 3;
        }
        if can_jeq_peephole(&slice[2..5]) {
            return 2;
        }
    }
    mid
}

/// Emits a call-frequency-weighted Optimal BST via dynamic programming (`O(K^3)` for `K<=400`,
/// weighted-median split `O(K log K)` above `400`).
pub(super) fn emit_weighted_optimal_bst(em: &mut RevEmitter, intervals: &[Interval]) -> usize {
    if em.has_overflowed() {
        return 0;
    }
    let n = intervals.len();
    if n <= 3 {
        return emit_balanced_bst(em, intervals);
    }
    if n > 400 {
        return emit_weighted_median_bst(em, intervals);
    }
    let mut prefix = vec![0u128; n + 1];
    for (i, iv) in intervals.iter().enumerate() {
        prefix[i + 1] = prefix[i] + u128::from(iv.weight);
    }
    let mut cost = vec![vec![0u128; n + 1]; n + 1];
    let mut split = vec![vec![0usize; n + 1]; n + 1];

    for len in 2..=n {
        for l in 0..=(n - len) {
            let r = l + len;
            let w_sum = prefix[r] - prefix[l];
            if len == 3 && can_jeq_peephole(&intervals[l..r]) {
                cost[l][r] = w_sum;
                split[l][r] = usize::MAX; // sentinel for JEQ peephole
                continue;
            }
            let mut best = u128::MAX;
            let mut best_m = l + 1;
            for m in (l + 1)..r {
                let c = w_sum + cost[l][m] + cost[m][r];
                if c < best {
                    best = c;
                    best_m = m;
                }
            }
            cost[l][r] = best;
            split[l][r] = best_m;
        }
    }
    emit_from_dp(em, intervals, &split, 0, n)
}

fn emit_from_dp(
    em: &mut RevEmitter,
    intervals: &[Interval],
    split: &[Vec<usize>],
    l: usize,
    r: usize,
) -> usize {
    if em.has_overflowed() {
        return 0;
    }
    if r - l == 1 {
        return intervals[l].target;
    }
    let m = split[l][r];
    if m == usize::MAX {
        return em.emit_jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            intervals[l + 1].lo,
            intervals[l + 1].target,
            intervals[l].target,
        );
    }
    let right = emit_from_dp(em, intervals, split, m, r);
    let left = emit_from_dp(em, intervals, split, l, m);
    em.emit_jump(BPF_JMP | BPF_JGE | BPF_K, intervals[m].lo, right, left)
}

fn emit_weighted_median_bst(em: &mut RevEmitter, slice: &[Interval]) -> usize {
    if em.has_overflowed() {
        return 0;
    }
    let n = slice.len();
    if n == 1 {
        return slice[0].target;
    }
    if can_jeq_peephole(slice) {
        return em.emit_jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            slice[1].lo,
            slice[1].target,
            slice[0].target,
        );
    }
    let total: u128 = slice.iter().map(|iv| u128::from(iv.weight)).sum();
    let mid = if total == 0 {
        choose_balanced_split(slice)
    } else {
        let mut acc = 0u128;
        let mut best_m = n / 2;
        let mut best_diff = u128::MAX;
        for (i, iv) in slice.iter().enumerate().take(n - 1) {
            acc += u128::from(iv.weight);
            let right_w = total - acc;
            let diff = acc.abs_diff(right_w);
            if diff < best_diff {
                best_diff = diff;
                best_m = i + 1;
            }
        }
        best_m
    };
    let right = emit_weighted_median_bst(em, &slice[mid..]);
    let left = emit_weighted_median_bst(em, &slice[..mid]);
    em.emit_jump(BPF_JMP | BPF_JGE | BPF_K, slice[mid].lo, right, left)
}

/// Emits a baseline `O(N)` linear `BPF_JEQ` dispatch chain for comparative benchmarking.
pub(super) fn emit_linear_dispatch(
    em: &mut RevEmitter,
    clusters: &BTreeMap<u32, Vec<&PolicyRule>>,
    default_sink: usize,
    max_nr: u32,
) -> usize {
    let mut cur = default_sink;
    for (&nr, rules) in clusters.iter().rev() {
        if em.has_overflowed() {
            break;
        }
        if nr > max_nr {
            continue;
        }
        let target = emit_rule_chain(em, rules, default_sink);
        cur = em.emit_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, target, cur);
    }
    cur
}

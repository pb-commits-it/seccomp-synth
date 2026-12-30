//! Exact 64-bit interval + known-bits (`tnum`) reduced domain and bounded DNF cube algebra.

use std::collections::HashSet;

/// Maximum cubes retained during set subtraction to guarantee bounded runtime.
pub const MAX_CUBES: usize = 512;

/// Global cap on cube-pair operations per `audit_policy` call (prevents quadratic CPU DoS).
pub const MAX_AUDIT_CUBE_OPS: usize = 1_000_000;

/// Combined 64-bit unsigned interval `[lo, hi]` and known-bits `(must_be_one, must_be_zero)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct U64Domain {
    /// Inclusive lower bound.
    pub lo: u64,
    /// Inclusive upper bound.
    pub hi: u64,
    /// Bits proven to be `1`.
    pub must_be_one: u64,
    /// Bits proven to be `0`.
    pub must_be_zero: u64,
}

impl U64Domain {
    /// Full unconstrained `u64` domain (`[0, u64::MAX]`).
    pub const TOP: Self = Self {
        lo: 0,
        hi: u64::MAX,
        must_be_one: 0,
        must_be_zero: 0,
    };

    /// Exact singleton `{v}`.
    pub const fn point(v: u64) -> Self {
        Self {
            lo: v,
            hi: v,
            must_be_one: v,
            must_be_zero: !v,
        }
    }

    /// Cross-reduces interval bounds and known-bits to a tight fixed point.
    /// Returns `false` if the domain is unsatisfiable (empty).
    pub fn reduce(&mut self) -> bool {
        for _ in 0..3 {
            if (self.must_be_one & self.must_be_zero) != 0 || self.lo > self.hi {
                return false;
            }
            let Some(new_lo) = min_ge(self.lo, self.must_be_one, self.must_be_zero) else {
                return false;
            };
            let Some(new_hi) = max_le(self.hi, self.must_be_one, self.must_be_zero) else {
                return false;
            };
            if new_lo > new_hi {
                return false;
            }
            self.lo = new_lo;
            self.hi = new_hi;

            let diff = self.lo ^ self.hi;
            let (new_ones, new_zeros) = if diff == 0 {
                (self.must_be_one | self.lo, self.must_be_zero | !self.lo)
            } else {
                let lz = diff.leading_zeros();
                let prefix = if lz == 0 { 0 } else { !0u64 << (64 - lz) };
                (
                    self.must_be_one | (self.lo & prefix),
                    self.must_be_zero | (!self.lo & prefix),
                )
            };
            if new_ones == self.must_be_one && new_zeros == self.must_be_zero {
                return (self.must_be_one & self.must_be_zero) == 0;
            }
            self.must_be_one = new_ones;
            self.must_be_zero = new_zeros;
        }
        (self.must_be_one & self.must_be_zero) == 0 && self.lo <= self.hi
    }

    /// Exact intersection of two `U64Domain`s.
    pub fn intersect(self, other: Self) -> Option<Self> {
        let mut out = Self {
            lo: self.lo.max(other.lo),
            hi: self.hi.min(other.hi),
            must_be_one: self.must_be_one | other.must_be_one,
            must_be_zero: self.must_be_zero | other.must_be_zero,
        };
        out.reduce().then_some(out)
    }

    /// Returns `true` if the domain contains exactly one concrete `u64` value.
    pub const fn is_singleton(self) -> bool {
        self.lo == self.hi
    }

    /// Sound over-approximating convex hull covering `self ∪ other`.
    pub fn hull(self, other: Self) -> Self {
        let mut out = Self {
            lo: self.lo.min(other.lo),
            hi: self.hi.max(other.hi),
            must_be_one: self.must_be_one & other.must_be_one,
            must_be_zero: self.must_be_zero & other.must_be_zero,
        };
        let _ = out.reduce();
        out
    }

    /// Returns an exact disjoint partition covering `self \ other` across all 64 bits.
    pub fn subtract(self, other: Self) -> Vec<Self> {
        if self.intersect(other).is_none() {
            return vec![self];
        }
        let mut out = Vec::new();
        let mut cur = self;
        if other.lo > cur.lo {
            let mut left = cur;
            left.hi = other.lo - 1;
            if left.reduce() {
                out.push(left);
            }
            cur.lo = other.lo;
            if !cur.reduce() {
                return out;
            }
        }
        if other.hi < cur.hi {
            let mut right = cur;
            right.lo = other.hi + 1;
            if right.reduce() {
                out.push(right);
            }
            cur.hi = other.hi;
            if !cur.reduce() {
                return out;
            }
        }
        // Handle all remaining known bits constrained by `other` (at most 64 iterations).
        let extra_ones = other.must_be_one & !cur.must_be_one;
        let extra_zeros = other.must_be_zero & !cur.must_be_zero;
        let mut bits = extra_ones | extra_zeros;
        while bits != 0 {
            let bit = 1u64 << bits.trailing_zeros();
            bits &= !bit;
            let mut outside = cur;
            if (extra_ones & bit) != 0 {
                outside.must_be_zero |= bit;
                cur.must_be_one |= bit;
            } else {
                outside.must_be_one |= bit;
                cur.must_be_zero |= bit;
            }
            if outside.reduce() {
                out.push(outside);
            }
            if !cur.reduce() {
                break;
            }
        }
        out
    }
}

/// Smallest `x >= lo` with `(x & ones) == ones` and `(x & zeros) == 0`.
pub fn min_ge(lo: u64, ones: u64, zeros: u64) -> Option<u64> {
    if (ones & zeros) != 0 {
        return None;
    }
    let bad_zero = (!lo) & ones;
    let bad_one = lo & zeros;
    let bad = bad_zero | bad_one;
    if bad == 0 {
        return Some(lo);
    }
    let hb = 63 - bad.leading_zeros();
    if ((bad_zero >> hb) & 1) == 1 {
        let high_mask = if hb == 63 { 0 } else { !0u64 << (hb + 1) };
        let low_mask = (1u64 << hb) - 1;
        Some((lo & high_mask) | (1u64 << hb) | (ones & low_mask))
    } else {
        let above_hb = if hb == 63 { 0 } else { !0u64 << (hb + 1) };
        let candidates = (!lo) & (!zeros) & above_hb;
        if candidates == 0 {
            return None;
        }
        let cb = candidates.trailing_zeros();
        let high_mask = if cb == 63 { 0 } else { !0u64 << (cb + 1) };
        let low_mask = (1u64 << cb) - 1;
        Some((lo & high_mask) | (1u64 << cb) | (ones & low_mask))
    }
}

/// Largest `x <= hi` with `(x & ones) == ones` and `(x & zeros) == 0`.
pub fn max_le(hi: u64, ones: u64, zeros: u64) -> Option<u64> {
    min_ge(!hi, zeros, ones).map(|y| !y)
}

/// Conjunction of 64-bit domains across `args[0..6]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ArgCube(pub [U64Domain; 6]);

impl ArgCube {
    /// Unconstrained 6-argument cube.
    pub const TOP: Self = Self([U64Domain::TOP; 6]);

    /// Exact component-wise intersection of two 6-argument cubes.
    pub fn intersect(self, other: Self) -> Option<Self> {
        let mut out = [U64Domain::TOP; 6];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.0[i].intersect(other.0[i])?;
        }
        Some(Self(out))
    }

    /// Sound component-wise convex hull covering `self ∪ other`.
    pub fn hull(self, other: Self) -> Self {
        let mut out = [U64Domain::TOP; 6];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.0[i].hull(other.0[i]);
        }
        Self(out)
    }
}

/// Finite DNF union of 6-argument cubes (capped at `MAX_CUBES`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgSet {
    /// Disjunct cubes.
    pub cubes: Vec<ArgCube>,
    /// True if subtraction exceeded `MAX_CUBES` and retained a conservative superset.
    pub truncated: bool,
}

impl ArgSet {
    /// Empty argument set.
    pub fn empty() -> Self {
        Self {
            cubes: Vec::new(),
            truncated: false,
        }
    }

    /// Full unconstrained argument set.
    pub fn top() -> Self {
        Self {
            cubes: vec![ArgCube::TOP],
            truncated: false,
        }
    }

    /// Returns `true` if no 6-tuple of `u64` satisfies this set.
    pub fn is_empty(&self) -> bool {
        self.cubes.is_empty()
    }

    /// Inserts `cube` without linear dedup (for disjoint pieces), collapsing overflow into hull.
    fn push_disjoint_or_hull(&mut self, cube: ArgCube) {
        if self.cubes.len() < MAX_CUBES {
            self.cubes.push(cube);
        } else {
            if let Some(last) = self.cubes.last_mut() {
                *last = last.hull(cube);
            }
            self.truncated = true;
        }
    }

    /// Sound union of two `ArgSet`s debiting `budget` (returns `None` on budget exhaustion).
    pub fn union_budgeted(mut self, other: Self, budget: &mut usize) -> Option<Self> {
        let cost = self.cubes.len().saturating_add(other.cubes.len());
        if *budget < cost {
            *budget = 0;
            return None;
        }
        *budget -= cost;
        self.truncated |= other.truncated;
        let mut seen: HashSet<ArgCube> = self.cubes.iter().copied().collect();
        for c in other.cubes {
            if seen.insert(c) {
                self.push_disjoint_or_hull(c);
            }
        }
        Some(self)
    }

    /// Sound union of two `ArgSet`s (`O(|self| + |other|)` via HashSet dedup; hull on overflow).
    pub fn union(self, other: Self) -> Self {
        let mut unlimited = usize::MAX;
        self.union_budgeted(other, &mut unlimited)
            .unwrap_or_else(Self::top_truncated)
    }

    /// Sound intersection of two `ArgSet`s debiting `budget` (returns `None` on budget exhaustion).
    pub fn intersect_budgeted(&self, other: &Self, budget: &mut usize) -> Option<Self> {
        let mut out = Self {
            cubes: Vec::new(),
            truncated: self.truncated || other.truncated,
        };
        let mut seen: HashSet<ArgCube> = HashSet::new();
        for &a in &self.cubes {
            for &b in &other.cubes {
                if *budget == 0 {
                    return None;
                }
                *budget -= 1;
                if let Some(inter) = a.intersect(b) {
                    if seen.insert(inter) {
                        out.push_disjoint_or_hull(inter);
                    }
                }
            }
        }
        Some(out)
    }

    /// Sound intersection of two `ArgSet`s (`O(1)` dedup via HashSet; hull on overflow).
    pub fn intersect(&self, other: &Self) -> Self {
        let mut unlimited = usize::MAX;
        self.intersect_budgeted(other, &mut unlimited)
            .unwrap_or_else(Self::top_truncated)
    }

    /// Sound unconstrained fallback set marked `truncated = true`.
    pub fn top_truncated() -> Self {
        Self {
            cubes: vec![ArgCube::TOP],
            truncated: true,
        }
    }

    /// Returns `true` if `self` and `other` share at least one concrete 6-tuple, debiting `budget`.
    pub fn intersects_budgeted(&self, other: &Self, budget: &mut usize) -> Option<bool> {
        for &a in &self.cubes {
            for &b in &other.cubes {
                if *budget == 0 {
                    return None;
                }
                *budget -= 1;
                if a.intersect(b).is_some() {
                    return Some(true);
                }
            }
        }
        Some(false)
    }

    /// Returns `true` if `self` and `other` share at least one concrete 6-tuple.
    pub fn intersects(&self, other: &Self) -> bool {
        let mut unlimited = usize::MAX;
        self.intersects_budgeted(other, &mut unlimited)
            .unwrap_or(true)
    }

    /// Sound set difference `self \ other` with a strict cube-pair operation budget.
    /// Returns `None` if `budget` is exhausted (caller must fall back to sound over-approximation).
    pub fn subtract_budgeted(&self, other: &Self, budget: &mut usize) -> Option<Self> {
        if other.truncated {
            return Some(Self {
                cubes: self.cubes.clone(),
                truncated: true,
            });
        }
        let mut cur = self.clone();
        for &b in &other.cubes {
            let mut next = Self {
                cubes: Vec::with_capacity(cur.cubes.len().min(MAX_CUBES)),
                truncated: cur.truncated,
            };
            for &a in &cur.cubes {
                if *budget == 0 {
                    return None;
                }
                *budget -= 1;
                if a.intersect(b).is_none() {
                    next.push_disjoint_or_hull(a);
                    continue;
                }
                let mut prefix = a;
                'dims: for d in 0..6 {
                    let rem = prefix.0[d].subtract(b.0[d]);
                    for piece in rem {
                        let mut c = prefix;
                        c.0[d] = piece;
                        if next.cubes.len() >= MAX_CUBES {
                            next.push_disjoint_or_hull(a);
                            break 'dims;
                        }
                        next.push_disjoint_or_hull(c);
                    }
                    let Some(inter) = prefix.0[d].intersect(b.0[d]) else {
                        break;
                    };
                    prefix.0[d] = inter;
                }
            }
            cur = next;
            if cur.cubes.is_empty() {
                break;
            }
        }
        Some(cur)
    }

    /// Sound set difference `self \ other` via disjoint orthogonal cube subtraction.
    pub fn subtract(&self, other: &Self) -> Self {
        let mut unlimited = usize::MAX;
        self.subtract_budgeted(other, &mut unlimited)
            .unwrap_or_else(|| Self {
                cubes: self.cubes.clone(),
                truncated: true,
            })
    }

    /// Returns `true` if any reachable tuple satisfies `(args[arg] & mask) == value`.
    pub fn allows_masked(&self, arg: u8, mask: u64, value: u64) -> bool {
        if (value & !mask) != 0 {
            return false;
        }
        let mut probe = U64Domain {
            lo: 0,
            hi: u64::MAX,
            must_be_one: value,
            must_be_zero: mask & !value,
        };
        if !probe.reduce() {
            return false;
        }
        self.cubes
            .iter()
            .any(|c| c.0[arg as usize].intersect(probe).is_some())
    }

    /// Returns `true` if every reachable cube constrains `args[arg]` to a single concrete value.
    pub fn is_exact_allowlist(&self, arg: u8) -> bool {
        !self.cubes.is_empty() && self.cubes.iter().all(|c| c.0[arg as usize].is_singleton())
    }

    /// Extracts a concrete 6-register witness tuple from the first reachable reduced cube,
    /// or `None` if this set is empty.
    pub fn sample_witness(&self) -> Option<[u64; 6]> {
        let first = self.cubes.first()?;
        Some(std::array::from_fn(|i| first.0[i].lo))
    }

    /// Extracts a concrete 6-register witness tuple satisfying `(args[arg] & mask) == value`
    /// from the first intersecting reduced cube, or `None` if none exists.
    pub fn witness_for_masked(&self, arg: u8, mask: u64, value: u64) -> Option<[u64; 6]> {
        if (value & !mask) != 0 || (arg as usize) >= 6 {
            return None;
        }
        let mut probe = U64Domain {
            lo: 0,
            hi: u64::MAX,
            must_be_one: value,
            must_be_zero: mask & !value,
        };
        if !probe.reduce() {
            return None;
        }
        for cube in &self.cubes {
            if let Some(inter) = cube.0[arg as usize].intersect(probe) {
                let mut args = std::array::from_fn(|i| cube.0[i].lo);
                args[arg as usize] = inter.lo;
                return Some(args);
            }
        }
        None
    }
}

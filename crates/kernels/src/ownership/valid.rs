//! Where a read of a file with unsent changes comes from.
//!
//! The server's copy lags the log, and may already hold some of it. A byte is
//! what replaying the log's changes of data over the file as it was at the
//! oldest of them gives: the newest write that covers it, unless a later
//! truncate cut it off; a zero if a truncate or the file's end left it none;
//! else the server's. It is computed from what the log holds, never
//! remembered, so more comes from the server as entries leave.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use super::Position;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// What one entry of the log did to the file's data.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Data {
    /// `len` bytes written from `at`.
    Write { at: u64, len: u64 },
    /// The length set.
    Truncate { size: u64 },
}

/// Whether the entry at `at` is still where the bytes it wrote come from. One
/// the server holds durably (`durable` and before) is not, though the log may
/// still keep it: once its grant is gone the file may have been written at the
/// server since. `durable` is none for a file the server cannot be asked about,
/// which only the log then has.
pub fn is_source(at: Position, durable: Option<Position>) -> (result: bool)
    ensures
        result == match durable {
            Some(durable) => durable.0 < at.0,
            None => true,
        },
{
    match durable {
        Some(durable) => durable.0 < at.0,
        None => true,
    }
}

/// Where a byte comes from.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum From {
    /// The write that is entry `entry` of those given.
    Ring { entry: usize },
    Server,
    Zero,
}

/// The bytes `lo .. hi` of the file and where all of them come from.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Run {
    pub lo: u64,
    pub hi: u64,
    pub from: From,
}

/// The byte at `x` of a file `size_then` long after the changes of `log`,
/// oldest first: the plain replay.
pub open spec fn replay(log: Seq<Data>, size_then: u64, x: int) -> From
    decreases log.len(),
{
    if log.len() == 0 {
        if x < size_then {
            From::Server
        } else {
            From::Zero
        }
    } else {
        match log.last() {
            Data::Write { at, len } if at <= x < at + len => From::Ring {
                entry: (log.len() - 1) as usize,
            },
            Data::Truncate { size } if x >= size => From::Zero,
            _ => replay(log.drop_last(), size_then, x),
        }
    }
}

pub open spec fn holds(run: Run, x: int) -> bool {
    run.lo <= x < run.hi
}

pub open spec fn in_runs(runs: Seq<Run>, x: int) -> bool {
    exists|i: int| 0 <= i < runs.len() && holds(#[trigger] runs[i], x)
}

/// A stretch no entry looked at so far has filled.
pub open spec fn inside(gap: (u64, u64), x: int) -> bool {
    gap.0 <= x < gap.1
}

pub open spec fn in_gaps(gaps: Seq<(u64, u64)>, from: int, x: int) -> bool {
    exists|i: int| from <= i < gaps.len() && inside(#[trigger] gaps[i], x)
}

/// Every byte of `run` is what the replay says it is.
pub open spec fn right(run: Run, log: Seq<Data>, size_then: u64) -> bool {
    forall|x: int| holds(run, x) ==> run.from == #[trigger] replay(log, size_then, x)
}

/// With the entries from `k` on looked at, the shortest length any of them set
/// being `cut`: what a byte none of them wrote is.
pub open spec fn unfilled(
    gap: (u64, u64),
    log: Seq<Data>,
    size_then: u64,
    k: int,
    cut: u64,
) -> bool {
    forall|x: int|
        inside(gap, x) ==> #[trigger] replay(log, size_then, x) == if x >= cut {
            From::Zero
        } else {
            replay(log.take(k), size_then, x)
        }
}

proof fn kept_in_runs(runs: Seq<Run>, run: Run)
    ensures
        forall|x: int| in_runs(runs, x) ==> #[trigger] in_runs(runs.push(run), x),
        forall|x: int| holds(run, x) ==> #[trigger] in_runs(runs.push(run), x),
{
    assert forall|x: int| in_runs(runs, x) implies #[trigger] in_runs(runs.push(run), x) by {
        let i = choose|i: int| 0 <= i < runs.len() && holds(#[trigger] runs[i], x);
        assert(runs.push(run)[i] == runs[i]);
    }
    assert forall|x: int| holds(run, x) implies #[trigger] in_runs(runs.push(run), x) by {
        assert(runs.push(run)[runs.len() as int] == run);
    }
}

proof fn kept_in_gaps(gaps: Seq<(u64, u64)>, gap: (u64, u64))
    ensures
        forall|x: int| in_gaps(gaps, 0, x) ==> #[trigger] in_gaps(gaps.push(gap), 0, x),
        forall|x: int| inside(gap, x) ==> #[trigger] in_gaps(gaps.push(gap), 0, x),
{
    assert forall|x: int| in_gaps(gaps, 0, x) implies #[trigger] in_gaps(gaps.push(gap), 0, x) by {
        let i = choose|i: int| 0 <= i < gaps.len() && inside(#[trigger] gaps[i], x);
        assert(gaps.push(gap)[i] == gaps[i]);
    }
    assert forall|x: int| inside(gap, x) implies #[trigger] in_gaps(gaps.push(gap), 0, x) by {
        assert(gaps.push(gap)[gaps.len() as int] == gap);
    }
}

/// How to read `lo .. hi` of a file that was `size_then` long before `log`,
/// its entries that change data, oldest first. Runs may come in any order.
pub fn plan(log: &Vec<Data>, size_then: u64, lo: u64, hi: u64) -> (runs: Vec<Run>)
    ensures
        forall|i: int|
            0 <= i < runs@.len() ==> lo <= (#[trigger] runs@[i]).lo < runs@[i].hi <= hi && right(
                runs@[i],
                log@,
                size_then,
            ),
        forall|x: int| lo <= x < hi ==> #[trigger] in_runs(runs@, x),
{
    let mut runs: Vec<Run> = Vec::new();
    let mut gaps: Vec<(u64, u64)> = Vec::new();
    if lo < hi {
        gaps.push((lo, hi));
    }
    let mut cut = u64::MAX;
    let mut k: usize = log.len();
    assert(log@.take(k as int) =~= log@);
    assert forall|x: int| lo <= x < hi implies #[trigger] in_gaps(gaps@, 0, x) by {
        assert(inside(gaps@[0], x));
    }
    while k > 0
        invariant
            k <= log.len(),
            forall|i: int|
                0 <= i < runs@.len() ==> lo <= (#[trigger] runs@[i]).lo < runs@[i].hi <= hi && right(
                    runs@[i],
                    log@,
                    size_then,
                ),
            forall|i: int|
                0 <= i < gaps@.len() ==> lo <= (#[trigger] gaps@[i]).0 < gaps@[i].1 <= hi
                    && unfilled(gaps@[i], log@, size_then, k as int, cut),
            forall|x: int|
                lo <= x < hi ==> #[trigger] in_runs(runs@, x) || in_gaps(gaps@, 0, x),
        decreases k,
    {
        k -= 1;
        let ghost older = log@.take(k as int);
        assert(log@.take(k + 1).drop_last() =~= older);
        assert(log@.take(k + 1).last() == log@[k as int]);
        match log[k] {
            Data::Truncate { size } => {
                let ghost before = cut;
                if size < cut {
                    cut = size;
                }
                assert forall|i: int| 0 <= i < gaps@.len() implies unfilled(
                    #[trigger] gaps@[i],
                    log@,
                    size_then,
                    k as int,
                    cut,
                ) by {
                    assert(unfilled(gaps@[i], log@, size_then, k + 1, before));
                }
            },
            Data::Write { at, len } => {
                let top = at.saturating_add(len);
                let end = if top < cut { top } else { cut };
                let mut left: Vec<(u64, u64)> = Vec::new();
                let mut j: usize = 0;
                while j < gaps.len()
                    invariant
                        k < log.len(),
                        j <= gaps.len(),
                        log@[k as int] == (Data::Write { at, len }),
                        older == log@.take(k as int),
                        log@.take(k + 1).drop_last() =~= older,
                        log@.take(k + 1).last() == log@[k as int],
                        top == if at + len <= u64::MAX { (at + len) as u64 } else { u64::MAX },
                        end == if top < cut { top } else { cut },
                        forall|i: int|
                            0 <= i < runs@.len() ==> lo <= (#[trigger] runs@[i]).lo < runs@[i].hi
                                <= hi && right(runs@[i], log@, size_then),
                        forall|i: int|
                            0 <= i < gaps@.len() ==> lo <= (#[trigger] gaps@[i]).0 < gaps@[i].1
                                <= hi && unfilled(gaps@[i], log@, size_then, k + 1, cut),
                        forall|i: int|
                            0 <= i < left@.len() ==> lo <= (#[trigger] left@[i]).0 < left@[i].1
                                <= hi && unfilled(left@[i], log@, size_then, k as int, cut),
                        forall|x: int|
                            lo <= x < hi ==> #[trigger] in_runs(runs@, x) || in_gaps(left@, 0, x)
                                || in_gaps(gaps@, j as int, x),
                    decreases gaps.len() - j,
                {
                    let gap = gaps[j];
                    assert(unfilled(gaps@[j as int], log@, size_then, k + 1, cut));
                    let a = if gap.0 > at { gap.0 } else { at };
                    let b = if gap.1 < end { gap.1 } else { end };
                    let ghost runs_were = runs@;
                    let ghost left_were = left@;
                    if a < b {
                        let run = Run { lo: a, hi: b, from: From::Ring { entry: k } };
                        assert(right(run, log@, size_then)) by {
                            assert forall|x: int| holds(run, x) implies run.from
                                == #[trigger] replay(log@, size_then, x) by {
                                assert(inside(gap, x));
                                assert(at <= x < at + len);
                                assert(replay(log@.take(k + 1), size_then, x) == run.from);
                            }
                        }
                        runs.push(run);
                        proof {
                            kept_in_runs(runs_were, run);
                        }
                    }
                    // What of the gap the write does not fill stays one.
                    let below = if a < b { (gap.0, a) } else { gap };
                    let above = if a < b { (b, gap.1) } else { (gap.1, gap.1) };
                    assert forall|x: int| inside(below, x) || inside(above, x) implies #[trigger] replay(
                        log@,
                        size_then,
                        x,
                    ) == if x >= cut {
                        From::Zero
                    } else {
                        replay(older, size_then, x)
                    } by {
                        assert(inside(gap, x));
                        if x < cut {
                            assert(!(at <= x < at + len));
                            assert(replay(log@.take(k + 1), size_then, x) == replay(
                                older,
                                size_then,
                                x,
                            ));
                        }
                    }
                    if below.0 < below.1 {
                        left.push(below);
                        proof {
                            kept_in_gaps(left_were, below);
                        }
                    }
                    let ghost left_mid = left@;
                    if above.0 < above.1 {
                        left.push(above);
                        proof {
                            kept_in_gaps(left_mid, above);
                        }
                    }
                    assert forall|x: int| lo <= x < hi implies #[trigger] in_runs(runs@, x)
                        || in_gaps(left@, 0, x) || in_gaps(gaps@, j + 1, x) by {
                        if in_runs(runs_were, x) {
                        } else if in_gaps(left_were, 0, x) {
                            assert(in_gaps(left_mid, 0, x));
                        } else {
                            assert(in_gaps(gaps@, j as int, x));
                            let i = choose|i: int| j <= i < gaps@.len() && inside(#[trigger] gaps@[i], x);
                            if i == j {
                                if inside(below, x) {
                                    assert(in_gaps(left_mid, 0, x));
                                } else if inside(above, x) {
                                } else {
                                    assert(a <= x < b);
                                }
                            } else {
                                assert(inside(gaps@[i], x));
                            }
                        }
                    }
                    j += 1;
                }
                gaps = left;
            },
        }
    }
    assert(log@.take(0) =~= Seq::<Data>::empty());
    // What `valid` divides is divided at it.
    let valid = if cut < size_then { cut } else { size_then };
    let mut j: usize = 0;
    while j < gaps.len()
        invariant
            j <= gaps.len(),
            valid == if cut < size_then { cut } else { size_then },
            log@.take(0) =~= Seq::<Data>::empty(),
            forall|i: int|
                0 <= i < runs@.len() ==> lo <= (#[trigger] runs@[i]).lo < runs@[i].hi <= hi && right(
                    runs@[i],
                    log@,
                    size_then,
                ),
            forall|i: int|
                0 <= i < gaps@.len() ==> lo <= (#[trigger] gaps@[i]).0 < gaps@[i].1 <= hi
                    && unfilled(gaps@[i], log@, size_then, 0, cut),
            forall|x: int|
                lo <= x < hi ==> #[trigger] in_runs(runs@, x) || in_gaps(gaps@, j as int, x),
        decreases gaps.len() - j,
    {
        let gap = gaps[j];
        assert(unfilled(gaps@[j as int], log@, size_then, 0, cut));
        let middle = if valid < gap.0 { gap.0 } else if valid > gap.1 { gap.1 } else { valid };
        let ghost runs_were = runs@;
        if gap.0 < middle {
            let run = Run { lo: gap.0, hi: middle, from: From::Server };
            assert(right(run, log@, size_then)) by {
                assert forall|x: int| holds(run, x) implies run.from == #[trigger] replay(
                    log@,
                    size_then,
                    x,
                ) by {
                    assert(inside(gap, x));
                }
            }
            runs.push(run);
            proof {
                kept_in_runs(runs_were, run);
            }
        }
        let ghost runs_mid = runs@;
        if middle < gap.1 {
            let run = Run { lo: middle, hi: gap.1, from: From::Zero };
            assert(right(run, log@, size_then)) by {
                assert forall|x: int| holds(run, x) implies run.from == #[trigger] replay(
                    log@,
                    size_then,
                    x,
                ) by {
                    assert(inside(gap, x));
                }
            }
            runs.push(run);
            proof {
                kept_in_runs(runs_mid, run);
            }
        }
        assert forall|x: int| lo <= x < hi implies #[trigger] in_runs(runs@, x) || in_gaps(
            gaps@,
            j + 1,
            x,
        ) by {
            if in_runs(runs_were, x) {
                assert(in_runs(runs_mid, x));
            } else {
                assert(in_gaps(gaps@, j as int, x));
                let i = choose|i: int| j <= i < gaps@.len() && inside(#[trigger] gaps@[i], x);
                if i == j {
                    if x < middle {
                        assert(in_runs(runs_mid, x));
                    }
                } else {
                    assert(inside(gaps@[i], x));
                }
            }
        }
        j += 1;
    }
    runs
}

}

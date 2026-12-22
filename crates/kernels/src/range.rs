//! RFC 8881 §§18.10 to 18.12: byte ranges. Ends are inclusive, so "to end of
//! file" needs no sentinel.
use vstd::prelude::*;

verus! {

/// A locked, or to be locked, run of bytes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Range {
    /// First byte.
    pub lo: u64,
    /// Last byte.
    pub hi: u64,
    /// A write lock.
    pub write: bool,
}

impl Range {
    /// Whether the byte at `x` is in the range.
    pub open spec fn has(self, x: int) -> bool {
        self.lo <= x <= self.hi
    }

    /// A range holds at least one byte.
    pub open spec fn wf(self) -> bool {
        self.lo <= self.hi
    }
}

/// §18.10.3: the range `offset`, `length` names, or NFS4ERR_INVAL. A length
/// of all ones runs "through the end-of-file (no matter how long the file
/// actually is)".
pub fn range(offset: u64, length: u64, write: bool) -> (r: Option<Range>)
    ensures
        r is None <==> (length == 0
            || (length != u64::MAX && offset + length > u64::MAX)),
        r is Some ==> r->Some_0.wf() && r->Some_0.lo == offset && r->Some_0.write == write,
        r is Some && length == u64::MAX ==> r->Some_0.hi == u64::MAX,
        r is Some && length != u64::MAX ==> r->Some_0.hi == offset + length - 1,
{
    if length == 0 {
        return None;
    }
    let hi = if length == u64::MAX {
        u64::MAX
    } else {
        match offset.checked_add(length) {
            Some(end) => {
                #[cfg(feature = "mut_range_one_past")]
                {
                    end
                }
                #[cfg(not(feature = "mut_range_one_past"))]
                {
                    end - 1
                }
            },
            None => return None,
        }
    };
    Some(Range { lo: offset, hi, write })
}

/// Whether two ranges share a byte.
pub fn overlaps(a: Range, b: Range) -> (result: bool)
    requires a.wf(), b.wf(),
    ensures result <==> exists|x: int| #[trigger] a.has(x) && b.has(x),
{
    let result = a.lo <= b.hi && b.lo <= a.hi;
    proof {
        if result {
            let x: int = if a.lo >= b.lo { a.lo as int } else { b.lo as int };
            assert(a.has(x) && b.has(x));
        }
    }
    result
}

/// Whether two locks of different owners cannot both be held: they share a
/// byte and one is a write lock.
pub fn conflicts(a: Range, b: Range) -> (result: bool)
    requires a.wf(), b.wf(),
    ensures
        result <==> ((a.write || b.write) && exists|x: int| #[trigger] a.has(x) && b.has(x)),
{
    #[cfg(feature = "mut_range_reads_conflict_never")]
    {
        return a.write && b.write && overlaps(a, b);
    }
    (a.write || b.write) && overlaps(a, b)
}

/// What is left of `held` once `cut`'s bytes are taken: the part below it and
/// the part above it.
pub fn subtract(held: Range, cut: Range) -> (left: (Option<Range>, Option<Range>))
    requires held.wf(), cut.wf(),
    ensures
        left.0 is Some ==> left.0->Some_0.wf() && left.0->Some_0.write == held.write,
        left.1 is Some ==> left.1->Some_0.wf() && left.1->Some_0.write == held.write,
        forall|x: int| (held.has(x) && !cut.has(x)) <==>
            ((left.0 is Some && #[trigger] left.0->Some_0.has(x))
                || (left.1 is Some && #[trigger] left.1->Some_0.has(x))),
{
    if !(held.lo <= cut.hi && cut.lo <= held.hi) {
        return (Some(held), None);
    }
    let below = if held.lo < cut.lo {
        Some(Range { lo: held.lo, hi: cut.lo - 1, write: held.write })
    } else {
        None
    };
    let above = if held.hi > cut.hi {
        Some(Range { lo: cut.hi + 1, hi: held.hi, write: held.write })
    } else {
        None
    };
    (below, above)
}

/// The `offset`, `length` LOCK4denied reports for `held`. A length of all ones
/// means "to end of file", so the finite range that long is reported by the
/// part of it that conflicts with `asked` (§18.11.4 lets the server return a
/// range it cannot name exactly).
pub fn denied(held: Range, asked: Range) -> (wire: (u64, u64))
    requires held.wf(),
    ensures
        held.hi == u64::MAX ==> wire == (held.lo, u64::MAX),
        held.hi < u64::MAX ==> wire.1 < u64::MAX && wire.1 >= 1
            && held.lo <= wire.0 && wire.0 + wire.1 - 1 <= held.hi,
{
    if held.hi == u64::MAX {
        return (held.lo, u64::MAX);
    }
    let length = held.hi - held.lo + 1;
    if length != u64::MAX {
        (held.lo, length)
    } else if asked.lo < held.hi {
        (held.lo, length - 1)
    } else {
        (held.hi, 1)
    }
}

} // verus!

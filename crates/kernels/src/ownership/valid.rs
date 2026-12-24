//! Where a read of a file with unsent changes comes from.
//!
//! The server's copy lags the log. `valid` is how many bytes from the start of
//! that copy still count: the smallest of the file's size when its oldest data
//! entry in the log was made and the size of every truncate still there. It is
//! computed from the log, never remembered, so it rises as entries leave. A
//! read takes what the log holds, newest first; else the server's bytes below
//! `valid`; else zeros.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Where one byte comes from.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum From {
    /// The newest unsent write of it.
    Ring,
    Server,
    Zero,
}

/// `valid` of a file that was `size_then` long at its oldest data entry, with
/// `truncates` still in the log.
pub fn computed(size_then: u64, truncates: &Vec<u64>) -> (valid: u64)
    ensures
        valid <= size_then,
        forall|i: int| 0 <= i < truncates@.len() ==> valid <= #[trigger] truncates@[i],
        valid == size_then || truncates@.contains(valid),
{
    let mut valid = size_then;
    let mut i: usize = 0;
    while i < truncates.len()
        invariant
            i <= truncates.len(),
            valid <= size_then,
            forall|k: int| 0 <= k < i ==> valid <= #[trigger] truncates@[k],
            valid == size_then || truncates@.contains(valid),
        decreases truncates.len() - i,
    {
        if truncates[i] < valid {
            valid = truncates[i];
            assert(truncates@[i as int] == valid);
        }
        i += 1;
    }
    valid
}

/// The byte at `offset`, which some unsent write covers if `written`.
pub fn source(offset: u64, written: bool, valid: u64) -> (result: From)
    ensures
        written ==> result is Ring,
        result is Server <==> !written && offset < valid,
        result is Zero <==> !written && offset >= valid,
{
    if written {
        From::Ring
    } else if offset < valid {
        From::Server
    } else {
        From::Zero
    }
}

}

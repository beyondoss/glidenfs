//! Where a read of a file with unsent changes comes from.
//!
//! The server's copy lags the log, so per file the holder keeps `valid`: how
//! many bytes from the start of that copy still count. It starts at the size,
//! only falls, at each truncate, and is set to the size again when nothing is
//! unsent. A read takes what the log holds, newest first; else the server's
//! bytes below `valid`; else zeros.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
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

/// `valid` after the file is cut or grown to `size`.
pub fn truncated(valid: u64, size: u64) -> (result: u64)
    ensures
        result <= valid,
        result <= size,
        result == valid || result == size,
{
    if size < valid { size } else { valid }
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

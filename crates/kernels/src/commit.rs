//! NFSv4.1 COMMIT storage failures (RFC 8881 §§15.1 and 15.2).
use vstd::prelude::*;

verus! {

/// Only the storage path uses this subset of the operation's valid errors.
/// Decoding, session, filehandle selection and reply budgets are separate.
pub open spec fn storage_status(code: u32) -> bool {
    // IO, ACCESS, ISDIR, STALE, SERVERFAULT, DELAY, SYMLINK, WRONG_TYPE
    code == 5 || code == 13 || code == 21 || code == 70 || code == 10006
        || code == 10008 || code == 10029 || code == 10083
}

/// Normalize a storage failure after checking the export fence.
/// Once a durability barrier has failed, retrying cannot repair that export.
pub fn storage_error(code: u32, fenced: bool) -> (status: u32)
    ensures
        storage_status(status),
        status != 0,
        fenced ==> status == 5,
        !fenced && storage_status(code) ==> status == code,
        !fenced && code == 1 ==> status == 13,
        !fenced && !storage_status(code) && code != 1 ==> status == 10006,
{
    if fenced {
        return 5;
    }
    match code {
        1 => 13,
        5 | 13 | 21 | 70 | 10006 | 10008 | 10029 | 10083 => code,
        _ => 10006,
    }
}

} // verus!

//! NFSv4.1 COMMIT batches, storage failures and WRITE verifiers (RFC 8881 §§15, 18.3, 18.32).
// Verus generates undocumented accessors for variants with fields.
#![allow(missing_docs)]
use crate::status as nfsstat;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// RFC 8881 §18.3.1. A whole-file flush needs only the suffix after
/// offset4 (eight bytes) and count4 (four bytes). Never consume a prefix.
#[inline]
pub fn after_args(input: &[u8]) -> (tail: Option<&[u8]>)
    ensures
        tail is Some <==> input.len() >= 8 + 4,
        tail matches Some(rest) ==> rest@ == input@[12..],
{
    match input.split_at_checked(12) {
        Some((_, rest)) => Some(rest),
        None => None,
    }
}

/// COMMIT4resok and WRITE4resok end in one fixed-width opaque verifier4.
#[inline]
pub fn append_verifier(out: &mut Vec<u8>, verifier: &[u8; 8])
    ensures
        final(out)@ == old(out)@ + verifier@,
{
    out.extend_from_slice(verifier);
    assert(out@ =~= old(out)@ + verifier@);
}

/// Reserve a strictly later epoch. The caller holds exclusive access
/// and must persist the reservation before serving the first request.
pub fn next_epoch(previous: u64) -> (next: Option<u64>)
    ensures
        next is None <==> previous == u64::MAX,
        next matches Some(value) ==> value == previous + 1 && value > previous,
{
    previous.checked_add(1)
}

/// A fixed export mask makes the epoch recoverable from its verifier.
pub fn encode_epoch(epoch: u64, mask: u64) -> (verifier: u64)
    ensures
        verifier == (epoch ^ mask),
        (verifier ^ mask) == epoch,
{
    assert(((epoch ^ mask) ^ mask) == epoch) by (bit_vector);
    epoch ^ mask
}

/// Distinct reservations for one export cannot produce the same verifier.
pub proof fn epoch_encoding_is_injective(a: u64, b: u64, mask: u64)
    requires
        a != b,
    ensures
        (a ^ mask) != (b ^ mask),
{
    assert(a != b ==> (a ^ mask) != (b ^ mask)) by (bit_vector);
}

/// Across instances of one export every later reservation has a verifier
/// unlike every earlier one, so no instance reuses a predecessor's value.
pub proof fn later_instance_has_a_new_verifier(earlier: u64, later: u64, mask: u64)
    requires
        earlier < later,
    ensures
        (earlier ^ mask) != (later ^ mask),
{
    epoch_encoding_is_injective(earlier, later, mask);
}

/// What the caller saw before waiting for the serial sync lock.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Target {
    /// A pending write, with the detach counter at observation time.
    Waiting(u64),
    /// A whole-file flush already covers this generation.
    InFlight,
    /// Neither a pending write nor a matching flush.
    Empty,
}

/// Classify one snapshot before waiting for the serial sync lock.
/// The pair contains the active flush generation and current inode generation.
pub fn observe(dirty: bool, taken: u64, generations: Option<(u64, u64)>) -> (target: Target)
    ensures
        target is Waiting <==> dirty,
        target is Waiting ==> target->Waiting_0 == taken,
        target is InFlight <==> (!dirty && generations is Some
            && generations->Some_0.0 == generations->Some_0.1),
        target is Empty <==> (!dirty && (generations is None
            || generations->Some_0.0 != generations->Some_0.1)),
{
    if dirty {
        Target::Waiting(taken)
    } else {
        match generations {
            Some((active, current)) if active == current => Target::InFlight,
            _ => Target::Empty,
        }
    }
}

/// Action after checking access and the export fence under the sync lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Batch {
    /// A serialized predecessor flushed this request's writes.
    Covered,
    /// Take the current witness and publish the new detach counter.
    Detach(u64),
    /// Issue a fresh whole-file sync on the access descriptor.
    Sync,
}

/// If a predecessor covered this request, leave any newer witness alone.
/// Equality after counter wrap only causes an additional flush.
pub fn select(target: Target, taken: u64, dirty: bool) -> (choice: Batch)
    ensures
        choice is Covered <==> (target is InFlight
            || (target is Waiting && target->Waiting_0 != taken)),
        choice is Detach <==> (!(choice is Covered) && dirty),
        choice is Sync <==> (!(choice is Covered) && !dirty),
        choice is Detach ==> choice->Detach_0 == (taken as int + 1) % 18446744073709551616,
{
    let covered = match target {
        Target::Waiting(seen) => seen != taken,
        Target::InFlight => true,
        Target::Empty => false,
    };
    if covered {
        Batch::Covered
    } else if dirty {
        Batch::Detach(taken.wrapping_add(1))
    } else {
        Batch::Sync
    }
}

/// Only the storage path uses this subset of the operation's valid errors.
/// Decoding, session, filehandle selection and reply budgets are separate.
pub open spec fn storage_status(code: u32) -> bool {
    code == nfsstat::IO || code == nfsstat::ACCESS || code == nfsstat::ISDIR
        || code == nfsstat::STALE || code == nfsstat::SERVERFAULT || code == nfsstat::DELAY
        || code == nfsstat::SYMLINK || code == nfsstat::WRONG_TYPE
}

/// Normalize a storage failure after checking the export fence.
/// Once a durability barrier has failed, retrying cannot repair that export.
pub fn storage_error(code: u32, fenced: bool) -> (status: u32)
    ensures
        storage_status(status),
        status != 0,
        fenced ==> status == nfsstat::IO,
        !fenced && storage_status(code) ==> status == code,
        !fenced && code == nfsstat::PERM ==> status == nfsstat::ACCESS,
        !fenced && !storage_status(code) && code != nfsstat::PERM ==> status == nfsstat::SERVERFAULT,
{
    if fenced {
        return nfsstat::IO;
    }
    match code {
        nfsstat::PERM => nfsstat::ACCESS,
        nfsstat::IO | nfsstat::ACCESS | nfsstat::ISDIR | nfsstat::STALE | nfsstat::SERVERFAULT
        | nfsstat::DELAY | nfsstat::SYMLINK | nfsstat::WRONG_TYPE => code,
        _ => nfsstat::SERVERFAULT,
    }
}

} // verus!

//! What the holder owes the server.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::inv;
use super::log::unsent;
use super::{Clock, Holder, log_end};
use crate::ownership::{Boot, GrantId, Position};

verus! {

/// A sync at least this often while something applied is not yet durable.
pub const SYNC_MS: u64 = 1_000;

/// Why a sync is asked for.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Why {
    /// An fsync, or a call, waits for a position.
    Wanted,
    /// A grant is being taken back.
    TakeBack,
    /// The log is half full.
    HalfFull,
    /// The oldest applied change has waited [`SYNC_MS`].
    Old,
}

/// Something to send.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Due {
    /// HELLO, with the boot and where its log ends.
    Hello { boot: Boot, tail: Position },
    /// Send entries `from ..= upto`, in order, each under its own number,
    /// without waiting for replies. The server takes them one position at a
    /// time and answers where it is.
    Entries { from: Position, upto: Position },
    /// Make everything up to `upto` durable; the server waits until it has
    /// run.
    Sync { upto: Position, why: Why },
    /// Give the server the opens and locks under the grant.
    Adopt { number: GrantId },
    GiveBack { number: GrantId },
    /// Renew the lease.
    Renew,
}

fn returning(h: &Holder) -> bool {
    let mut i: usize = 0;
    while i < h.grants.len()
        decreases h.grants.len() - i,
    {
        if h.grants[i].recalled.is_some() {
            return true;
        }
        i += 1;
    }
    false
}

/// What should be made durable now, if anything.
fn sync_of(h: &Holder, now: u64) -> (result: Option<Due>)
    requires
        inv(*h),
    ensures
        result matches Some(due) ==> due matches Due::Sync { upto, .. } && upto.0 <= h.written.0,
{
    if h.wanted.0 > h.base.0 {
        let upto = if h.wanted.0 < h.written.0 { h.wanted } else { h.written };
        return if upto.0 > h.base.0 { Some(Due::Sync { upto, why: Why::Wanted }) } else { None };
    }
    if h.applied.0 <= h.base.0 {
        return None;
    }
    let why = if returning(h) {
        Why::TakeBack
    } else if h.entries.len() as u64 >= h.cap_entries / 2 || h.bytes >= h.cap_bytes / 2 {
        Why::HalfFull
    } else if now >= h.synced_at.0.saturating_add(SYNC_MS) {
        Why::Old
    } else {
        return None;
    };
    Some(Due::Sync { upto: h.applied, why })
}

#[allow(clippy::collapsible_if)] // Verus has no let chains.
/// Everything the holder owes the server. Sent again until answered, so a lost
/// message needs no record.
pub fn due(h: &Holder, clock: Clock) -> (result: Vec<Due>)
    requires
        inv(*h),
    ensures
        h.lost || clock.generation != h.generation ==> result@.len() == 0,
        forall|i: int|
            0 <= i < result@.len() ==> (#[trigger] result@[i] matches Due::Entries { from, upto }
                ==> from.0 == h.applied.0 + 1 && upto == h.written),
{
    let mut due = Vec::new();
    if h.lost || clock.generation != h.generation {
        return due;
    }
    if h.rejoining {
        due.push(Due::Hello { boot: h.boot, tail: log_end(h) });
        return due;
    }
    if h.applied.0 < h.written.0 {
        due.push(Due::Entries { from: Position(h.applied.0 + 1), upto: h.written });
    }
    if let Some(sync) = sync_of(h, clock.now.0) {
        due.push(sync);
    }
    // A third of the lease after the request that last extended it.
    if h.grants.len() > 0 && clock.now.0.saturating_add(h.lease.0 / 3) >= h.until.0 {
        due.push(Due::Renew);
    }
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            forall|k: int|
                0 <= k < due@.len() ==> (#[trigger] due@[k] matches Due::Entries { from, upto }
                    ==> from.0 == h.applied.0 + 1 && upto == h.written),
        decreases h.grants.len() - i,
    {
        let grant = &h.grants[i];
        if let Some(at) = grant.recalled {
            // Only what the server has can be opened there.
            if !unsent(&h.entries, grant.number) {
                if !grant.adopted {
                    due.push(Due::Adopt { number: grant.number });
                } else if clock.now.0 >= at.0.saturating_add(h.lend.0) {
                    due.push(Due::GiveBack { number: grant.number });
                }
            }
        }
        i += 1;
    }
    due
}

}

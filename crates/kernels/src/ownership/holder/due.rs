//! What the holder owes the server.
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::inv;
use super::locks::locked;
use super::log::unsent;
use super::{Clock, Holder};
use crate::ownership::GrantId;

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
    /// Send entries `from ..= upto`, in order, each under its own number,
    /// without waiting for replies. The server takes them one position at a
    /// time and answers where it is.
    Entries { from: u64, upto: u64 },
    /// One for the owner, under the number of a change not yet durable.
    Sync { number: u64, why: Why },
    /// Take this lock at the server, so that its grant can be given back.
    Establish { id: u64 },
    /// Renew `number` to learn that the taken lock was never unprotected.
    Confirm { id: u64, number: GrantId },
    GiveBack { number: u64 },
    /// Renew the lease.
    Renew,
    /// Tell the server the guest booted again.
    Rejoin { boot: u64 },
}

fn returning(h: &Holder) -> bool {
    let mut i: usize = 0;
    while i < h.grants.len()
        decreases h.grants.len() - i,
    {
        if h.grants[i].returning {
            return true;
        }
        i += 1;
    }
    false
}

/// Why the log should be made durable now, if it should.
fn why(h: &Holder, now: u64) -> Option<Why> {
    if h.wanted > h.base {
        Some(Why::Wanted)
    } else if returning(h) {
        Some(Why::TakeBack)
    } else if h.entries.len() as u64 >= h.cap_entries / 2 || h.bytes >= h.cap_bytes / 2 {
        Some(Why::HalfFull)
    } else if now >= h.synced_at.saturating_add(SYNC_MS) {
        Some(Why::Old)
    } else {
        None
    }
}

#[allow(clippy::cast_possible_truncation)] // Verus proves it indexes the log.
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
                ==> from == h.applied + 1 && upto == h.written),
{
    let mut due = Vec::new();
    if h.lost || clock.generation != h.generation {
        return due;
    }
    if h.rejoining {
        due.push(Due::Rejoin { boot: h.boot });
        return due;
    }
    if h.applied < h.written {
        due.push(Due::Entries { from: h.applied + 1, upto: h.written });
    }
    if h.applied > h.base {
        if let Some(why) = why(h, clock.now) {
            due.push(Due::Sync { number: h.entries[0].number, why });
        }
    }
    // A third of the lease after the request that last extended it.
    if h.grants.len() > 0 && clock.now.saturating_add(h.lease / 3) >= h.until {
        due.push(Due::Renew);
    }
    let mut k: usize = 0;
    while k < h.locks.len()
        invariant
            k <= h.locks.len(),
            forall|j: int|
                0 <= j < due@.len() ==> (#[trigger] due@[j] matches Due::Entries { from, upto }
                    ==> from == h.applied + 1 && upto == h.written),
        decreases h.locks.len() - k,
    {
        let lock = h.locks[k];
        if lock.taken {
            due.push(Due::Confirm { id: lock.id, number: GrantId(lock.number) });
        }
        k += 1;
    }
    let mut i: usize = 0;
    while i < h.grants.len()
        invariant
            i <= h.grants.len(),
            forall|k: int|
                0 <= k < due@.len() ==> (#[trigger] due@[k] matches Due::Entries { from, upto }
                    ==> from == h.applied + 1 && upto == h.written),
        decreases h.grants.len() - i,
    {
        let grant = &h.grants[i];
        if grant.returning && !unsent(&h.entries, grant.number) {
            let mut k: usize = 0;
            while k < h.locks.len()
                invariant
                    k <= h.locks.len(),
                    forall|j: int|
                        0 <= j < due@.len() ==> (#[trigger] due@[j] matches Due::Entries { from, upto }
                            ==> from == h.applied + 1 && upto == h.written),
                decreases h.locks.len() - k,
            {
                if !h.locks[k].taken && (h.locks[k].number == grant.number || h.locks[k].linked) {
                    due.push(Due::Establish { id: h.locks[k].id });
                }
                k += 1;
            }
            if !locked(&h.locks, grant.number) {
                due.push(Due::GiveBack { number: grant.number });
            }
        }
        i += 1;
    }
    due
}

}

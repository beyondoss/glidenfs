//! What a test of the server reads and sets that no request can. Built only
//! with `test-util`, which only dev-dependencies turn on.

use crate::plan::Outcome;
use crate::reserve::Resource;
use crate::state::State;
use crate::types::{ClientId, SessionId, Types};
use glidenfs_kernels::{courtesy::Standing, session_replay::Phase};

impl<T: Types> State<T> {
    /// RECLAIM_COMPLETE for a client of an export without recovery, without
    /// spending a slot's sequence ID on it.
    pub fn reclaim_completed_for_test(&mut self, client: ClientId) -> bool {
        if self.book.enabled() {
            return false;
        }
        let Some(c) = self.clients.get_mut(client) else {
            return false;
        };
        c.complete = true;
        true
    }

    /// (client records, sessions).
    pub fn census_for_test(&self) -> (usize, usize) {
        (self.clients.iter().count(), self.sessions.iter().count())
    }

    /// Whether `client` holds an open or a lock.
    pub fn has_state_for_test(&self, client: ClientId) -> bool {
        self.has_state(client)
    }

    /// Whether `client` lapsed and is kept as a courtesy client.
    pub fn courtesy_for_test(&self, client: ClientId) -> bool {
        self.clients
            .get(client)
            .is_some_and(|c| matches!(c.standing, Standing::Courtesy { .. }))
    }

    /// When the client of `session` last renewed its lease.
    pub fn renewed_for_test(&self, session: SessionId) -> Option<u64> {
        let client = self.sessions.get(session)?.client;
        self.clients.get(client).map(|c| c.renewed)
    }

    /// Put slot 0 of a new session just short of the sequence ID's wrap.
    pub fn seed_before_wrap_for_test(&mut self, session: SessionId) -> bool {
        let Some(slot) = self
            .sessions
            .get_mut(session)
            .and_then(|s| s.slots.first_mut())
        else {
            return false;
        };
        if slot.phase != Phase::New {
            return false;
        }
        slot.phase = Phase::Done {
            serial: u32::MAX - 1,
            replayable: false,
        };
        true
    }

    /// What a slot of `session` keeps, in the replay kernel's terms.
    pub fn slot_phase_for_test(&self, session: SessionId, slot: u32) -> Option<Phase> {
        let slot = usize::try_from(slot).ok()?;
        self.sessions.get(session)?.slots.get(slot).map(|s| s.phase)
    }

    /// The client of `session`.
    pub fn client_for_test(&self, session: SessionId) -> Option<ClientId> {
        self.sessions.get(session).map(|s| s.client)
    }

    /// Say the client of `session` last renewed at `at`.
    pub fn set_renewed_for_test(&mut self, session: SessionId, at: u64) -> bool {
        let Some(client) = self.sessions.get(session).map(|s| s.client) else {
            return false;
        };
        self.clients
            .get_mut(client)
            .map(|c| c.renewed = at)
            .is_some()
    }

    /// Drop `client` with everything it holds, as its expiry does.
    pub fn forget_for_test(&mut self, now: u64, client: ClientId) -> Outcome<T> {
        self.step(now, |state, ctx| state.drop_state(ctx, client))
    }

    /// Bound the resident table to `count` objects besides the root.
    pub fn set_handle_limit_for_test(&mut self, count: usize) {
        self.nodes.set_count(count.saturating_add(1));
    }

    /// Whether unstable writes of `object` wait for a flush.
    pub fn pending_for_test(&self, object: T::Object) -> bool {
        self.nodes.get(object).is_some_and(|n| n.witness.is_some())
    }

    /// Replace the witness of `object`'s pending writes, so that flushing it
    /// fails as `fd` does.
    pub fn set_witness_for_test(&mut self, object: T::Object, fd: T::Fd) -> bool {
        let Some(witness) = self.nodes.get_mut(object).and_then(|n| n.witness.as_mut()) else {
            return false;
        };
        *witness = fd;
        true
    }

    /// The write accounting of `object`: (unflushed writes, flushes that took
    /// writes, whether a flush runs).
    pub fn flush_for_test(&self, object: T::Object) -> Option<(bool, u64, bool)> {
        let flush = self.nodes.get(object)?.flush;
        Some((flush.dirty, flush.taken, flush.flushing.is_some()))
    }

    /// Start the count of flushes that took writes at `taken`.
    pub fn set_taken_for_test(&mut self, object: T::Object, taken: u64) -> bool {
        self.nodes
            .get_mut(object)
            .map(|n| n.flush.taken = taken)
            .is_some()
    }

    /// The witness of `object`'s pending writes.
    pub fn witness_for_test(&self, object: T::Object) -> Option<T::Fd> {
        self.nodes.get(object)?.witness.clone()
    }

    /// Requests parked for `object`, and for the end of its running flush.
    pub fn waiting_for_test(&self, object: T::Object) -> (usize, usize) {
        (
            self.reserved.waiters(Resource::Object(object)).count(),
            self.reserved.waiters(Resource::Flush(object)).count(),
        )
    }

    /// Whether some client may still reclaim.
    pub fn reclaiming_for_test(&self) -> bool {
        self.book.waiting()
    }

    /// Handles held, the root included.
    pub fn resident_for_test(&self) -> usize {
        self.nodes.iter().count()
    }
}

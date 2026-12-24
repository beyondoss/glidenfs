//! What the ownership program asks of State. An owner is a sandbox's client
//! holding folders: it counts as state of its NFS client, so the record is
//! kept, and is never replaced by another principal, lapsed or not.

use crate::holding::Held;
use crate::op::StateId;
use crate::state::State;
use crate::types::{ClientId, SessionId, Types};
use alloc::vec::Vec;
use glidenfs_kernels::{admission::Principal, courtesy::Standing};

impl<T: Types> State<T> {
    /// The client of a live session and who established it.
    pub fn session_client(&self, session: SessionId) -> Option<(ClientId, Principal)> {
        let client = self.session(session)?.client;
        let record = self.clients.get(client)?;
        Some((client, record.principal.clone()))
    }

    /// Whether `client` holds folders as an owner.
    pub fn set_owner(&mut self, client: ClientId, owner: bool) {
        if let Some(c) = self.clients.get_mut(client) {
            c.owner_holds = owner;
        }
    }

    pub(crate) fn owns(&self, client: ClientId) -> bool {
        self.clients.get(client).is_some_and(|c| c.owner_holds)
    }

    /// Its record is gone: another boot took its place, or it said goodbye.
    pub fn client_gone(&self, client: ClientId) -> bool {
        self.clients.get(client).is_none()
    }

    /// Its lease ran out, or its record is gone.
    pub fn client_lapsed(&self, client: ClientId) -> bool {
        self.clients
            .get(client)
            .is_none_or(|c| matches!(c.standing, Standing::Courtesy { .. }))
    }

    /// State of its was taken that it has not freed yet.
    pub fn client_revoked(&self, client: ClientId) -> bool {
        self.has_revoked(client)
    }

    /// Every object another client than `client` has open or locked.
    pub fn held_by_others(&self, client: ClientId) -> Vec<T::Object> {
        self.states
            .iter()
            .filter(|(_, h)| h.client != client && !h.revoked())
            .map(|(_, h)| h.file)
            .collect()
    }

    /// The file and stateid of the open `client` made under `owner`: an owner
    /// whose open-owners each name one file has at most one.
    pub fn open_under(&self, client: ClientId, owner: &[u8]) -> Option<(T::Object, StateId)> {
        self.of_client(client).into_iter().find_map(|other| {
            let held = self.states.get(other)?;
            (held.owner == owner && matches!(held.held, Held::Open { .. })).then_some((
                held.file,
                StateId {
                    seq: held.seq,
                    other,
                },
            ))
        })
    }

    /// Whether clients may still be reclaiming.
    pub fn in_grace(&self, now: u64) -> bool {
        self.book.in_grace(now)
    }
}

//! A full table. Clients that are dead, their lease lapsed, are given up to
//! make room (RFC 8881 §8.4.3 lets the server free their state). A table that
//! is full of live ones gives an answer that ends.

use crate::bounded::Weigh;
use crate::reply::Status;
use crate::session::{Client, Next, Stage};
use crate::state::{Ctx, State};
use crate::types::{ClientId, Key, Types};
use glidenfs_kernels::{admission::Principal, courtesy::Standing};

/// The table that is full.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Room {
    Clients,
    Sessions,
    States,
    Ranges,
    /// A place in the recovery book.
    Records,
}

impl<T: Types> State<T> {
    pub(crate) fn lapsed(&self, c: &Client<T>, now: u64) -> bool {
        matches!(c.standing, Standing::Courtesy { .. })
            || now.saturating_sub(c.renewed) >= self.limits.lease
    }

    /// Whether `who` is at its own share of the table, so that only giving up
    /// its own records helps.
    fn at_share(&self, room: Room, who: &Principal) -> bool {
        let (held, limit) = match room {
            Room::Clients => (self.clients.held(who), self.limits.clients),
            Room::Sessions => (self.sessions.held(who), self.limits.sessions),
            Room::States => (self.states.held(who), self.limits.states),
            Room::Ranges => (self.ranges.held(who), self.limits.ranges),
            // Any dead client's place will do.
            Room::Records => return false,
        };
        held >= limit.share
    }

    fn occupies(&self, id: ClientId, room: Room) -> bool {
        match room {
            Room::Clients => true,
            Room::Records => self.clients.get(id).is_some_and(|c| c.confirmed),
            Room::Sessions => self.sessions.by(&id).next().is_some(),
            Room::States => !self.of_client(id).is_empty(),
            Room::Ranges => self
                .of_client(id)
                .into_iter()
                .any(|s| self.ranges_of(s).next().is_some()),
        }
    }

    /// What a refusal for a full table answers: `status` when the export's own
    /// table is full, DELAY when the machine has no memory to lend, which
    /// another export giving some back cures.
    pub(crate) fn full(&self, status: Status) -> Status {
        if self.growth.memory {
            status
        } else {
            Status::Delay
        }
    }

    /// Give up the longest dead client that holds room in the full table, and
    /// run the request again. `None` when nobody is dead. The scan runs only
    /// when a table refuses.
    pub(crate) fn make_room(&mut self, ctx: &mut Ctx<T>, key: Key, room: Room) -> Option<Next<T>> {
        // A record of the client, or one the sender asks for itself.
        let who = match room {
            Room::Clients | Room::Sessions | Room::Records => {
                self.requests.get(key)?.caller.principal.clone()
            }
            Room::States | Room::Ranges => self.payer(key)?,
        };
        let own_only = self.at_share(room, &who);
        let (victim, confirmed) = self
            .clients
            .iter()
            .filter(|(id, c)| {
                c.busy.is_none()
                    && c.running == 0
                    && self.lapsed(c, ctx.now)
                    && (!own_only || c.principal == who)
                    && self.occupies(*id, room)
            })
            .min_by_key(|(_, c)| c.renewed)
            .map(|(id, c)| (id, c.confirmed))?;
        if confirmed {
            return Some(self.record_first_forget(ctx, key, victim));
        }
        self.release(ctx, key);
        self.drop_state(ctx, victim);
        Some(Next::Again(Stage::Start))
    }
}

/// Bytes a client record charges.
pub(crate) fn client_bytes<T: Types>(owner: &[u8]) -> usize {
    owner
        .len()
        .saturating_mul(2)
        .saturating_add(size_of::<Client<T>>())
}

impl<T: Types> Weigh for Client<T> {
    /// co_ownerid. Its copy in the index is charged too.
    type By = alloc::vec::Vec<u8>;
    fn weight(&self) -> usize {
        client_bytes::<T>(&self.owner)
    }
    fn by(&self) -> [Option<Self::By>; 2] {
        [Some(self.owner.clone()), None]
    }
}

//! Opens and byte-range locks: one table of stateids (RFC 8881 §§8.2, 9).
//! A revoked stateid keeps its entry until its client frees it, so it can
//! always answer for itself.

mod conflict;
mod free;
mod lock;
mod open;
mod stateid;

pub(crate) use conflict::Claimants;
pub(crate) use lock::{Locked, Wanted};
pub(crate) use stateid::{Named, Wants};

use crate::bounded::Weigh;
use crate::plan::Outcome;
use crate::state::State;
use crate::types::{ClientId, Types};
use alloc::vec::Vec;
use glidenfs_kernels::shares::Modes;

/// What a stateid can be looked up by.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum By<F> {
    /// Its file, whether it is a lock state, its client and owner: a prefix of
    /// these finds the opens of a file, or one lock-owner's states, without
    /// passing anyone else's.
    At(F, Kind, ClientId, Vec<u8>),
    Client(ClientId),
}

/// Opens and lock states are looked for apart: a file may have far more lock
/// states than opens. A revoked entry stays the kind it was.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum Kind {
    Open,
    Lock,
}

impl<T: Types> Held<T> {
    fn kind(&self) -> Kind {
        match self {
            Held::Open { .. } | Held::Revoked { under: None } => Kind::Open,
            Held::Lock { .. } | Held::Revoked { under: Some(_) } => Kind::Lock,
        }
    }
}

/// The share modes an open-owner was granted, so that OPEN_DOWNGRADE can only
/// return to some of them (§18.18.3).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(crate) struct Grants {
    /// Whether READ, WRITE and BOTH were each granted.
    access: [bool; 3],
    deny: [bool; 3],
}

impl Grants {
    pub(crate) fn add(&mut self, want: Modes) {
        for (granted, mode) in self.access.iter_mut().zip(1..) {
            *granted |= want.access == mode;
        }
        for (granted, mode) in self.deny.iter_mut().zip(1..) {
            *granted |= want.deny == mode;
        }
    }

    /// Keep the grants inside `requested`, if their union is all of it. A
    /// single grant of BOTH cannot be split.
    fn retain([read, write, both]: [bool; 3], requested: u32) -> Option<[bool; 3]> {
        match requested {
            0 => Some([false; 3]),
            1 => read.then_some([true, false, false]),
            2 => write.then_some([false, true, false]),
            _ => (both || read && write).then_some([read, write, both]),
        }
    }

    /// Whether READ, WRITE and BOTH were each granted, as access and deny.
    pub(crate) fn parts(self) -> ([bool; 3], [bool; 3]) {
        (self.access, self.deny)
    }

    pub(crate) fn of(access: [bool; 3], deny: [bool; 3]) -> Self {
        Self { access, deny }
    }

    fn downgrade(self, to: Modes) -> Option<Self> {
        Some(Self {
            access: Self::retain(self.access, to.access)?,
            deny: Self::retain(self.deny, to.deny)?,
        })
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Held<T: Types> {
    Open {
        modes: Stored,
        grants: Grants,
        /// A descriptor that can read, and one that can write. They only ever
        /// fill, so none is closed while the open lives.
        fds: [Option<T::Fd>; 2],
    },
    Lock {
        /// The `other` of the open it is under.
        open: u64,
    },
    /// Its file had no name left when the state was saved (§8.5). A
    /// lock state is only ever revoked with its open, and `under` names it
    /// (`None` for the open itself): freeing the open frees them too.
    Revoked { under: Option<u64> },
}

/// The share kernel's `Modes`, with a `Hash`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Stored {
    pub access: u32,
    pub deny: u32,
}

impl From<Stored> for Modes {
    fn from(m: Stored) -> Modes {
        Modes {
            access: m.access,
            deny: m.deny,
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Holding<T: Types> {
    pub client: ClientId,
    pub file: T::Object,
    pub seq: u32,
    /// The open-owner or lock-owner.
    pub owner: Vec<u8>,
    pub held: Held<T>,
}

impl<T: Types> Holding<T> {
    pub(crate) fn revoked(&self) -> bool {
        matches!(self.held, Held::Revoked { .. })
    }

    pub(crate) fn weight_of(owner: &[u8]) -> usize {
        // The owner's copy in the index is charged too.
        owner
            .len()
            .saturating_mul(2)
            .saturating_add(size_of::<Self>())
    }
}

impl<T: Types> Weigh for Holding<T> {
    type By = By<T::Object>;
    fn weight(&self) -> usize {
        Self::weight_of(&self.owner)
    }
    fn by(&self) -> [Option<Self::By>; 2] {
        let at = By::At(self.file, self.held.kind(), self.client, self.owner.clone());
        [Some(at), Some(By::Client(self.client))]
    }
}

impl<T: Types> State<T> {
    /// The states of one kind on a file, of `client` alone when one is named.
    pub(crate) fn on_file(
        &self,
        file: T::Object,
        kind: Kind,
        client: Option<ClientId>,
    ) -> impl Iterator<Item = (u64, &Holding<T>)> {
        let first = client.unwrap_or(ClientId(0));
        self.states
            .from(By::At(file, kind, first, Vec::new()))
            .take_while(move |(by, _)| {
                matches!(by, By::At(f, k, c, _)
                    if *f == file && *k == kind && client.is_none_or(|client| *c == client))
            })
            .filter_map(|(_, id)| Some((id, self.states.get(id)?)))
    }

    /// The states of one kind that one owner holds on a file.
    pub(crate) fn of_owner(
        &self,
        file: T::Object,
        kind: Kind,
        client: ClientId,
        owner: &[u8],
    ) -> impl Iterator<Item = (u64, &Holding<T>)> {
        let by = By::At(file, kind, client, owner.to_vec());
        self.states
            .from(by.clone())
            .take_while(move |(found, _)| **found == by)
            .filter_map(|(_, id)| Some((id, self.states.get(id)?)))
    }

    /// An entry of `held`'s kind entered the table.
    pub(crate) fn count(&mut self, held: &Held<T>) {
        let tally = self.tally.of(held);
        *tally = tally.saturating_add(1);
    }

    /// An entry of `held`'s kind left the table, or is no longer of it.
    pub(crate) fn uncount(&mut self, held: &Held<T>) {
        let n = self.tally.of(held);
        *n = n.saturating_sub(1);
    }

    pub(crate) fn of_client(&self, client: ClientId) -> Vec<u64> {
        self.states.by(&By::Client(client)).collect()
    }

    /// Whether the client holds an open or a lock state nothing revoked.
    pub(crate) fn has_state(&self, client: ClientId) -> bool {
        self.states.by(&By::Client(client)).any(|id| {
            self.states
                .get(id)
                .is_some_and(|h| !matches!(h.held, Held::Revoked { .. }))
        })
    }

    /// Asked on every SEQUENCE, so the table is only searched while some
    /// stateid in it is revoked.
    pub(crate) fn has_revoked(&self, client: ClientId) -> bool {
        self.tally.revoked > 0
            && self.states.by(&By::Client(client)).any(|id| {
                self.states
                    .get(id)
                    .is_some_and(|h| matches!(h.held, Held::Revoked { .. }))
            })
    }

    /// Remove a stateid with its ranges, giving up the descriptors it held.
    pub(crate) fn discard(&mut self, id: u64, out: &mut Outcome<T>) {
        self.unlock_all(id);
        if let Some(holding) = self.states.remove(id) {
            self.uncount(&holding.held);
            retire(&holding.held, &mut out.retired);
            self.reap(out, holding.file);
        }
    }
}

impl crate::state::Tally {
    fn of<T: Types>(&mut self, held: &Held<T>) -> &mut usize {
        match held {
            Held::Open { .. } => &mut self.opens,
            Held::Lock { .. } => &mut self.locks,
            Held::Revoked { .. } => &mut self.revoked,
        }
    }
}

/// The descriptors of an entry that is going, each once.
pub(crate) fn retire<T: Types>(held: &Held<T>, retired: &mut Vec<T::Fd>) {
    if let Held::Open { fds: [a, b], .. } = held {
        retired.extend(a.clone());
        retired.extend(b.clone().filter(|b| a.as_ref() != Some(b)));
    }
}

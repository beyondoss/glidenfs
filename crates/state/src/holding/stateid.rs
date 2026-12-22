//! Which state a stateid names (§§8.2.3, 8.2.4). The seqid rule is the
//! `stateid` kernel's.

use super::{Held, Holding};
use crate::op::StateId;
use crate::reply::Status;
use crate::state::State;
use crate::types::{ClientId, Key, Types};
use glidenfs_kernels::stateid::{Seqid, check};

/// The types of stateid an operation takes.
#[derive(Clone, Copy)]
pub(crate) enum Wants {
    Open,
    Lock,
    Either,
}

/// Whether `id` carries the seqid of its entry, or zero.
fn current<T: Types>(id: StateId, holding: &Holding<T>) -> Result<(), Status> {
    match check(id.seq, holding.seq) {
        Seqid::Current => Ok(()),
        Seqid::Old => Err(Status::OldStateid),
        Seqid::Bad => Err(Status::BadStateid),
    }
}

/// What a stateid stands for.
pub(crate) enum Named {
    /// The anonymous or the READ bypass stateid: no open goes with it.
    Anonymous,
    /// An entry of the table, live.
    Entry(u64),
}

impl<T: Types> State<T> {
    /// The entry `id` of `client`, refused as EXPIRED once revoked: §8.4.3,
    /// operations with a revoked stateid fail with NFS4ERR_EXPIRED.
    fn entry(&self, client: ClientId, id: StateId) -> Result<&Holding<T>, Status> {
        let holding = self
            .states
            .get(id.other)
            .filter(|h| h.client == client)
            .ok_or(Status::BadStateid)?;
        if matches!(holding.held, Held::Revoked) {
            return Err(Status::Expired);
        }
        Ok(holding)
    }

    /// Resolve `id` for an operation on the current file that takes `wanted`
    /// stateids. In the order of §8.2.4: the file, then the type, then the
    /// seqid.
    pub(crate) fn resolve(
        &self,
        key: Key,
        id: StateId,
        file: T::Object,
        wanted: Wants,
    ) -> Result<Named, Status> {
        if id == StateId::ANONYMOUS || id == StateId::BYPASS {
            return Ok(Named::Anonymous);
        }
        let client = self.client_of(key).ok_or(Status::BadStateid)?;
        if id.special() {
            return Err(Status::BadStateid);
        }
        let holding = self.entry(client, id)?;
        let typed = match wanted {
            Wants::Open => matches!(holding.held, Held::Open { .. }),
            Wants::Lock => matches!(holding.held, Held::Lock { .. }),
            Wants::Either => true,
        };
        #[cfg(feature = "mut_seqid_before_type")]
        current(id, holding)?;
        if holding.file != file || !typed {
            return Err(Status::BadStateid);
        }
        current(id, holding)?;
        Ok(Named::Entry(id.other))
    }

    /// The open behind an open or lock stateid: its `other`.
    pub(crate) fn open_behind(&self, id: u64) -> Option<u64> {
        match self.states.get(id)?.held {
            Held::Open { .. } => Some(id),
            Held::Lock { open } => Some(open),
            Held::Revoked => None,
        }
    }

    /// The `other` of the open stateid `id` names.
    pub(crate) fn resolve_open(
        &self,
        key: Key,
        id: StateId,
        file: T::Object,
    ) -> Result<u64, Status> {
        match self.resolve(key, id, file, Wants::Open)? {
            Named::Entry(id) => Ok(id),
            Named::Anonymous => Err(Status::BadStateid),
        }
    }

    /// TEST_STATEID: "the status code that would be returned if that stateid
    /// were to be used". Special stateids are always BAD_STATEID (§18.48.3).
    pub(crate) fn test(&self, client: ClientId, id: StateId) -> Status {
        if id.special() {
            return Status::BadStateid;
        }
        self.entry(client, id)
            .and_then(|holding| current(id, holding))
            .err()
            .unwrap_or(Status::Ok)
    }
}

//! The recovery records State asks to be written (RFC 8881 §8.4.3). State
//! decides what a client may do after a restart; this only keeps it on disk,
//! as `Work::Confirm`, `Work::Record` and `Work::Expire` say.
//!
//! State never sees a `co_ownerid`: it is given [`Records::owner`], a keyed
//! hash, so that the names it compares are the names the snapshot holds.
use super::snapshot::{self, Kind, Snapshot};
use crate::core::Server;
use glidenfs_state::{Done, Recovered, Recovery, Work};
use std::{fs::File, io};

/// The most records the snapshot holds.
#[cfg(test)]
pub(crate) use super::snapshot::LIMIT;

/// Bytes of the owner's hash in a record; the verifier fills the rest.
const OWNER_BYTES: usize = 24;
type Id = [u8; 32];

/// Why a record write did not happen.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotWritten {
    /// The book is at its limit. Nothing changed.
    Full,
    /// The write failed, perhaps after the rename, so what is on disk is not
    /// known. No later write is tried: State must fence the export.
    Uncertain,
}

pub(crate) struct Records {
    /// What names clients.
    names: [u8; 32],
    snapshot: Snapshot,
    records: snapshot::Records,
    /// The records found at start, in the order `Work::Expire` names them.
    loaded: Vec<Id>,
    failed: bool,
    /// Records refused at the snapshot's limit.
    refused: crate::report::Counter,
}

impl Records {
    /// Read the snapshot in `private`. `bind` checks it against the epoch
    /// counter and gives the stamp for later writes; a failure stops startup.
    pub(crate) fn load(
        private: &File,
        key: Id,
        names: Id,
        grant: Id,
        bind: impl FnOnce(Option<u64>) -> io::Result<u64>,
    ) -> io::Result<Self> {
        let (mut snapshot, mut records) = Snapshot::load(private, &key)?;
        let epoch = bind(snapshot.loaded())?;
        snapshot.stamp_with(epoch);
        // No reclaim crosses grants: another grant's records go, before
        // anything is served.
        if snapshot.regrant(grant) {
            records.clear();
            snapshot.store(&records)?;
        }
        Ok(Self {
            names,
            snapshot,
            loaded: records.keys().copied().collect(),
            records,
            failed: false,
            refused: crate::report::Counter::new(),
        })
    }

    /// The name State knows the client of `co_ownerid` by.
    pub(crate) fn owner(&self, co_ownerid: &[u8]) -> Vec<u8> {
        let hash = blake3::Hasher::new_keyed(&self.names)
            .update(b"glidenfs/client/v1")
            .update(co_ownerid)
            .finalize();
        hash.as_bytes().iter().copied().take(OWNER_BYTES).collect()
    }

    /// What the previous instance left, for `State::new`.
    pub(crate) fn recovery(&self, deadline: u64) -> Recovery {
        let records = self
            .loaded
            .iter()
            .filter_map(|id| {
                let (owner, verifier) = id.split_first_chunk::<OWNER_BYTES>()?;
                Some(Recovered {
                    owner: owner.to_vec(),
                    verifier: u64::from_be_bytes(verifier.try_into().ok()?),
                    kind: *self.records.get(id)?,
                })
            })
            .collect();
        Recovery { records, deadline }
    }

    /// Run one of State's record writes. A full book changed nothing; after a
    /// failed write State must fence the export.
    pub(crate) fn execute(&mut self, work: Work<Server>) -> Done<Server> {
        let written = match work {
            // `replaces` is the earlier incarnation of the same owner, which
            // is how `confirm` finds it.
            Work::Confirm {
                owner, verifier, ..
            } => self.confirm(&owner, verifier),
            Work::Record {
                owner,
                verifier,
                kind,
                ..
            } => self.record(&owner, verifier, kind),
            Work::Expire { record } => self.expire(record),
            _ => {
                crate::report::report(format_args!("a plan that is no record write"));
                return Done::Err;
            }
        };
        match written {
            Ok(()) => Done::Ok,
            Err(NotWritten::Full) => Done::Err,
            Err(NotWritten::Uncertain) => Done::FlushFailed,
        }
    }

    fn id(owner: &[u8], verifier: u64) -> Result<Id, NotWritten> {
        let mut id = [0; 32];
        let (name, stamp) = id.split_at_mut(OWNER_BYTES);
        if owner.len() != name.len() {
            return Err(NotWritten::Uncertain);
        }
        name.copy_from_slice(owner);
        stamp.copy_from_slice(&verifier.to_be_bytes());
        Ok(id)
    }

    /// Publish `change` of the records, if it changes anything.
    fn write(&mut self, change: impl FnOnce(&mut snapshot::Records)) -> Result<(), NotWritten> {
        if self.failed {
            return Err(NotWritten::Uncertain);
        }
        let mut next = self.records.clone();
        change(&mut next);
        if next == self.records {
            return Ok(());
        }
        self.snapshot.store(&next).map_err(|e| {
            crate::report::report(format_args!(
                "recovery snapshot write failed, new state refused: {e}"
            ));
            self.failed = true;
            NotWritten::Uncertain
        })?;
        self.records = next;
        Ok(())
    }

    /// The records of what was resumed, in place of what is there: clients
    /// no longer admitted have none.
    pub(crate) fn keep(&mut self, kept: &[(Vec<u8>, u64, Kind)]) -> Result<(), NotWritten> {
        let kept = kept
            .iter()
            .map(|(owner, verifier, kind)| Ok((Self::id(owner, *verifier)?, *kind)))
            .collect::<Result<Vec<_>, NotWritten>>()?;
        self.write(|records| {
            records.clear();
            records.extend(kept);
        })
    }

    /// A client confirmed: the record of an earlier incarnation goes
    /// (§18.36.4).
    pub(crate) fn confirm(&mut self, owner: &[u8], verifier: u64) -> Result<(), NotWritten> {
        let new = Self::id(owner, verifier)?;
        self.write(|records| {
            records.retain(|id, _| !id.starts_with(owner) || *id == new);
        })
    }

    /// Set what the client may do after a restart; `None` forgets it.
    pub(crate) fn record(
        &mut self,
        owner: &[u8],
        verifier: u64,
        kind: Option<Kind>,
    ) -> Result<(), NotWritten> {
        let id = Self::id(owner, verifier)?;
        let full = self.records.len() >= snapshot::LIMIT && !self.records.contains_key(&id);
        if kind.is_some() && full {
            self.refused.bump(
                "grace_records_refused",
                &"reclaim records at the book limit",
            );
            return Err(NotWritten::Full);
        }
        self.write(|records| match kind {
            Some(kind) => {
                records.insert(id, kind);
            }
            None => {
                records.remove(&id);
            }
        })
    }

    /// Grace gave up on the `at`th record found at start.
    pub(crate) fn expire(&mut self, at: usize) -> Result<(), NotWritten> {
        let id = *self.loaded.get(at).ok_or(NotWritten::Uncertain)?;
        self.write(|records| {
            records.remove(&id);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8881 §18.36.4 and §8.4.3: one record per client owner, and a failed
    /// write is never retried. A unit test: a wire client cannot make the
    /// snapshot write fail between two restarts.
    #[test]
    fn a_new_incarnation_replaces_the_record_and_a_failed_write_stops_the_book() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("glidenfs-records-{}", std::process::id()));
        std::fs::create_dir(&root)?;
        let open = || Records::load(&File::open(&root)?, [7; 32], [7; 32], [7; 32], |_| Ok(1));
        let checked = (|| -> io::Result<()> {
            let mut book = open()?;
            let owner = book.owner(b"client");
            assert_eq!(book.record(&owner, 1, Some(Kind::Eligible)), Ok(()));
            assert_eq!(book.confirm(&owner, 2), Ok(()));
            assert!(open()?.recovery(0).records.is_empty());
            assert_eq!(book.record(&owner, 2, Some(Kind::Eligible)), Ok(()));
            // A non-file blocks replacement of the staging name.
            let staging = root.join(".glidenfs-clients.tmp");
            std::fs::remove_file(&staging)?;
            std::fs::create_dir(&staging)?;
            assert_eq!(book.record(&owner, 2, None), Err(NotWritten::Uncertain));
            std::fs::remove_dir(&staging)?;
            assert_eq!(book.record(&owner, 2, None), Err(NotWritten::Uncertain));
            let kept = open()?.recovery(0).records;
            assert_eq!(kept.len(), 1);
            assert!(kept.iter().all(|r| r.verifier == 2 && r.owner == owner));
            // Grace gives up on the record the next start finds (§8.4.2.1).
            assert_eq!(open()?.expire(0), Ok(()));
            assert!(open()?.recovery(0).records.is_empty());
            Ok(())
        })();
        std::fs::remove_dir_all(&root)?;
        checked
    }

    /// A peer added to or taken off an export's grant: the export starts, and
    /// nobody reclaims across the change, nor on the way back.
    #[test]
    fn another_grants_records_are_dropped_and_the_export_starts() -> io::Result<()> {
        let id = getrandom::u64().map_err(io::Error::other)?;
        let root = std::env::temp_dir().join(format!("glidenfs-regrant-{id:x}"));
        std::fs::create_dir(&root)?;
        let under = |grant| Records::load(&File::open(&root)?, [7; 32], [7; 32], grant, |_| Ok(1));
        let checked = (|| -> io::Result<()> {
            let mut book = under([1; 32])?;
            let owner = book.owner(b"client");
            book.confirm(&owner, 1)
                .and_then(|()| book.record(&owner, 1, Some(Kind::Eligible)))
                .map_err(|_refused| io::Error::other("not recorded"))?;
            assert_eq!(under([1; 32])?.recovery(0).records.len(), 1);
            assert!(under([2; 32])?.recovery(0).records.is_empty());
            assert!(under([1; 32])?.recovery(0).records.is_empty());
            Ok(())
        })();
        std::fs::remove_dir_all(&root)?;
        checked
    }
}

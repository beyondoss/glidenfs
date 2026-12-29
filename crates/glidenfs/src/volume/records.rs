//! The recovery records State asks to be written (RFC 8881 §8.4.3). State
//! decides what a client may do after a restart; this only keeps it on disk,
//! as `Work::Confirm`, `Work::Record` and `Work::Expire` say.
//!
//! State never sees a `co_ownerid`: it is given [`Records::owner`], a keyed
//! hash, so that the names it compares are the names the snapshot holds. The
//! snapshot names a client's principal the same way, so it stays of one size
//! however long the principal is.
use super::snapshot::{self, Entry, Kind, Snapshot};
use crate::core::Server;
use glidenfs_kernels::admission::Principal;
use glidenfs_state::{Done, Found, Recovered, Recovery, Work};
use std::{collections::BTreeMap, fs::File, io};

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

/// The keys and terms a start reads and writes records under.
pub(crate) struct Keys {
    /// Tags the snapshot: the volume's alone.
    pub(crate) tag: Id,
    /// What names clients and their principals.
    pub(crate) names: Id,
    /// How the export acts for its callers (`resume::digest`).
    pub(crate) terms: Id,
}

/// Whether the grant still admits `who`: the one rule for what a client keeps
/// across a start, resumed or reclaimed.
pub(crate) fn admits(members: &[Principal], who: &Principal) -> bool {
    members.contains(who)
}

pub(crate) struct Records {
    /// What names clients and their principals.
    names: [u8; 32],
    /// Whether the records found were written under this start's terms.
    same_terms: bool,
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
        keys: Keys,
        bind: impl FnOnce(Option<u64>) -> io::Result<u64>,
    ) -> io::Result<Self> {
        let (mut snapshot, records, same_terms) = Snapshot::load(private, &keys.tag, &keys.terms)?;
        let epoch = bind(snapshot.loaded())?;
        snapshot.stamp_with(epoch);
        Ok(Self {
            names: keys.names,
            same_terms,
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

    /// The records on disk, whoever's they are.
    #[cfg(test)]
    pub(crate) fn found(&self) -> Vec<(Vec<u8>, u64, Kind)> {
        self.records
            .iter()
            .filter_map(|(id, entry)| {
                let (owner, verifier) = id.split_first_chunk::<OWNER_BYTES>()?;
                let verifier = u64::from_be_bytes(verifier.try_into().ok()?);
                Some((owner.to_vec(), verifier, entry.kind))
            })
            .collect()
    }

    /// The hash the snapshot names `principal` by.
    fn who(&self, principal: &Principal) -> Id {
        let (flavor, name): (u8, &[u8]) = match principal {
            Principal::Peer(address) => (0, &address.to_be_bytes()),
        };
        *blake3::Hasher::new_keyed(&self.names)
            .update(b"glidenfs/principal/v1")
            .update(&[flavor])
            .update(name)
            .finalize()
            .as_bytes()
    }

    /// What the previous instance left that is still its clients' under this
    /// start's grant, for `State::new`; `members` are the principals it
    /// admits. The others are off the disk when this returns
    /// (`Recovery::under_grant`), and a failed write gives none.
    pub(crate) fn recovery(
        &mut self,
        deadline: u64,
        members: &[Principal],
    ) -> io::Result<Recovery> {
        let named: BTreeMap<Id, &Principal> = members.iter().map(|p| (self.who(p), p)).collect();
        let found = self
            .loaded
            .iter()
            .filter_map(|id| {
                let (owner, verifier) = id.split_first_chunk::<OWNER_BYTES>()?;
                let entry = self.records.get(id)?;
                Some(Found {
                    owner: owner.to_vec(),
                    verifier: u64::from_be_bytes(verifier.try_into().ok()?),
                    kind: entry.kind,
                    principal: named.get(&entry.who).map(|&p| p.clone()),
                })
            })
            .collect();
        let same_terms = self.same_terms;
        let recovery = Recovery::under_grant(
            found,
            deadline,
            same_terms,
            |who| admits(members, who),
            |kept| {
                self.keep(kept).map_err(|failed| {
                    io::Error::other(format!(
                        "client records of those the grant no longer admits not removed: {failed:?}"
                    ))
                })
            },
        )?;
        // What grace expires is named by its place among these.
        self.loaded = recovery
            .records
            .iter()
            .map(|r| Self::id(&r.owner, r.verifier))
            .collect::<Result<_, _>>()
            .map_err(|failed| io::Error::other(format!("a record unreadable: {failed:?}")))?;
        Ok(recovery)
    }

    /// The records found at start by their places, for a server that takes
    /// over: its own reading of the disk may order them otherwise.
    pub(crate) fn places(&self) -> &[Id] {
        &self.loaded
    }

    pub(crate) fn keep_places(&mut self, places: Vec<Id>) {
        self.loaded = places;
    }

    /// Run one of State's record writes. A full book changed nothing; after a
    /// failed write State must fence the export.
    pub(crate) fn execute(&mut self, work: Work<Server>) -> Done<Server> {
        let written = match work {
            // `replaces` is the earlier incarnation of the same owner, which
            // is how `confirm` finds it.
            Work::Confirm {
                owner,
                verifier,
                principal,
                ..
            } => self.confirm(&owner, verifier, &principal),
            Work::Record {
                owner,
                verifier,
                principal,
                kind,
                ..
            } => self.record(&owner, verifier, &principal, kind),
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
        let parts = id.split_at_mut_checked(OWNER_BYTES);
        let (name, stamp) = parts.ok_or(NotWritten::Uncertain)?;
        crate::xdr::copy(name, owner).ok_or(NotWritten::Uncertain)?;
        crate::xdr::copy(stamp, &verifier.to_be_bytes()).ok_or(NotWritten::Uncertain)?;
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
    pub(crate) fn keep(&mut self, kept: &[Recovered]) -> Result<(), NotWritten> {
        let kept = kept
            .iter()
            .map(|r| {
                let entry = Entry {
                    kind: r.kind,
                    who: self.who(&r.principal),
                };
                Ok((Self::id(&r.owner, r.verifier)?, entry))
            })
            .collect::<Result<Vec<_>, NotWritten>>()?;
        self.write(|records| {
            records.clear();
            records.extend(kept);
        })
    }

    /// A client confirmed: the record of an earlier incarnation goes
    /// (§18.36.4).
    pub(crate) fn confirm(
        &mut self,
        owner: &[u8],
        verifier: u64,
        principal: &Principal,
    ) -> Result<(), NotWritten> {
        let new = Self::id(owner, verifier)?;
        let who = self.who(principal);
        self.write(|records| {
            records.retain(|id, entry| !id.starts_with(owner) || *id == new && entry.who == who);
        })
    }

    /// Set what the client may do after a restart; `None` forgets it.
    pub(crate) fn record(
        &mut self,
        owner: &[u8],
        verifier: u64,
        principal: &Principal,
        kind: Option<Kind>,
    ) -> Result<(), NotWritten> {
        let id = Self::id(owner, verifier)?;
        let who = self.who(principal);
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
                records.insert(id, Entry { kind, who });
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
        let keys = || Keys {
            tag: [7; 32],
            names: [7; 32],
            terms: [7; 32],
        };
        let open = || Records::load(&File::open(&root)?, keys(), |_| Ok(1));
        let peer = Principal::Peer(1);
        let found = || open()?.recovery(0, std::slice::from_ref(&peer));
        let checked = (|| -> io::Result<()> {
            let mut book = open()?;
            let owner = book.owner(b"client");
            assert_eq!(book.record(&owner, 1, &peer, Some(Kind::Eligible)), Ok(()));
            assert_eq!(book.confirm(&owner, 2, &peer), Ok(()));
            assert!(found()?.records.is_empty());
            assert_eq!(book.record(&owner, 2, &peer, Some(Kind::Eligible)), Ok(()));
            // A non-file blocks replacement of the staging name.
            let staging = root.join(".glidenfs-clients.tmp");
            std::fs::remove_file(&staging)?;
            std::fs::create_dir(&staging)?;
            assert_eq!(
                book.record(&owner, 2, &peer, None),
                Err(NotWritten::Uncertain)
            );
            std::fs::remove_dir(&staging)?;
            assert_eq!(
                book.record(&owner, 2, &peer, None),
                Err(NotWritten::Uncertain)
            );
            let kept = found()?.records;
            assert_eq!(kept.len(), 1);
            assert!(kept.iter().all(|r| r.verifier == 2 && r.owner == owner));
            // Grace gives up on the record the next start finds (§8.4.2.1).
            let mut next = open()?;
            next.recovery(0, std::slice::from_ref(&peer))?;
            assert_eq!(next.expire(0), Ok(()));
            assert!(found()?.records.is_empty());
            Ok(())
        })();
        std::fs::remove_dir_all(&root)?;
        checked
    }
}

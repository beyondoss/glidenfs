//! What a clean stop keeps of one export's state, and the state a start makes
//! of it (RFC 8881 §8.4.2): the confirmed clients, their opens and locks and
//! the stateid counter. Sessions, slots, requests, reservations, descriptors
//! and change values are not kept: a client finds its session gone
//! (BADSESSION), makes another on the same client ID and carries on with the
//! stateids it has.
//!
//! State does no I/O. The server writes the [`Image`] down, opens the files
//! [`Image::files`] lists and hands them to [`State::resume`].
//!
//! What is certain and what is not do not look the same. An open whose file
//! has no name left at the stop is saved revoked: nobody else can ever open
//! it. Every other open must be made again, or nothing is resumed: a file
//! that cannot be opened may still be there for another client to lock.

use crate::holding::Locked;
use crate::holding::{Grants, Held, Holding, Stored};
use crate::plan::{Entry, Outcome};
use crate::reply::Res;
use crate::state::{Ctx, Limits, State};
use crate::types::{Channel, ClientId, SessionId, Types};
use crate::{Recovered, Recovery, session::Client};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use glidenfs_kernels::{
    admission::Principal, courtesy::Standing, grace::Kind, range::Range, session_replay::Phase,
};

/// The state of one export at a clean stop.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Image<O> {
    /// The time it was taken, which the next instance's time goes on from.
    pub time: u64,
    /// The last `other` given out: none is given twice (§8.2.4).
    pub issued: u64,
    /// The confirmed clients.
    pub clients: Vec<ClientImage>,
    /// Their open and lock stateids, revoked ones included.
    pub stateids: Vec<StateImage<O>>,
    /// Their locked ranges, by the `other` of the lock stateid.
    pub ranges: Vec<(u64, Range)>,
}

/// One confirmed client.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ClientImage {
    /// The client ID it keeps.
    pub id: ClientId,
    /// The name of its co_ownerid.
    pub owner: Vec<u8>,
    /// co_verifier.
    pub verifier: u64,
    /// Who established it (§18.35.4).
    pub principal: Principal,
    /// `spo_must_enforce` under SP4_MACH_CRED.
    pub machine: Option<u64>,
    /// The sequence ID of its last CREATE_SESSION, `None` before the first.
    pub created: Option<CreateImage>,
    /// What its record on disk lets it do after a crash.
    pub record: Option<Kind>,
    /// It has sent its global RECLAIM_COMPLETE.
    pub complete: bool,
    /// Since when its lease has been out, for a courtesy client.
    pub courtesy: Option<u64>,
}

/// The one-slot CREATE_SESSION reply cache (§18.36.4).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CreateImage {
    /// The sequence ID.
    pub serial: u32,
    /// The session it made, to be said again to a retransmission. A failure
    /// is not kept: its retransmission is answered SEQ_MISORDERED.
    pub session: Option<(SessionId, Channel, Channel, bool)>,
}

/// One entry of the stateid table.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct StateImage<O> {
    /// The `other` of the stateid.
    pub other: u64,
    /// Whose it is.
    pub client: ClientId,
    /// The file it is of.
    pub file: O,
    /// Its seqid.
    pub seq: u32,
    /// The open-owner or lock-owner.
    pub owner: Vec<u8>,
    /// What it holds.
    pub held: HeldImage,
}

/// What a stateid holds.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum HeldImage {
    /// Share reservations.
    Open {
        /// Access and deny now.
        modes: (u32, u32),
        /// The access and deny modes each granted (§18.18.3).
        grants: ([bool; 3], [bool; 3]),
        /// It has a descriptor that reads, and one that writes.
        fds: [bool; 2],
    },
    /// Byte ranges under the open `open`.
    Lock {
        /// The `other` of that open.
        open: u64,
    },
    /// Revoked, until its client frees it.
    Revoked {
        /// The open a lock state was revoked with.
        under: Option<u64>,
    },
}

impl<O: Copy + Ord> Image<O> {
    /// The files to open again, and whether each is to be read and written.
    /// A revoked stateid needs none.
    pub fn files(&self) -> BTreeMap<O, [bool; 2]> {
        let mut files = BTreeMap::new();
        for state in &self.stateids {
            if let HeldImage::Open { fds, .. } = state.held {
                let wanted: &mut [bool; 2] = files.entry(state.file).or_default();
                *wanted = [wanted[0] || fds[0], wanted[1] || fds[1]];
            }
        }
        files
    }
}

/// A file opened again for one open: the pin, and its descriptors.
#[derive(Debug)]
pub struct Opened<T: Types> {
    /// The object, as a lookup would give it.
    pub entry: Entry<T>,
    /// A descriptor that reads, and one that writes.
    pub fds: [Option<T::Fd>; 2],
}

/// What [`State::resume`] made.
#[derive(Debug)]
pub struct Resumed<T: Types> {
    /// The state to serve with.
    pub state: State<T>,
    /// The records to put on disk before serving, in place of what is there:
    /// each loaded client's name, verifier and kind.
    pub records: Vec<Recovered>,
    /// Clients not loaded.
    pub dropped: usize,
    /// Descriptors State did not keep.
    pub outcome: Outcome<T>,
}

impl<T: Types> State<T> {
    /// What a stop keeps, when the export is at rest: nothing runs or waits,
    /// no record is being written, no grace period runs and nothing failed.
    /// `None` otherwise, and the next instance starts with a grace period.
    /// `gone` is asked for each open whether its file, given by the pin, has
    /// no name left; no is the answer when that cannot be told.
    pub fn image(
        &self,
        now: u64,
        mut gone: impl FnMut(&T::Fd) -> bool,
    ) -> Option<Image<T::Object>> {
        let resting = !self.failed
            && self.requests.is_empty()
            && self.reserved.idle()
            && !self.book.waiting()
            && self.clients.iter().all(|(_, c)| c.busy.is_none());
        if !resting {
            return None;
        }
        let kept = |c: &Client<T>| c.confirmed && c.standing != Standing::Expired;
        let clients: Vec<ClientImage> = self
            .clients
            .iter()
            .filter(|(_, c)| kept(c))
            .map(|(id, c)| client_image(id, c))
            .collect();
        let of_kept = |id: ClientId| self.clients.get(id).is_some_and(kept);
        let stateids: Vec<StateImage<T::Object>> = self
            .states
            .iter()
            .filter(|(_, h)| of_kept(h.client))
            .map(|(other, h)| {
                let mut image = state_image(other, h);
                if matches!(h.held, Held::Open { .. })
                    && self.nodes.get(h.file).is_some_and(|n| gone(&n.pin))
                {
                    // Its lock states are loaded revoked with it.
                    image.held = HeldImage::Revoked { under: None };
                }
                image
            })
            .collect();
        let ranges = stateids
            .iter()
            .flat_map(|s| self.ranges_of(s.other).map(|r| (s.other, r)))
            .collect();
        Some(Image {
            time: now,
            issued: self.issued,
            clients,
            stateids,
            ranges,
        })
    }

    /// The state the next instance serves with. `limits` and `seed` are as
    /// for [`State::new`] with recovery, and time goes on from
    /// `image.time`. `admitted` says whether the export still admits a
    /// principal: a client of one it does not is not loaded, and its record
    /// goes. `open` is asked once for each open, with its file and whether
    /// it read and wrote it. `None` when one it is asked for is not given
    /// with those descriptors: the saved state is then not to be served, and
    /// the server starts with a grace period, in which each client reclaims
    /// what it held. A client with a saved open or lock that finds no room
    /// within `limits` is not loaded at all: its file is still there for
    /// another to lock, so it starts again, as after a conflict.
    pub fn resume(
        limits: Limits,
        seed: u64,
        image: Image<T::Object>,
        admitted: impl Fn(&Principal) -> bool,
        mut open: impl FnMut(T::Object, [bool; 2]) -> Option<Opened<T>>,
    ) -> Option<Resumed<T>> {
        let recovery = Recovery {
            records: Vec::new(),
            deadline: image.time,
        };
        let mut state = Self::new(limits, Some(recovery), seed);
        state.issued = image.issued;
        let mut outcome = Outcome::default();
        let mut dropped = 0;
        for client in &image.clients {
            if !(admitted(&client.principal) && state.load_client(image.time, client)) {
                dropped = usize::saturating_add(dropped, 1);
            }
        }
        // Clients something of which found no room.
        let mut full = BTreeSet::new();
        let mut opened = state.reopen(&mut outcome, &image, &mut open, &mut full)?;
        for stateid in &image.stateids {
            state.load_stateid(stateid, &mut opened, &mut full);
        }
        for (other, range) in image.ranges {
            let locked = state.states.get(other).and_then(|h| {
                Some((
                    matches!(h.held, Held::Lock { .. }),
                    h.client,
                    h.file,
                    state.clients.owner(h.client)?,
                ))
            });
            if let Some((true, client, file, who)) = locked {
                let who = who.clone();
                // Room was there for it in the instance that stopped.
                if state
                    .ranges
                    .insert((other, range.lo), &who, Locked { file, range })
                    .is_err()
                {
                    full.insert(client);
                }
            }
        }
        dropped = dropped.saturating_add(full.len());
        let mut ctx = Ctx::new(image.time);
        for client in full {
            state.drop_state(&mut ctx, client);
        }
        outcome.retired.append(&mut ctx.out.retired);
        for fds in opened.into_values() {
            outcome.retired.extend(fds.into_iter().flatten());
        }
        let records = state.resumed_records();
        Some(Resumed {
            state,
            records,
            dropped,
            outcome,
        })
    }

    fn load_client(&mut self, time: u64, image: &ClientImage) -> bool {
        let (create, created) = match image.created {
            None => (Phase::New, None),
            Some(CreateImage { serial, session }) => (
                Phase::Done {
                    serial,
                    replayable: true,
                },
                session.map(|(session, fore, back, backchannel)| Res::Session {
                    session,
                    fore,
                    back,
                    backchannel,
                }),
            ),
        };
        let standing = match image.courtesy {
            Some(since) => Standing::Courtesy { since },
            None => Standing::Active,
        };
        let client = Client {
            owner: image.owner.clone(),
            verifier: image.verifier,
            principal: image.principal.clone(),
            machine: image.machine,
            confirmed: true,
            create,
            created,
            // A fresh lease: the client could not renew while no server ran.
            renewed: time,
            standing,
            busy: None,
            running: 0,
            owner_holds: false,
            record: image.record,
            complete: image.complete,
        };
        self.clients
            .insert(image.id, &image.principal, client)
            .is_ok()
    }

    /// Admit the files of the loaded clients' opens: the descriptors of each,
    /// by its `other`. `None` when one is not there as it was held.
    fn reopen(
        &mut self,
        out: &mut Outcome<T>,
        image: &Image<T::Object>,
        open: &mut impl FnMut(T::Object, [bool; 2]) -> Option<Opened<T>>,
        full: &mut BTreeSet<ClientId>,
    ) -> Option<BTreeMap<u64, [Option<T::Fd>; 2]>> {
        let mut found = BTreeMap::new();
        for stateid in &image.stateids {
            let HeldImage::Open { fds: wanted, .. } = stateid.held else {
                continue;
            };
            let Some(who) = self.clients.owner(stateid.client).cloned() else {
                continue;
            };
            let Opened { entry, mut fds } = open(stateid.file, wanted)?;
            let whole = entry.object == stateid.file
                && wanted
                    .iter()
                    .zip(&fds)
                    .all(|(wanted, fd)| !wanted || fd.is_some());
            if !whole {
                return None;
            }
            for (fd, wanted) in fds.iter_mut().zip(wanted) {
                if !wanted {
                    out.retired.extend(fd.take());
                }
            }
            if self.admit_entry(out, &who, entry).is_ok() {
                found.insert(stateid.other, fds);
            } else {
                out.retired.extend(fds.into_iter().flatten());
                full.insert(stateid.client);
            }
        }
        Some(found)
    }

    /// Load one stateid.
    fn load_stateid(
        &mut self,
        image: &StateImage<T::Object>,
        opened: &mut BTreeMap<u64, [Option<T::Fd>; 2]>,
        full: &mut BTreeSet<ClientId>,
    ) {
        let Some(who) = self.clients.owner(image.client).cloned() else {
            return;
        };
        let held = match image.held {
            HeldImage::Open {
                modes: (access, deny),
                grants: (granted_access, granted_deny),
                ..
            } => match opened.remove(&image.other) {
                Some(fds) => Held::Open {
                    modes: Stored { access, deny },
                    grants: Grants::of(granted_access, granted_deny),
                    fds,
                },
                // Its client is in `full` and is not loaded.
                None => return,
            },
            // Opens come first: a lock state's `other` is above its open's.
            HeldImage::Lock { open } => match self.states.get(open).map(|h| &h.held) {
                Some(Held::Open { .. }) => Held::Lock { open },
                _ => Held::Revoked { under: Some(open) },
            },
            HeldImage::Revoked { under } => Held::Revoked { under },
        };
        let holding = Holding {
            client: image.client,
            file: image.file,
            seq: image.seq,
            owner: image.owner.clone(),
            held: held.clone(),
        };
        if self.states.insert(image.other, &who, holding).is_ok() {
            self.count(&held);
        } else if !matches!(held, Held::Revoked { .. }) {
            full.insert(image.client);
        }
    }

    /// The record of each loaded client that has one. A file gone at the stop
    /// costs a client nothing of it: nobody can hold a file that no longer
    /// exists.
    fn resumed_records(&mut self) -> Vec<Recovered> {
        let ids: Vec<ClientId> = self.clients.iter().map(|(id, _)| id).collect();
        let mut records = Vec::new();
        for id in ids {
            let Some(c) = self.clients.get(id) else {
                continue;
            };
            if let Some(kind) = c.record {
                records.push(Recovered {
                    owner: c.owner.clone(),
                    verifier: c.verifier,
                    kind,
                    principal: c.principal.clone(),
                });
            }
        }
        records
    }
}

fn client_image<T: Types>(id: ClientId, c: &Client<T>) -> ClientImage {
    let created = match c.create {
        Phase::Done { serial, .. } | Phase::Running { serial } => Some(CreateImage {
            serial,
            session: match c.created {
                Some(Res::Session {
                    session,
                    fore,
                    back,
                    backchannel,
                }) => Some((session, fore, back, backchannel)),
                _ => None,
            },
        }),
        Phase::New | Phase::Retired => None,
    };
    ClientImage {
        id,
        owner: c.owner.clone(),
        verifier: c.verifier,
        principal: c.principal.clone(),
        machine: c.machine,
        created,
        record: c.record,
        complete: c.complete,
        courtesy: match c.standing {
            Standing::Courtesy { since } => Some(since),
            _ => None,
        },
    }
}

fn state_image<T: Types>(other: u64, h: &Holding<T>) -> StateImage<T::Object> {
    let held = match &h.held {
        Held::Open { modes, grants, fds } => HeldImage::Open {
            modes: (modes.access, modes.deny),
            grants: grants.parts(),
            fds: [fds[0].is_some(), fds[1].is_some()],
        },
        Held::Lock { open } => HeldImage::Lock { open: *open },
        Held::Revoked { under } => HeldImage::Revoked { under: *under },
    };
    StateImage {
        other,
        client: h.client,
        file: h.file,
        seq: h.seq,
        owner: h.owner.clone(),
        held,
    }
}

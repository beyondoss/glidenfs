//! Restarts. After a kill, grace. A planned one: the clean stop saves
//! `State::image`, a start decides with `kernels::resume` whether to load it,
//! and `State::resume` does.

use super::properties::{NOT_RESUMED, POLICY_LOADED, RESUMED_OTHERWISE, STALE_LOADED};
use super::wire::{Call, Header, M, Op};
use super::world::SLOTS;
use super::world::{Action, Scenario, Witness, World, bit, index_of, principal, session_id};
use crate::holding::Held;
use crate::plan::Entry;
use crate::{Caller, ClientId, Conn, HeldImage, Image, Opened, State};
use glidenfs_kernels::session_replay::identity;
use glidenfs_kernels::{admission::Principal, courtesy::Standing, resume};
use std::{vec, vec::Vec};

/// What a clean stop left on disk.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Saved {
    pub image: Image<u8>,
    /// The instance that wrote it.
    pub epoch: u8,
}

/// What a start is given.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Given {
    /// Which of the saved files is in the volume; `None`, or a launcher with
    /// no token, is a start as after a kill.
    pub file: usize,
    /// The volume is the copy made when the file was written: its epoch too.
    pub rolled: bool,
    pub policy_changed: bool,
    /// A file the host removed while no server ran.
    pub gone: Option<u8>,
    /// A file the disk fails to open again, though it is there.
    pub unreadable: Option<u8>,
    /// A client the export no longer admits.
    pub peer_gone: Option<u8>,
}

/// Judge a resume against the state that was saved: each holding is as it
/// was, saved revoked included, unless its peer is gone (dropped). A lock
/// under an open saved revoked is revoked with it.
pub fn judge(w: &mut World, image: &Image<u8>, given: Given) {
    for stateid in &image.stateids {
        if given.peer_gone == Some(index_of(stateid.client)) {
            continue;
        }
        let lost = |open: u64| {
            image
                .stateids
                .iter()
                .any(|s| s.other == open && matches!(s.held, HeldImage::Revoked { .. }))
        };
        let now = w.state.states.get(stateid.other).map(|h| h.held.clone());
        let same = match (&stateid.held, now) {
            (HeldImage::Open { modes, .. }, Some(Held::Open { modes: kept, .. })) => {
                (kept.access, kept.deny) == *modes
            }
            (HeldImage::Lock { open }, Some(Held::Lock { open: kept })) => *open == kept,
            (HeldImage::Lock { open }, Some(Held::Revoked { .. })) => lost(*open),
            (HeldImage::Revoked { .. }, Some(Held::Revoked { .. })) => true,
            _ => false,
        };
        if !same {
            w.broke |= RESUMED_OTHERWISE;
        }
    }
    for (id, range) in &image.ranges {
        let kept = image.stateids.iter().any(|s| {
            s.other == *id
                && given.peer_gone != Some(index_of(s.client))
                && matches!(s.held, HeldImage::Lock { open } if image
                    .stateids
                    .iter()
                    .any(|o| o.other == open && matches!(o.held, HeldImage::Open { .. })))
        });
        if kept && !w.state.ranges_of(*id).any(|r| r == *range) {
            w.broke |= RESUMED_OTHERWISE;
        }
    }
    let clients = |id: ClientId| given.peer_gone != Some(index_of(id));
    for saved in image.clients.iter().filter(|c| clients(c.id)) {
        let kept = w.state.clients.get(saved.id);
        let courtesy = kept.map(|c| match c.standing {
            Standing::Courtesy { since } => Some(since),
            _ => None,
        });
        if courtesy != Some(saved.courtesy) {
            w.broke |= RESUMED_OTHERWISE;
        }
    }
    // What a dropped peer was told it holds is no longer anyone's to keep.
    if let Some(peer) = given.peer_gone {
        w.told.retain(|t| t.client != peer);
    }
}

impl Scenario {
    /// The starts a saved file can be given to.
    pub(super) fn starts(w: &World, actions: &mut Vec<Action>) {
        for file in 0..w.saved.len() {
            let latest = file + 1 == w.saved.len();
            let plain = Given {
                file,
                rolled: false,
                policy_changed: false,
                gone: None,
                unreadable: None,
                peer_gone: None,
            };
            actions.push(Action::Start(plain));
            if latest {
                actions.push(Action::Start(Given {
                    policy_changed: true,
                    ..plain
                }));
                for object in w.saved[file].image.files().into_keys() {
                    actions.push(Action::Start(Given {
                        gone: Some(object),
                        ..plain
                    }));
                    actions.push(Action::Start(Given {
                        unreadable: Some(object),
                        ..plain
                    }));
                }
                actions.push(Action::Start(Given {
                    peer_gone: Some(0),
                    ..plain
                }));
            } else {
                actions.push(Action::Start(Given {
                    rolled: true,
                    ..plain
                }));
            }
        }
    }

    pub(super) fn stop(&self, w: &mut World) {
        w.stops -= 1;
        w.down = true;
        let disk = &w.disk;
        let gone = |fd: &u8| disk.links(disk.inode_of(*fd)) == 0;
        let Some(image) = w.state.image(w.now, gone) else {
            return;
        };
        w.saved.push(Saved {
            image,
            epoch: w.epoch,
        });
        if w.saved.len() > 2 {
            w.saved.remove(0);
        }
    }

    /// The start decides with the production kernel. A file it should not
    /// load, or one loaded under another policy, is a broken promise.
    pub(super) fn start_given(&self, w: &mut World, given: Given) {
        if !w.down {
            w.crashes -= 1;
        }
        w.down = false;
        let saved = w.saved[given.file].clone();
        let token = given.file + 1 == w.saved.len();
        let this = if given.rolled {
            saved.epoch + 1
        } else {
            w.epoch + 1
        };
        let start = resume::admit(
            token,
            u64::from(saved.epoch),
            u64::from(this),
            !given.policy_changed,
        );
        if start == resume::Start::Grace {
            w.witness(Witness::ImageRefused);
            return self.restart(w, true);
        }
        if saved.epoch != w.epoch {
            w.broke |= STALE_LOADED;
        }
        if given.policy_changed {
            w.broke |= POLICY_LOADED;
        }
        self.resume(w, saved, given);
    }

    /// `State::resume`, as the server calls it, then what each client does:
    /// BADSESSION, CREATE_SESSION on the client ID it has.
    fn resume(&self, w: &mut World, saved: Saved, given: Given) {
        if let Some(object) = given.gone {
            w.disk.unlink_all(object);
        }
        w.disk.crash(true);
        Self::forget_server(w);
        let admitted = |who: &Principal| given.peer_gone.is_none_or(|c| *who != principal(c));
        let disk = &mut w.disk;
        let resumed = State::<M>::resume(
            self.limits,
            1,
            saved.image.clone(),
            admitted,
            |object, wanted: [bool; 2]| {
                let there = disk.links(object) > 0 && given.unreadable != Some(object);
                there.then(|| Opened {
                    entry: Entry {
                        object,
                        kind: disk.inodes[&object].kind,
                        fd: disk.open(object),
                    },
                    fds: wanted.map(|wanted| wanted.then(|| disk.open(object))),
                })
            },
        );
        let Some(resumed) = resumed else {
            if given.gone.is_none() && given.unreadable.is_none() {
                w.broke |= RESUMED_OTHERWISE;
            }
            w.witness(Witness::ResumeRefused);
            // As `export.rs` then does: the start after a kill.
            return self.restart(w, true);
        };
        w.state = resumed.state;
        self.close(w, &resumed.outcome.retired);
        for record in &mut w.disk.records {
            *record = None;
        }
        for record in resumed.records {
            w.disk.records[usize::from(record.owner[0])] = Some(record.kind);
        }
        w.loaded.clear();
        w.epoch += 1;
        self.admit_all(w);
        let revoked = |s: &crate::StateImage<u8>| matches!(s.held, HeldImage::Revoked { .. });
        if saved.image.stateids.iter().any(revoked) {
            w.witness(Witness::ResumeRevoked);
        }
        if resumed.dropped > 0 {
            w.witness(Witness::ResumeDropped);
        }
        judge(w, &saved.image, given);
        for client in &saved.image.clients {
            let index = index_of(client.id);
            if given.peer_gone == Some(index) {
                continue;
            }
            let serial = client.created.map_or(1, |c| c.serial.wrapping_add(1));
            w.asleep.push((index, client.id, serial));
            // A sleeper sleeps through the restart.
            if client.courtesy.is_none() {
                self.wake(w, index);
            }
        }
        w.witness(Witness::Resumed);
    }

    /// A client's first request after a resume: BADSESSION, then
    /// CREATE_SESSION on the client ID it has, if the server still has it.
    pub(super) fn wake(&self, w: &mut World, index: u8) {
        let Some(at) = w.asleep.iter().position(|a| a.0 == index) else {
            return;
        };
        let (_, client, serial) = w.asleep.remove(at);
        let known = w.state.clients.get(client).is_some();
        self.connect(w, index, client, serial);
        if known && w.state.sessions.get(session_id(index)).is_none() {
            w.broke |= NOT_RESUMED;
        }
    }

    /// What the server held in memory is gone, and so is every session.
    pub(super) fn forget_server(w: &mut World) {
        w.pending.clear();
        w.closing.clear();
        w.orphaned = false;
        w.observed.clear();
        w.conts.clear();
        w.asleep.clear();
        w.flush_failed = false;
        w.reclaimed_at = None;
        for call in &mut w.calls {
            // Sessions do not survive: nothing issued before is retried.
            call.dead = call.issued;
            call.need = 0;
        }
    }

    pub(super) fn crash(&self, w: &mut World, cache_survived: bool) {
        w.crashes -= 1;
        self.restart(w, cache_survived);
        w.witness(Witness::Crashed);
    }

    /// Killed, and started with a grant that admits `admits`.
    pub(super) fn regrant(&self, w: &mut World, admits: u32) {
        w.admits = admits;
        for client in 0..self.clients {
            if admits & bit(client) == 0 {
                w.barred |= bit(client);
            }
        }
        w.crashes -= 1;
        self.restart(w, true);
        w.witness(Witness::Regranted);
    }

    pub(super) fn restart(&self, w: &mut World, cache_survived: bool) {
        w.disk.crash(cache_survived);
        Self::forget_server(w);
        w.told.clear();
        // A new verifier makes clients resend what was not committed.
        w.acked.clear();
        // Another boot: its stateids are no earlier one's.
        w.top = 0;
        w.epoch += 1;
        self.start(w);
    }

    pub(super) fn connect(&self, w: &mut World, index: u8, client: ClientId, serial: u32) {
        let create = Op::CreateSession {
            client,
            serial,
            slots: SLOTS,
            bad_callback: false,
            backchannel: self.backchannel && index == 0,
        };
        self.send(w, index, 200 + u64::from(index), create);
    }

    /// An operation of `client`'s own, without SEQUENCE.
    pub(super) fn send(&self, w: &mut World, client: u8, fresh: u64, op: Op) {
        let call = Call {
            conn: Conn(u64::from(client)),
            caller: Caller {
                principal: principal(client),
                user: None,
            },
            fresh,
            header: Header::Bare,
            identity: identity(&[], 0),
            highest_granted: u32::MAX,
            refuse_run: None,
            ops: vec![op],
        };
        // Setup answers name no call.
        self.run(w, call);
    }
}

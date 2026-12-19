//! Area 4: stateid seqid checks on opens (RFC 8881 §8.2.2, §18.2, §18.18,
//! §18.48).
//!
//! The model keeps, per open-owner, the stateid the server last returned and
//! the share modes granted. A request names the stateid the model says is
//! current, one a little old, one a little ahead, a seqid of zero, or an
//! `other` the server never issued.

use crate::generators::{self as g, Action, Pick, Turn};
use crate::wire::{Client, Dec, Enc, How, Res, StateId, fail, nfs};
use crate::{check, settings};
use hegel::TestCase;

/// One open as the model knows it.
struct Live {
    id: StateId,
    /// The share modes the opens in effect asked for, as a bit set over
    /// 1 (read), 2 (write) and 3 (both).
    modes: u8,
}

#[derive(Default)]
struct Owner {
    /// The open in effect, if any.
    live: Option<Live>,
    /// The last stateid of the latest closed open, to name it again.
    closed: Option<StateId>,
    /// The last stateid of every open closed so far.
    retired: Vec<StateId>,
}

struct Rig {
    c: Client,
    /// The file every open names.
    fh: Vec<u8>,
    owners: [Owner; 2],
}

/// RFC 8881 §8.2.2: a seqid of zero names the current state; a seqid below
/// the current one is NFS4ERR_OLD_STATEID, above it NFS4ERR_BAD_STATEID.
fn judge(current: StateId, sent: StateId) -> u32 {
    if sent.other != current.other {
        nfs::BAD_STATEID
    } else if sent.seq == 0 || sent.seq == current.seq {
        nfs::OK
    } else if sent.seq < current.seq {
        nfs::OLD_STATEID
    } else {
        nfs::BAD_STATEID
    }
}

/// The modes of `modes` that are within `access`.
fn within(modes: u8, access: u32) -> impl Iterator<Item = u32> {
    (1..=3_u32).filter(move |m| modes & (1 << m) != 0 && m & !access == 0)
}

/// RFC 8881 §18.18.3 says the new access SHOULD be the union of the access of
/// some subset of the opens in effect, and that the server SHOULD answer
/// NFS4ERR_INVAL when it is not. The RFC does not require it. Linux nfsd does
/// (fs/nfsd/nfs4state.c, nfsd4_open_downgrade: `test_access` after the stateid
/// check), and so does this server, so the property holds it to that.
fn downgrade_allowed(modes: u8, access: u32) -> bool {
    within(modes, access).fold(0, |acc, m| acc | m) == access
}

impl Rig {
    fn new() -> Res<Self> {
        let mut c = Client::new(2)?;
        let seed = c.open(1, 0, b"seed", How::Create(b"f"))?;
        c.close(&seed)?;
        Ok(Self {
            c,
            fh: seed.fh,
            owners: [Owner::default(), Owner::default()],
        })
    }

    /// The stateid a pick stands for, and the stateid the model says is
    /// current for it. `None` when the owner has nothing to name yet.
    fn pick(&self, owner: usize, pick: Pick) -> Option<(StateId, StateId)> {
        let o = self.owners.get(owner)?;
        let current = o.live.as_ref().map(|l| l.id).or(o.closed)?;
        let sent = match pick {
            Pick::Current => current,
            Pick::Zero => StateId { seq: 0, ..current },
            Pick::Old(d) => StateId {
                seq: current.seq.checked_sub(d).filter(|s| *s >= 1)?,
                ..current
            },
            Pick::Future(d) => StateId {
                seq: current.seq.checked_add(d)?,
                ..current
            },
            Pick::Unknown(other, seq) => StateId { seq, other },
            Pick::Retired(i) => *o.retired.get(i % o.retired.len().max(1))?,
        };
        Some((sent, current))
    }

    fn judged(&self, owner: usize, sent: StateId, current: StateId) -> u32 {
        // A closed open has no state to match: every stateid is unknown.
        let live = self.owners.get(owner).is_some_and(|o| o.live.is_some());
        if live {
            judge(current, sent)
        } else {
            nfs::BAD_STATEID
        }
    }

    fn owner_mut(&mut self, owner: usize) -> Res<&mut Owner> {
        self.owners
            .get_mut(owner)
            .ok_or_else(|| "owner".to_string())
    }

    fn turn(&mut self, turn: Turn) -> Res<()> {
        let Turn { owner, action } = turn;
        match action {
            Action::Open { access } => {
                let name = format!("owner-{owner}");
                let open = self
                    .c
                    .open(access, 0, name.as_bytes(), How::Existing(b"f"))?;
                let o = self.owner_mut(owner)?;
                match o.live.as_mut() {
                    Some(live) => {
                        // RFC 8881 §8.2.2: another OPEN by the same
                        // open-owner changes the open's state: same `other`,
                        // seqid one higher.
                        let want = StateId {
                            seq: live.id.seq + 1,
                            ..live.id
                        };
                        if open.id != want {
                            return fail(format!(
                                "re-OPEN returned {:?}, wanted {want:?}",
                                open.id
                            ));
                        }
                        live.id = open.id;
                        live.modes |= 1 << access;
                    }
                    None => {
                        if open.id.seq != 1 {
                            return fail(format!("new open returned seqid {}", open.id.seq));
                        }
                        o.live = Some(Live {
                            id: open.id,
                            modes: 1 << access,
                        });
                        o.closed = None;
                    }
                }
            }
            Action::Close { pick } => {
                let Some((sent, current)) = self.pick(owner, pick) else {
                    return Ok(());
                };
                let wanted = self.judged(owner, sent, current);
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(&self.fh);
                ops.words(&[nfs::CLOSE, 0]).stateid(sent);
                let done = self.c.run(&ops, 2)?;
                let mut d = Dec(&done.rest);
                d.ok(nfs::PUTFH)?;
                let got = d.op(nfs::CLOSE)?;
                if got != wanted {
                    return fail(format!(
                        "CLOSE {pick:?} sent {sent:?} current {current:?}: {got}, wanted {wanted}"
                    ));
                }
                if got == nfs::OK
                    && let Some(live) = self.owner_mut(owner)?.live.take()
                {
                    self.c.forget(live.id.other);
                    let o = self.owner_mut(owner)?;
                    o.closed = Some(live.id);
                    o.retired.push(live.id);
                }
            }
            Action::Downgrade { access, pick } => {
                let Some((sent, current)) = self.pick(owner, pick) else {
                    return Ok(());
                };
                let judged = self.judged(owner, sent, current);
                let modes = self
                    .owners
                    .get(owner)
                    .and_then(|o| o.live.as_ref())
                    .map_or(0, |l| l.modes);
                let allowed = downgrade_allowed(modes, access);
                // A stateid error is required by §8.2.2, INVAL only by a SHOULD,
                // so a bad stateid gets its own error whatever the modes.
                let wanted = if judged != nfs::OK {
                    judged
                } else if allowed {
                    nfs::OK
                } else {
                    nfs::INVAL
                };
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(&self.fh);
                ops.word(nfs::OPEN_DOWNGRADE)
                    .stateid(sent)
                    .words(&[0, access, 0]);
                let done = self.c.run(&ops, 2)?;
                let mut d = Dec(&done.rest);
                d.ok(nfs::PUTFH)?;
                let got = d.op(nfs::OPEN_DOWNGRADE)?;
                if got != wanted {
                    return fail(format!(
                        "OPEN_DOWNGRADE to {access} {pick:?} sent {sent:?} current {current:?} modes {modes:b}: {got}, wanted {wanted}"
                    ));
                }
                if got == nfs::OK {
                    let id = d.stateid()?;
                    let live = self.owner_mut(owner)?.live.as_mut().ok_or("live")?;
                    let want = StateId {
                        seq: live.id.seq + 1,
                        ..live.id
                    };
                    if id != want {
                        return fail(format!("OPEN_DOWNGRADE returned {id:?}, wanted {want:?}"));
                    }
                    live.id = id;
                    live.modes = within(live.modes, access).fold(0, |acc, m| acc | (1 << m));
                }
            }
            Action::Test { pick } => {
                let Some((sent, current)) = self.pick(owner, pick) else {
                    return Ok(());
                };
                let wanted = self.judged(owner, sent, current);
                let mut ops = Enc::default();
                ops.words(&[nfs::TEST_STATEID, 1]).stateid(sent);
                let done = self.c.run(&ops, 1)?;
                let mut d = Dec(&done.rest);
                d.ok(nfs::TEST_STATEID)?;
                let (count, got) = (d.word()?, d.word()?);
                if (count, got) != (1, wanted) {
                    return fail(format!(
                        "TEST_STATEID {pick:?} sent {sent:?} current {current:?}: {got}, wanted {wanted}"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// RFC 8881 §8.2.2, §18.2.3, §18.18.3 and §18.48.3: over any history of
/// OPEN, OPEN_DOWNGRADE, CLOSE and TEST_STATEID by two open-owners, a stateid
/// that names the open's current state, or has seqid zero, is accepted; one
/// with a lower seqid is NFS4ERR_OLD_STATEID; one with a higher seqid, an
/// unknown `other`, or one of a closed open (even after the owner opens
/// again) is NFS4ERR_BAD_STATEID. A repeat
/// OPEN or a downgrade returns the same `other` with the seqid one higher,
/// and a downgrade to modes that were never opened is NFS4ERR_INVAL.
#[hegel::test(settings())]
fn stateid_seqids_get_the_rfc_error(tc: TestCase) {
    let history = tc.draw(g::open_history());
    check(|| {
        let mut rig = Rig::new()?;
        for turn in history {
            rig.turn(turn)?;
        }
        Ok(())
    });
}

//! Area 3: the session slot table and its reply cache (RFC 8881 §2.10.6).
//!
//! A history of SEQUENCE requests runs against one session whose operations
//! create and remove directories, so a second execution would show in the
//! reply and in the filesystem. The model is the table the RFC describes: per
//! slot, the last sequence id and the request and reply recorded for it.

use crate::generators::{self as g, Event, Mutation};
use crate::wire::{Client, Dec, Enc, Reply, Res, fail, nfs};
use crate::{check, settings};
use hegel::TestCase;
use std::collections::BTreeSet;

const EXIST: u32 = 17;
const NOENT: u32 = 2;

/// What the model remembers of the last request accepted on a slot.
struct Recorded {
    seq: u32,
    cache: bool,
    ops: Enc,
    op: Mutation,
    reply: Reply,
}

struct Rig {
    c: Client,
    /// Directories the model says exist.
    dirs: BTreeSet<u8>,
    /// The last sequence id each slot accepted. Setup used slot 0.
    last: Vec<u32>,
    /// The request and reply behind that sequence id, when the model made it.
    slots: Vec<Option<Recorded>>,
}

fn name(index: u8) -> Vec<u8> {
    format!("d{index}").into_bytes()
}

impl Rig {
    fn new() -> Res<Self> {
        let c = Client::new(5)?;
        let slots = (0..c.slots()).map(|_| None).collect();
        let last = c.seq.clone();
        Ok(Self {
            c,
            dirs: BTreeSet::new(),
            last,
            slots,
        })
    }

    fn encode(&self, op: Mutation) -> Enc {
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&self.c.dir);
        match op {
            Mutation::Mkdir(n) => {
                ops.word(nfs::CREATE)
                    .word(2)
                    .opaque(&name(n))
                    .words(&[2, 0, 2, 4, 0o755]);
            }
            Mutation::Rmdir(n) => {
                ops.word(nfs::REMOVE).opaque(&name(n));
            }
        }
        ops
    }

    /// What running the operation does, given the directories that exist.
    fn outcome(&self, op: Mutation) -> u32 {
        match op {
            Mutation::Mkdir(n) if self.dirs.contains(&n) => EXIST,
            Mutation::Rmdir(n) if !self.dirs.contains(&n) => NOENT,
            _ => nfs::OK,
        }
    }

    fn apply(&mut self, op: Mutation) {
        match op {
            Mutation::Mkdir(n) => self.dirs.insert(n),
            Mutation::Rmdir(n) => self.dirs.remove(&n),
        };
    }

    fn conn(&mut self, wanted: usize) -> Res<usize> {
        while self.c.conns.len() <= wanted {
            self.c.extra_conn()?;
        }
        Ok(wanted)
    }

    /// Slot 0 stays with the client's own requests, such as the listing.
    fn slot(&self, index: usize) -> usize {
        1 + index % self.slots.len().saturating_sub(1).max(1)
    }

    fn highest(&self) -> u32 {
        self.c.slots().saturating_sub(1)
    }

    /// RFC 8881 §18.46.3: the result echoes the slot and sequence id.
    fn echoes(reply: &Reply, seq: u32, slot: usize) -> Res<()> {
        let mut d = Dec(&reply.compound.results);
        d.ok(nfs::SEQUENCE)?;
        d.fixed::<16>()?;
        let (got_seq, got_slot) = (d.word()?, d.word()?);
        if (got_seq, got_slot) == (seq, u32::try_from(slot).map_err(|e| e.to_string())?) {
            Ok(())
        } else {
            fail(format!(
                "SEQUENCE echoed {got_seq}/{got_slot}, sent {seq}/{slot}"
            ))
        }
    }

    fn mutation_status(reply: &Reply) -> Res<u32> {
        let mut d = Dec(&reply.rest);
        d.ok(nfs::PUTFH)?;
        let code = d.word()?;
        if code != nfs::CREATE && code != nfs::REMOVE {
            return fail(format!("operation {code} in the reply"));
        }
        d.word()
    }

    fn event(&mut self, event: Event) -> Res<()> {
        match event {
            Event::New {
                slot,
                conn,
                cache,
                op,
            } => {
                let slot = self.slot(slot);
                let seq = self.last.get(slot).copied().unwrap_or(0).wrapping_add(1);
                let conn = self.conn(conn)?;
                let ops = self.encode(op);
                let reply = self.c.call(
                    conn,
                    (seq, u32::try_from(slot).unwrap_or(0), self.highest(), cache),
                    &ops,
                    2,
                )?;
                if reply.sequence != nfs::OK {
                    return fail(format!(
                        "new request {seq} on slot {slot}: SEQUENCE {}",
                        reply.sequence
                    ));
                }
                Self::echoes(&reply, seq, slot)?;
                let (got, wanted) = (Self::mutation_status(&reply)?, self.outcome(op));
                if got != wanted {
                    return fail(format!("{op:?} gave {got}, wanted {wanted}"));
                }
                if got == nfs::OK {
                    self.apply(op);
                }
                if let Some(entry) = self.slots.get_mut(slot) {
                    *entry = Some(Recorded {
                        seq,
                        cache,
                        ops,
                        op,
                        reply,
                    });
                }
                if let Some(last) = self.last.get_mut(slot) {
                    *last = seq;
                }
            }
            Event::Retry { slot, conn } => {
                let slot = self.slot(slot);
                let Some(was) = self.slots.get(slot).and_then(Option::as_ref) else {
                    return Ok(());
                };
                let (seq, cache, ops) = (was.seq, was.cache, was.ops.clone());
                let original = was.reply.clone();
                let conn = self.conn(conn)?;
                let reply = self.c.call(
                    conn,
                    (seq, u32::try_from(slot).unwrap_or(0), self.highest(), cache),
                    &ops,
                    2,
                )?;
                // RFC 8881 §2.10.6.1.3: a cached reply comes back whole; one
                // that was not cached comes back as the original, or as
                // SEQUENCE then RETRY_UNCACHED_REP for the next operation.
                let same = reply.without_xid() == original.without_xid();
                let uncached = !cache
                    && reply.sequence == nfs::OK
                    && Dec(&reply.rest).op(nfs::PUTFH) == Ok(nfs::RETRY_UNCACHED_REP);
                if !(same || uncached) {
                    return fail(format!(
                        "retry of {seq} on slot {slot} (cache {cache}) differs: {:?} then {:?}",
                        original.compound, reply.compound
                    ));
                }
            }
            Event::FalseRetry { slot, conn, op } => {
                let slot = self.slot(slot);
                let Some(was) = self.slots.get(slot).and_then(Option::as_ref) else {
                    return Ok(());
                };
                let (seq, cache, other) =
                    (was.seq, was.cache, if was.op == op { flip(op) } else { op });
                let original = was.reply.clone();
                let conn = self.conn(conn)?;
                let ops = self.encode(other);
                let reply = self.c.call(
                    conn,
                    (seq, u32::try_from(slot).unwrap_or(0), self.highest(), cache),
                    &ops,
                    2,
                )?;
                // RFC 8881 §2.10.6.1.3.1: the replier may answer with the
                // cached original or with SEQ_FALSE_RETRY. It must not run it.
                let same = reply.without_xid() == original.without_xid();
                if !(same || reply.sequence == nfs::SEQ_FALSE_RETRY) {
                    return fail(format!(
                        "false retry of {seq} on slot {slot}: {:?}",
                        reply.compound
                    ));
                }
            }
            Event::Skew {
                slot,
                conn,
                skew,
                op,
            } => {
                let slot = self.slot(slot);
                let last = self.last.get(slot).copied().unwrap_or(0);
                let seq = last.wrapping_add(skew);
                // The next id and, once the slot is used, a retry are valid.
                if seq == last.wrapping_add(1) || (last != 0 && seq == last) {
                    return Ok(());
                }
                let conn = self.conn(conn)?;
                let ops = self.encode(op);
                let reply = self.c.call(
                    conn,
                    (seq, u32::try_from(slot).unwrap_or(0), self.highest(), true),
                    &ops,
                    2,
                )?;
                if reply.sequence != nfs::SEQ_MISORDERED {
                    return fail(format!(
                        "sequence id {seq} after {last:?} on slot {slot}: {}",
                        reply.sequence
                    ));
                }
            }
            Event::BadSlot { extra, op } => {
                let slot = self.c.slots() + extra;
                let ops = self.encode(op);
                let reply = self.c.call(0, (1, slot, slot, true), &ops, 2)?;
                if reply.sequence != nfs::BADSLOT {
                    return fail(format!(
                        "slot {slot} of {}: {}",
                        self.c.slots(),
                        reply.sequence
                    ));
                }
            }
        }
        self.check_namespace()
    }

    /// Nothing ran that the model did not run, and nothing ran twice.
    fn check_namespace(&mut self) -> Res<()> {
        let (listed, eof) = self.c.list()?;
        let wanted: BTreeSet<Vec<u8>> = self.dirs.iter().map(|&n| name(n)).collect();
        if eof
            && listed.iter().cloned().collect::<BTreeSet<_>>() == wanted
            && listed.len() == wanted.len()
        {
            Ok(())
        } else {
            fail(format!("directory holds {listed:?}, model {wanted:?}"))
        }
    }
}

fn flip(op: Mutation) -> Mutation {
    match op {
        Mutation::Mkdir(n) => Mutation::Rmdir(n),
        Mutation::Rmdir(n) => Mutation::Mkdir(n),
    }
}

/// RFC 8881 §2.10.6.1 to §2.10.6.1.3.1 and §15.1.11: over any history of
/// requests on the slots of a session, a new request (the next sequence id)
/// runs once and its SEQUENCE echoes the slot and sequence id; a retry of a
/// cached request, on the same connection or another, returns the original
/// reply byte for byte and runs nothing; a retry of an uncached request
/// returns the original or RETRY_UNCACHED_REP and runs nothing; the same
/// sequence id with a different request runs nothing; any other sequence id
/// is NFS4ERR_SEQ_MISORDERED and runs nothing; a slot beyond the table is
/// NFS4ERR_BADSLOT. The namespace after each step is the model's.
#[hegel::test(settings())]
fn slot_table_replays_and_rejects_as_the_rfc_requires(tc: TestCase) {
    let history = tc.draw(g::session_history());
    check(|| {
        let mut rig = Rig::new()?;
        for event in history {
            rig.event(event)?;
        }
        Ok(())
    });
}

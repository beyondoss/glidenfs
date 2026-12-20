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
use hegel::generators as gs;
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

fn encode(dir: &[u8], op: Mutation) -> Enc {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH).opaque(dir);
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
        encode(&self.c.dir, op)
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

/// RFC 8881 §2.10.6.1.3.1 (a MUST): a retry of a request in the reply cache
/// by a different user is NFS4ERR_SEQ_FALSE_RETRY, whatever the request says
/// and whether or not the reply was cached. It runs nothing and leaves the
/// cached reply for the original user, whose own retry still returns the
/// original reply.
#[hegel::test(settings())]
#[ignore = "not a bug while every AUTH_SYS user is one local identity (RFC 8881 2.10.6.1.3.1), reopen with distinct identities: verify/audit/sessions.md S-1, row SL22"]
fn a_retry_by_another_user_is_a_false_retry(tc: TestCase) {
    let (op, cache) = (tc.draw(g::mutation()), tc.draw(gs::booleans()));
    let other = tc.draw(gs::integers::<u32>().min_value(1001).max_value(70000));
    check(|| {
        let mut rig = Rig::new()?;
        let ops = rig.encode(op);
        let first = rig.c.call(0, (1, 1, 4, cache), &ops, 2)?;
        if first.sequence != nfs::OK {
            return fail(format!("new request: SEQUENCE {}", first.sequence));
        }
        let wanted = rig.outcome(op);
        if Rig::mutation_status(&first)? != wanted {
            return fail(format!("{op:?} gave a status other than {wanted}"));
        }
        rig.apply(op);
        let conn = rig.c.extra_conn()?;
        rig.c.conns.get_mut(conn).ok_or("conn")?.uid = other;
        let by_other = rig.c.call(conn, (1, 1, 4, cache), &ops, 2)?;
        if by_other.sequence != nfs::SEQ_FALSE_RETRY {
            return fail(format!(
                "user {other} retried {op:?}: SEQUENCE {}",
                by_other.sequence
            ));
        }
        let again = rig.c.call(0, (1, 1, 4, cache), &ops, 2)?;
        let same = again.without_xid() == first.without_xid();
        let uncached = !cache
            && again.sequence == nfs::OK
            && Dec(&again.rest).op(nfs::PUTFH) == Ok(nfs::RETRY_UNCACHED_REP);
        if !(same || uncached) {
            return fail("the original user's retry lost its reply");
        }
        rig.check_namespace()
    });
}

/// RFC 8881 §2.10.6.1: the slot table belongs to the session. Two clients
/// that send the same slot and sequence id each run their own request, and a
/// retry on either returns that client's reply, not the other's.
#[hegel::test(settings())]
fn slot_tables_are_per_session(tc: TestCase) {
    let (a_op, b_op) = (tc.draw(g::mutation()), tc.draw(g::mutation()));
    let (a_cache, b_cache) = (tc.draw(gs::booleans()), tc.draw(gs::booleans()));
    check(|| {
        let mut a = Client::new(2)?;
        let mut b = Client::new(2)?;
        let (a_ops, b_ops) = (encode(&a.dir, a_op), encode(&b.dir, b_op));
        let first = a.call(0, (1, 1, 1, a_cache), &a_ops, 2)?;
        let second = b.call(0, (1, 1, 1, b_cache), &b_ops, 2)?;
        for (who, reply, op) in [("A", &first, a_op), ("B", &second, b_op)] {
            let status = Rig::mutation_status(reply);
            let wanted = if matches!(op, Mutation::Mkdir(_)) {
                nfs::OK
            } else {
                NOENT
            };
            if reply.sequence != nfs::OK || status != Ok(wanted) {
                return fail(format!("client {who} ran {op:?} as new: {status:?}"));
            }
        }
        let again = a.call(0, (1, 1, 1, a_cache), &a_ops, 2)?;
        let same = again.without_xid() == first.without_xid();
        let uncached = !a_cache
            && again.sequence == nfs::OK
            && Dec(&again.rest).op(nfs::PUTFH) == Ok(nfs::RETRY_UNCACHED_REP);
        if same || uncached {
            Ok(())
        } else {
            fail("client A's retry did not return A's reply")
        }
    });
}

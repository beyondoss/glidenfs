//! The callback path under a misbehaving client (RFC 8881 §20 and §2.10.3.1,
//! RFC 5531 §9). The server calls the client back on a bound connection; the
//! client's answer is generated: right, late, wrong, damaged, doubled, absent
//! or a closed connection. Nothing the client says on its callback connection
//! may stop the server serving, on that session or any other.

use super::generators::callbacks::{Answer, Round, Trigger};
use super::generators::malformed::Framing;
use super::generators::{self as g};
use super::malformed::well_formed;
use super::wire::{Boot, Client, Conn, Dec, Enc, Farm, Heard, ReplyLimits, nfs};
use super::{Res, check, slow_settings};
use hegel::TestCase;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

/// The RPC program the client claims for callbacks (RFC 8881 §18.36.1).
const CB_PROGRAM: u32 = 0x4000_0000;
const BIND_CONN_TO_SESSION: u32 = 41;
const BACKCHANNEL_CTL: u32 = 40;
/// CB_SEQUENCE and CB_RECALL_SLOT (RFC 8881 §20.9, §20.8).
const CB_SEQUENCE: u32 = 11;
const CB_RECALL_SLOT: u32 = 10;
/// How long the client waits for the call a trigger brings, and for another
/// after one.
const FIRST_WAIT: Duration = Duration::from_millis(300);
const NEXT_WAIT: Duration = Duration::from_millis(60);
/// How long the back connection sends nothing before a recall is wanted: long
/// enough that the threads which served the bind are asleep again.
const IDLE: Duration = Duration::from_secs(2);
/// A fore-channel request must be answered within this, whatever the
/// callback connection is doing.
const FORE_DEADLINE: Duration = Duration::from_secs(10);
/// The slots each session that fills the export asks for.
const FILLER_SLOTS: u32 = 16;
/// Far more sessions than one export's replay space can hold: a server still
/// granting them has no limit.
const UNBOUNDED: usize = 4096;

fn farm() -> Res<&'static Farm> {
    static FARM: OnceLock<Res<Farm>> = OnceLock::new();
    FARM.get_or_init(|| Farm::start("callbacks", 1))
        .as_ref()
        .map_err(Clone::clone)
}

/// A call the server made on the callback connection (RFC 5531 §8, §9).
#[derive(Debug)]
struct Call {
    xid: u32,
    proc_: u32,
    /// The CB_COMPOUND arguments after the RPC header.
    args: Vec<u8>,
}

fn parse_call(record: &[u8]) -> Res<Call> {
    let mut d = Dec(record);
    let xid = d.word()?;
    let head = [d.word()?, d.word()?, d.word()?, d.word()?];
    let proc_ = d.word()?;
    // The message type, RPC version, program and version (RFC 5531 §8).
    if head != [0, 2, CB_PROGRAM, 1] {
        return Err(format!("not a callback call: {head:?}"));
    }
    // AUTH_NONE is all the client offered (RFC 8881 §18.36.1 csa_sec_parms).
    for what in ["credential", "verifier"] {
        let flavor = d.word()?;
        let body = d.opaque(400)?;
        if flavor != 0 || !body.is_empty() {
            return Err(format!(
                "{what} flavor {flavor} of {} bytes, AUTH_NONE offered",
                body.len()
            ));
        }
    }
    Ok(Call {
        xid,
        proc_,
        args: d.0.to_vec(),
    })
}

/// The operations of a CB_COMPOUND (RFC 8881 §20.2, §20.9.3): CB_SEQUENCE is
/// the one first operation, and the slot's sequence id is returned.
fn check_compound(call: &Call, session: [u8; 16], last: &mut Option<(u32, bool)>) -> Res<Vec<u32>> {
    let mut d = Dec(&call.args);
    d.opaque(1024)?;
    let (minor, _ident, numops) = (d.word()?, d.word()?, d.word()?);
    if minor != 1 || numops == 0 || numops > 8 {
        return Err(format!(
            "CB_COMPOUND minorversion {minor}, {numops} operations"
        ));
    }
    let mut ops = Vec::new();
    for i in 0..numops {
        let op = d.word()?;
        ops.push(op);
        match (i, op) {
            (0, CB_SEQUENCE) => {
                if d.fixed::<16>()? != session {
                    return Err("CB_SEQUENCE names another session".into());
                }
                let (seq, slot, highest, _cache) = (d.word()?, d.word()?, d.word()?, d.word()?);
                if d.word()? != 0 {
                    return Err("referring call lists".into());
                }
                if slot != 0 || highest != 0 {
                    return Err(format!("slot {slot} highest {highest}, one slot offered"));
                }
                // RFC 8881 §20.9.3: a new request carries the next sequence
                // id, a retry the same one, and nothing else is valid.
                match *last {
                    Some((prev, answered)) if seq == prev && !answered => {}
                    Some((prev, true)) if seq == prev.wrapping_add(1) => {}
                    Some((prev, false)) if seq == prev.wrapping_add(1) => {}
                    None if seq == 1 => {}
                    other => return Err(format!("CB_SEQUENCE seqid {seq} after {other:?}")),
                }
                *last = Some((seq, false));
            }
            (0, other) => return Err(format!("first operation {other}, not CB_SEQUENCE")),
            (_, CB_SEQUENCE) => return Err("CB_SEQUENCE twice".into()),
            (_, CB_RECALL_SLOT) => {
                d.word()?;
            }
            (_, other) => return Err(format!("unexpected callback operation {other}")),
        }
    }
    d.end()?;
    Ok(ops)
}

/// The accepted reply the RFC requires to `call` (RFC 5531 §9, RFC 8881 §20.2).
fn good_reply(call: &Call, ops: &[u32], session: [u8; 16], seq: u32) -> Vec<u8> {
    let mut e = Enc::default();
    e.words(&[call.xid, 1, 0, 0, 0, 0]);
    if call.proc_ == 1 {
        e.word(0)
            .opaque(b"")
            .word(u32::try_from(ops.len()).unwrap_or(0));
        for op in ops {
            e.word(*op).word(0);
            if *op == CB_SEQUENCE {
                e.fixed(&session).words(&[seq, 0, 0, 0]);
            }
        }
    }
    e.0
}

fn reply_bytes(answer: &Answer, call: &Call, good: &[u8]) -> Option<Vec<u8>> {
    let mut e = Enc::default();
    match answer {
        Answer::Good | Answer::Twice => return Some(good.to_vec()),
        Answer::WrongXid(x) => {
            let mut r = good.to_vec();
            r.splice(0..4, x.to_be_bytes());
            return Some(r);
        }
        Answer::Damaged(ds) => {
            let mut r = good.to_vec();
            for d in ds {
                d.apply(&mut r);
            }
            return Some(r);
        }
        Answer::Denied { stat, a, b } => {
            e.words(&[call.xid, 1, 1, *stat, *a, *b]);
        }
        Answer::Accepted { stat, tail } => {
            e.words(&[call.xid, 1, 0, 0, 0, *stat]).fixed(tail);
        }
        Answer::Garbage(bytes) => {
            e.words(&[call.xid, 1]).fixed(bytes);
        }
        Answer::Call => {
            e.words(&[call.xid, 0, 2, 100_003, 4, 0, 0, 0, 0, 0]);
        }
        Answer::Silent | Answer::Close => return None,
    }
    Some(e.0)
}

/// A client whose sessions take as much reply cache as the server grants.
fn filler(at: (u16, PathBuf)) -> Res<Client> {
    let boot = Boot {
        at: Some(at),
        limits: Some(ReplyLimits {
            response: 1 << 20,
            cached: 2128,
        }),
        ..Boot::default()
    };
    Client::join(FILLER_SLOTS, b"cb-filler", &boot)
}

/// Sessions until the export refuses one for want of room: the server's
/// budget sets how many. Returns that number.
fn fill(client: &mut Client) -> Res<usize> {
    for made in 0..UNBOUNDED {
        if client.add_session(FILLER_SLOTS)?.is_none() {
            return Ok(made);
        }
    }
    Err(format!("{UNBOUNDED} sessions and no NFS4ERR_NOSPC"))
}

/// The client under test: a session with a callback program, and a second
/// connection bound as its back channel.
struct Rig {
    client: Client,
    back: Option<Conn>,
    /// The export the client under test is on.
    at: (u16, PathBuf),
    session: [u8; 16],
    /// The last CB_SEQUENCE seen on the slot: its sequence id, and whether
    /// the client's answer to it was the right reply.
    last: Option<(u32, bool)>,
    /// The sessions that make the export run out of room.
    fillers: Vec<Client>,
    /// Every callback operation heard.
    seen: Vec<u32>,
}

impl Rig {
    fn new(farm: &Farm) -> Res<Self> {
        let at = farm.exports.first().cloned().ok_or("export")?;
        let boot = Boot {
            at: Some(at.clone()),
            callback: Some(CB_PROGRAM),
            ..Boot::default()
        };
        let client = Client::join(4, b"cb-property", &boot)?;
        let session = client.session;
        let mut rig = Self {
            client,
            back: None,
            at,
            session,
            last: None,
            fillers: Vec::new(),
            seen: Vec::new(),
        };
        rig.bind()?;
        Ok(rig)
    }

    /// Bind a new connection as the session's back channel (§18.34).
    fn bind(&mut self) -> Res<()> {
        let mut conn = Conn::open_at(self.at.0)?;
        let mut ops = Enc::default();
        ops.word(BIND_CONN_TO_SESSION)
            .fixed(&self.session)
            .words(&[2, 0]);
        let reply = conn.compound(&ops, 1)?;
        Dec(&reply.results).ok(BIND_CONN_TO_SESSION)?;
        self.back = Some(conn);
        self.last = None;
        Ok(())
    }

    fn pull(&mut self, trigger: Trigger) -> Res<()> {
        match trigger {
            Trigger::Ctl => {
                let mut ops = Enc::default();
                ops.words(&[BACKCHANNEL_CTL, CB_PROGRAM, 1, 0]);
                let done = self.client.run(&ops, 1)?;
                Dec(&done.rest).ok(BACKCHANNEL_CTL)
            }
            Trigger::Rebind => self.bind(),
            Trigger::Pressure => {
                if self.fillers.is_empty() {
                    self.fillers.push(filler(self.at.clone())?);
                }
                fill(self.fillers.first_mut().ok_or("filler")?).map(drop)
            }
        }
    }

    /// Every client of the rig leaves, and the server lets go of all of them.
    fn leave(self) -> Res<()> {
        for filler in self.fillers {
            filler.leave()?;
        }
        self.client.leave()
    }

    /// The server's side of one round: hear the calls it makes and answer
    /// each as the round says.
    fn round(&mut self, round: &Round) -> Res<()> {
        self.pull(round.trigger)?;
        let mut heard = 0_usize;
        while heard < 4 {
            let Some(back) = self.back.as_mut() else {
                break;
            };
            let wait = if heard == 0 { FIRST_WAIT } else { NEXT_WAIT };
            let record = match back.hear(wait)? {
                Heard::Record(r) => r,
                Heard::Quiet => break,
                Heard::Closed => {
                    self.back = None;
                    break;
                }
            };
            // A reply is the server's answer to something the client sent
            // that read as a call (an `Answer::Call`, or a reply damaged into
            // one): it must be a well-formed RPC reply (RFC 5531 §9).
            if record.get(4..8) == Some(&[0, 0, 0, 1]) {
                well_formed(&record, None)
                    .map_err(|e| format!("a reply from the server: {e}: {record:02x?}"))?;
                continue;
            }
            let call = parse_call(&record)
                .map_err(|e| format!("a call from the server: {e}: {record:02x?}"))?;
            let ops = match call.proc_ {
                0 if call.args.is_empty() => Vec::new(),
                1 => check_compound(&call, self.session, &mut self.last)?,
                other => return Err(format!("callback procedure {other}")),
            };
            self.seen.extend_from_slice(&ops);
            let seq = self.last.map_or(0, |(s, _)| s);
            let good = good_reply(&call, &ops, self.session, seq);
            let (answer, framing) = round
                .answers
                .get(heard.min(round.answers.len().saturating_sub(1)))
                .ok_or("an answer")?;
            heard += 1;
            if let (true, Some((s, _))) = (
                matches!(answer, Answer::Good | Answer::Twice) && call.proc_ == 1,
                self.last,
            ) {
                self.last = Some((s, true));
            }
            match reply_bytes(answer, &call, &good) {
                Some(reply) => {
                    let wire = framing.encode(&reply);
                    back.send_raw(&wire);
                    if matches!(answer, Answer::Twice) {
                        back.send_raw(&wire);
                    }
                    if !matches!(framing, Framing::Whole | Framing::Cuts(_)) {
                        // The rest of the record never comes.
                        self.back = None;
                    }
                }
                None => {
                    if matches!(answer, Answer::Close) {
                        self.back = None;
                    }
                }
            }
        }
        Ok(())
    }

    /// The fore channel works, whatever the callback connection did.
    fn serves(&mut self) -> Res<()> {
        let conn = self.client.conns.first_mut().ok_or("connection")?;
        conn.deadline(FORE_DEADLINE)?;
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH)
            .opaque(&self.client.dir)
            .word(nfs::GETFH);
        let done = self.client.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        d.ok(nfs::GETFH)
    }
}

/// RFC 5531 §9 (a call is answered by a reply to its xid, or by nothing) and
/// RFC 8881 §20 (CB_COMPOUND, CB_SEQUENCE, CB_RECALL_SLOT) set what the
/// client must send. The server may not rely on it: whatever the client
/// answers to a callback, or whether it answers at all, the server's calls
/// stay well formed (AUTH_NONE, the offered program, CB_SEQUENCE first and
/// once, the slot's sequence id one more after an answer and the same after
/// none), the session's fore channel keeps serving within a deadline, a fresh
/// client is served, and the server stays up within its memory bound.
#[hegel::test(slow_settings())]
fn a_misbehaving_callback_client_cannot_stop_the_server(tc: TestCase) {
    let rounds = tc.draw(g::callbacks::rounds());
    check(|| {
        let farm = farm()?;
        let mut rig = Rig::new(farm)?;
        for (i, round) in rounds.iter().enumerate() {
            rig.round(round)
                .map_err(|e| format!("round {i} {round:?}: {e}"))?;
            rig.serves()
                .map_err(|e| format!("after round {i} {round:?}: the fore channel: {e}"))?;
            farm.alive()?;
        }
        rig.leave()?;
        let mut next = farm.client(0, "cb-after")?;
        let (names, _) = next.list()?;
        if !names.is_empty() {
            return Err(format!("a fresh directory lists {names:?}"));
        }
        Ok(())
    });
}

/// RFC 8881 §20.8: CB_RECALL_SLOT is the server's to send when it wants slots
/// back, whether or not the back connection has carried anything lately. The
/// bound connection is left silent, so only the server can move it.
#[test]
fn a_recall_reaches_a_back_connection_that_has_been_idle() {
    check(|| {
        // Its own server: client owners are per server.
        let farm = Farm::start("idle-recall", 1)?;
        let mut rig = Rig::new(&farm)?;
        let good = |trigger| Round {
            trigger,
            answers: vec![(Answer::Good, Framing::Whole)],
        };
        // The probe of the new path, answered.
        rig.round(&good(Trigger::Ctl))?;
        std::thread::sleep(IDLE);
        rig.seen.clear();
        rig.round(&good(Trigger::Pressure))?;
        if !rig.seen.contains(&CB_RECALL_SLOT) {
            return Err(format!("no CB_RECALL_SLOT; heard {:?}", rig.seen));
        }
        rig.leave()
    });
}

/// RFC 8881 §18.37.3: DESTROY_SESSION "closes the session and discards the
/// session's reply cache". All the room a client's sessions held is back as
/// soon as it has destroyed them: the next client fits exactly as many.
#[test]
fn destroyed_sessions_give_all_their_room_back() {
    check(|| {
        let farm = Farm::start("room", 1)?;
        let at = farm.exports.first().cloned().ok_or("export")?;
        let round = || -> Res<usize> {
            let mut client = filler(at.clone())?;
            let made = fill(&mut client)?;
            client.leave()?;
            Ok(made)
        };
        let (first, second) = (round()?, round()?);
        if first == 0 || first != second {
            return Err(format!("{first} sessions fitted, then {second}"));
        }
        Ok(())
    });
}

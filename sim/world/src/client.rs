//! One NFSv4.1 client, speaking to the server through its link: one session of one slot. It does what a client must after a lost
//! connection (the same request again on the same sequence id), a lost session or a restart (reclaim), and a new write verifier
//! (write again), and writes down what it was answered.

use crate::history::History;
use crate::wire::{Conn, Dec, Enc, Header, ReplyLimits, Res, StateId, call_record_as, compound_args, create_session_op, nfs, parse_compound, parse_reply};
use sim_story::history::{Event, Object, Op, Outcome};
use sim_story::plan::{Act, NAMES, Pair};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const EXIST: u32 = 17;
const GRACE: u32 = 10013;
const EXPIRED: u32 = 10011;
const STALE_CLIENTID: u32 = 10022;
const STALE_STATEID: u32 = 10023;
const ADMIN_REVOKED: u32 = 10047;
const DEADSESSION: u32 = 10078;
const DELEG_REVOKED: u32 = 10087;
const LOCK: u32 = 12;
const GETATTR: u32 = 9;
const FILE_OPEN: u32 = 10046;
/// EXCHANGE_ID: the server knows this client, and what it holds.
const CONFIRMED: u32 = 0x8000_0000;
const LOCKED: u32 = 10012;
const BOTH: u32 = 3;

/// The statuses that tell a client its state is gone.
fn revoked(status: u32) -> bool {
    matches!(status, EXPIRED | STALE_STATEID | nfs::BAD_STATEID | ADMIN_REVOKED | DELEG_REVOKED)
}

/// Why a call has no answer.
pub(crate) struct GaveUp(String);

#[derive(Clone)]
struct Open {
    fh: Vec<u8>,
    id: StateId,
    object: Object,
    lock: Option<Lock>,
    /// OPEN4_SHARE_DENY: 0, or both.
    deny: u32,
}

#[derive(Clone, Copy)]
struct Lock {
    id: StateId,
    range: u8,
    exclusive: bool,
}

fn span(range: u8) -> (u64, u64) {
    [(0, 10), (10, 10), (0, 20)][usize::from(range)]
}

/// What a request was answered, and what happened to it on the way.
struct Answer {
    status: u32,
    /// The results after SEQUENCE's.
    rest: Vec<u8>,
    /// Sent more than once in one session.
    resent: bool,
    /// The session it was first sent in was lost, so it may have run twice.
    crossed: bool,
}

pub(crate) struct Client {
    n: u8,
    port: u16,
    history: History,
    lease: Duration,
    /// Give up on a call after this: every fault has healed well before.
    until: Instant,
    conn: Option<Conn>,
    clientid: u64,
    session: Option<[u8; 16]>,
    seq: u32,
    /// The same of the second slot, which only [`Client::together`] uses.
    second: u32,
    /// When the last SEQUENCE was answered: its lease runs from no earlier than when that was sent.
    renewed: Instant,
    dir: Vec<u8>,
    opens: BTreeMap<u8, Open>,
    /// The filehandle of each file it ever opened.
    handles: BTreeMap<u8, Vec<u8>>,
    /// Everything has been reclaimed under this client ID.
    complete: bool,
    /// Writes not yet committed, and the verifier each was answered with.
    unstable: BTreeMap<u8, Vec<(u8, u64, [u8; 8])>>,
    /// Which of its own names are there; `None` when it cannot know.
    names: [Option<bool>; NAMES as usize],
    written: u64,
    /// Calls written down.
    asked: u64,
    /// The returns to a copy its names are known since.
    returns: u32,
    /// The call under way is a CLOSE.
    closing: bool,
}

impl Client {
    pub(crate) fn new(n: u8, port: u16, history: History, lease: Duration, until: Instant) -> Self {
        Self {
            n,
            port,
            history,
            lease,
            until,
            conn: None,
            clientid: 0,
            session: None,
            seq: 0,
            second: 0,
            renewed: Instant::now(),
            dir: Vec::new(),
            opens: BTreeMap::new(),
            handles: BTreeMap::new(),
            complete: false,
            unstable: BTreeMap::new(),
            names: [Some(false); NAMES as usize],
            written: 0,
            asked: 0,
            returns: 0,
            closing: false,
        }
    }

    fn pause(&self, ms: u64) -> Result<(), GaveUp> {
        if Instant::now() > self.until {
            return Err(GaveUp("still no answer long after every fault healed".into()));
        }
        std::thread::sleep(Duration::from_millis(ms));
        Ok(())
    }

    /// Send one COMPOUND with no SEQUENCE, on a new connection if need be, until it is answered.
    fn bare(&mut self, ops: &Enc, count: u32) -> Result<(u32, Vec<u8>), GaveUp> {
        loop {
            if self.conn.is_none() {
                self.conn = Conn::open_at(self.port).ok();
            }
            if let Some(conn) = self.conn.as_mut() {
                match conn.compound(ops, count) {
                    Ok(reply) => return Ok((reply.status, reply.results)),
                    Err(_) => self.conn = None,
                }
            }
            self.pause(100)?;
        }
    }

    /// EXCHANGE_ID and CREATE_SESSION: a new session. Whether the server still has all this client holds.
    fn session(&mut self) -> Result<bool, GaveUp> {
        loop {
            let mut ops = Enc::default();
            ops.word(nfs::EXCHANGE_ID).quad(u64::from(self.n) + 1).opaque(format!("sim-client-{}", self.n).as_bytes()).words(&[0, 0, 0]);
            let (status, results) = self.bare(&ops, 1)?;
            if status == nfs::OK {
                let mut d = Dec(&results);
                let read = d.ok(nfs::EXCHANGE_ID).and_then(|()| Ok((d.quad()?, d.word()?, d.word()?)));
                let (clientid, first, flags) = read.map_err(GaveUp)?;
                let ops = create_session_op(clientid, first, 2, ReplyLimits { response: 1 << 20, cached: 2128 });
                let (status, results) = self.bare(&ops, 1)?;
                if status == nfs::OK {
                    let mut d = Dec(&results);
                    let session = d.ok(nfs::CREATE_SESSION).and_then(|()| d.fixed::<16>()).map_err(GaveUp)?;
                    let known = flags & CONFIRMED != 0 && clientid == self.clientid;
                    self.complete &= known;
                    (self.clientid, self.session, self.seq, self.second) = (clientid, Some(session), 0, 0);
                    return Ok(self.complete);
                }
                if ![STALE_CLIENTID, nfs::DELAY, GRACE].contains(&status) {
                    return Err(GaveUp(format!("CREATE_SESSION answered {status}")));
                }
            } else if ![nfs::DELAY, GRACE].contains(&status) {
                return Err(GaveUp(format!("EXCHANGE_ID answered {status}")));
            }
            self.pause(100)?;
        }
    }

    /// One request in the session: the same bytes on the same sequence id until it is answered. `None`: the session is gone.
    fn in_session(&mut self, ops: &Enc, count: u32) -> Result<Option<Answer>, GaveUp> {
        let Some(session) = self.session else { return Ok(None) };
        let mut all = Enc::default();
        all.word(nfs::SEQUENCE).fixed(&session).words(&[self.seq + 1, 0, 0, 1]);
        all.append(ops);
        let mut resent = false;
        loop {
            if self.conn.is_none() {
                self.conn = Conn::open_at(self.port).ok();
            }
            let Some(conn) = self.conn.as_mut() else {
                self.pause(100)?;
                continue;
            };
            let Ok(reply) = conn.compound(&all, count + 1) else {
                self.conn = None;
                resent = true;
                self.pause(50)?;
                continue;
            };
            let mut d = Dec(&reply.results);
            match d.op(nfs::SEQUENCE).map_err(GaveUp)? {
                nfs::OK => {
                    self.seq += 1;
                    self.renewed = Instant::now();
                    d.fixed::<16>().and_then(|_| (0..5).try_for_each(|_| d.word().map(drop))).map_err(GaveUp)?;
                    return Ok(Some(Answer { status: reply.status, rest: d.0.to_vec(), resent, crossed: false }));
                }
                nfs::DELAY => self.pause(20)?,
                nfs::BADSESSION | DEADSESSION | STALE_CLIENTID => {
                    self.session = None;
                    return Ok(None);
                }
                other => return Err(GaveUp(format!("SEQUENCE answered {other}"))),
            }
        }
    }

    /// A request, in a new session if the old one is lost. A status that asks to wait is waited out with a new request.
    fn request(&mut self, ops: &Enc, count: u32) -> Result<Answer, GaveUp> {
        self.build(count, |_| Some(ops.clone())).map(|a| a.expect("always built"))
    }

    /// The same, of a request that names state: made anew in each session, for what was reclaimed has a new stateid. `None`: what it was
    /// about is lost.
    fn build(&mut self, count: u32, ops: impl Fn(&Self) -> Option<Enc>) -> Result<Option<Answer>, GaveUp> {
        let mut crossed = false;
        loop {
            let Some(ops) = ops(self) else { return Ok(None) };
            match self.in_session(&ops, count)? {
                Some(a) if matches!(a.status, nfs::DELAY | GRACE) => self.pause(200)?,
                Some(a) => return Ok(Some(Answer { crossed, ..a })),
                None => {
                    crossed = true;
                    self.recover()?;
                }
            }
        }
    }

    fn lost(&mut self, file: u8, status: u32) {
        if let Some(open) = self.opens.remove(&file) {
            self.unstable.remove(&file);
            self.history.tell(Event::Lost { client: self.n, object: open.object, status, at_us: self.history.now() });
        }
    }

    /// A new session, then every open and lock reclaimed, then RECLAIM_COMPLETE (RFC 8881 §8.4.2). What is refused is lost.
    fn recover(&mut self) -> Result<(), GaveUp> {
        'session: loop {
            if self.session()? {
                return Ok(());
            }
            let files: Vec<u8> = self.opens.keys().copied().collect();
            for file in files {
                let Some(mut open) = self.opens.get(&file).cloned() else { continue };
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(&open.fh);
                ops.words(&[nfs::OPEN, 0, BOTH, open.deny]).quad(self.clientid).opaque(b"o").words(&[0, 1, 0]);
                let Some(a) = self.in_session(&ops, 2)? else { continue 'session };
                if a.status != nfs::OK {
                    self.lost(file, a.status);
                    continue;
                }
                let mut d = Dec(&a.rest);
                open.id = d.ok(nfs::PUTFH).and_then(|()| d.ok(nfs::OPEN)).and_then(|()| d.stateid()).map_err(GaveUp)?;
                if let Some(lock) = open.lock {
                    let ops = self.lock_new(&open, lock.range, lock.exclusive, true);
                    let Some(a) = self.in_session(&ops, 2)? else { continue 'session };
                    if a.status != nfs::OK {
                        self.lost(file, a.status);
                        continue;
                    }
                    let id = granted(&a).map_err(GaveUp)?;
                    open.lock = Some(Lock { id, ..lock });
                }
                self.opens.insert(file, open);
            }
            let mut ops = Enc::default();
            ops.words(&[nfs::RECLAIM_COMPLETE, 0]);
            if self.in_session(&ops, 1)?.is_some() {
                self.complete = true;
                return Ok(());
            }
        }
    }

    fn lock_new(&self, open: &Open, range: u8, exclusive: bool, reclaim: bool) -> Enc {
        let (from, len) = span(range);
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&open.fh);
        ops.words(&[LOCK, if exclusive { 2 } else { 1 }, u32::from(reclaim)]).quad(from).quad(len);
        ops.word(1).word(0).stateid(open.id).word(0).quad(self.clientid).opaque(b"l");
        ops
    }

    /// Join the server: a session, and the shared directory.
    pub(crate) fn join(&mut self) -> Result<(), GaveUp> {
        self.recover()?;
        let mut ops = Enc::default();
        ops.word(nfs::PUTROOTFH).word(nfs::LOOKUP).opaque(b"v000").word(nfs::CREATE).word(2).opaque(b"d").words(&[2, 0, 2, 4, 0o755]);
        let made = self.request(&ops, 3)?;
        if ![nfs::OK, EXIST].contains(&made.status) {
            return Err(GaveUp(format!("making the directory answered {}", made.status)));
        }
        let mut ops = Enc::default();
        ops.word(nfs::PUTROOTFH).word(nfs::LOOKUP).opaque(b"v000").word(nfs::LOOKUP).opaque(b"d").word(nfs::GETFH);
        let found = self.request(&ops, 4)?;
        let mut d = Dec(&found.rest);
        self.dir = [nfs::PUTROOTFH, nfs::LOOKUP, nfs::LOOKUP, nfs::GETFH]
            .into_iter()
            .try_for_each(|op| d.ok(op))
            .and_then(|()| Ok(d.opaque(128)?.to_vec()))
            .map_err(GaveUp)?;
        Ok(())
    }

    /// Renew the lease.
    pub(crate) fn renew(&mut self) -> Result<(), GaveUp> {
        let ops = Enc::default();
        if self.in_session(&ops, 0)?.is_none() {
            self.recover()?;
        }
        Ok(())
    }

    /// Wait until `at`, renewing the lease meanwhile as an idle client does.
    pub(crate) fn wait_until(&mut self, at: Instant) -> Result<(), GaveUp> {
        loop {
            let due = self.renewed + self.lease / 3;
            std::thread::sleep(at.min(due).saturating_duration_since(Instant::now()));
            if at <= due {
                return Ok(());
            }
            self.renew()?;
        }
    }

    /// Ask, and write down the question and its answer.
    fn call(&mut self, op: Op, f: impl FnOnce(&mut Self) -> Result<(Outcome, bool), GaveUp>) -> Result<Outcome, GaveUp> {
        let id = self.history.id();
        self.call_as(id, op, f)
    }

    fn call_as(&mut self, id: u64, op: Op, f: impl FnOnce(&mut Self) -> Result<(Outcome, bool), GaveUp>) -> Result<Outcome, GaveUp> {
        self.asked += 1;
        self.history.tell(Event::Asked { client: self.n, id, at_us: self.history.now(), op });
        match f(self) {
            Ok((outcome, resent)) => {
                self.history.tell(Event::Answered { client: self.n, id, at_us: self.history.now(), outcome: outcome.clone(), resent });
                Ok(outcome)
            }
            Err(GaveUp(why)) => {
                self.history.tell(Event::Unanswered { client: self.n, id, at_us: self.history.now(), why: why.clone() });
                Err(GaveUp(why))
            }
        }
    }

    /// A request under a file's state. Revoked state is the file lost.
    fn stateful(&mut self, file: u8, count: u32, ops: impl Fn(&Self, &Open) -> Option<Enc>) -> Result<(Outcome, Answer), GaveUp> {
        let built = self.build(count, |c| ops(c, c.opens.get(&file)?))?;
        let Some(a) = built else { return Ok((Outcome::Denied, Answer { status: nfs::BAD_STATEID, rest: Vec::new(), resent: false, crossed: true })) };
        let outcome = match a.status {
            nfs::OK => Outcome::Ok,
            nfs::DENIED | nfs::SHARE_DENIED => Outcome::Denied,
            // Closed by this very call, in the session that was lost.
            s if revoked(s) && a.crossed && self.closing => Outcome::Ok,
            s if revoked(s) => {
                self.lost(file, s);
                Outcome::Denied
            }
            s => Outcome::Status(s),
        };
        Ok((outcome, a))
    }

    /// Carry out one step. A step without a target does nothing.
    pub(crate) fn act(&mut self, act: Act) -> Result<(), GaveUp> {
        let asked = self.asked;
        self.carry_out(act)?;
        if self.asked == asked {
            let what = format!("{act:?}");
            let act = what.split([' ', '{']).next().unwrap_or_default().to_string();
            self.history.tell(Event::Skipped { client: self.n, act, at_us: self.history.now() });
        }
        Ok(())
    }

    fn carry_out(&mut self, act: Act) -> Result<(), GaveUp> {
        match act {
            Act::Open { file } => self.open(file, false, false),
            Act::OpenAlone { file } => self.open(file, false, true),
            Act::OpenHandle { file } => self.open(file, true, false),
            Act::Look { file } => self.look(file),
            Act::Together { file, block, pair } => self.together(file, block, pair),
            Act::Reuse { file } => self.reuse(file),
            Act::Remove { file } => self.remove(file),
            Act::Resize { file } => self.resize(file),
            Act::Leave => self.leave(),
            Act::Write { file, block } => {
                let Some(open) = self.opens.get(&file).cloned() else { return Ok(()) };
                self.written += 1;
                let tag = u64::from(self.n + 1) << 56 | self.written;
                self.write(file, &open, block, tag)
            }
            Act::Commit { file } => self.commit(file),
            Act::Read { file, block } => self.read(file, block),
            Act::Lock { file, range, exclusive } => {
                let Some(open) = self.opens.get(&file).cloned().filter(|o| o.lock.is_none()) else { return Ok(()) };
                let object = open.object;
                self.call(Op::Lock { object, range, exclusive }, |c| {
                    let (outcome, a) = c.stateful(file, 2, |c, open| Some(c.lock_new(open, range, exclusive, false)))?;
                    if outcome == Outcome::Ok
                        && let Some(open) = c.opens.get_mut(&file)
                    {
                        open.lock = Some(Lock { id: granted(&a).map_err(GaveUp)?, range, exclusive });
                    }
                    Ok((outcome, a.resent))
                })
                .map(drop)
            }
            Act::Unlock { file } => self.unlock(file),
            Act::Test { file } => self.test(file),
            Act::Close { file } => {
                self.unlock(file)?;
                let Some(object) = self.opens.get(&file).map(|o| o.object) else { return Ok(()) };
                self.commit(file)?;
                self.call(Op::Close { object }, |c| {
                    c.closing = true;
                    let sent = c.stateful(file, 2, |_, open| {
                        let mut ops = Enc::default();
                        ops.word(nfs::PUTFH).opaque(&open.fh).words(&[nfs::CLOSE, 0]).stateid(open.id);
                        Some(ops)
                    });
                    c.closing = false;
                    let (outcome, a) = sent?;
                    c.opens.remove(&file);
                    // A CLOSE answered in a second session finds what the first one closed.
                    Ok((if a.crossed { Outcome::Ok } else { outcome }, a.resent))
                })
                .map(drop)
            }
            Act::Make { name } => {
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(&self.dir).word(nfs::CREATE).word(2).opaque(&self.named(name)).words(&[2, 0, 2, 4, 0o755]);
                let expected = self.names[usize::from(name)].map(|there| if there { EXIST } else { nfs::OK });
                self.namespace(Op::Make { name }, &ops, 2, expected, &[(name, true)])
            }
            Act::Rename { name, to } => {
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(&self.dir).word(nfs::SAVEFH).word(nfs::PUTFH).opaque(&self.dir);
                ops.word(nfs::RENAME).opaque(&self.named(name)).opaque(&self.named(to));
                let there = self.names[usize::from(name)];
                let expected = there.map(|there| if there { nfs::OK } else { nfs::NOENT });
                let after: &[(u8, bool)] = match there {
                    Some(true) if name != to => &[(name, false), (to, true)],
                    _ => &[],
                };
                self.namespace(Op::Rename { name, to }, &ops, 4, expected, after)
            }
            Act::Unlink { name } => {
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(&self.dir).word(nfs::REMOVE).opaque(&self.named(name));
                let expected = self.names[usize::from(name)].map(|there| if there { nfs::OK } else { nfs::NOENT });
                self.namespace(Op::Unlink { name }, &ops, 2, expected, &[(name, false)])
            }
        }
    }

    fn named(&self, name: u8) -> Vec<u8> {
        format!("own-{}-{name}", self.n).into_bytes()
    }

    /// A change to the client's own names, whose answer it knows beforehand unless it lost count.
    fn namespace(&mut self, op: Op, ops: &Enc, count: u32, expected: Option<u32>, after: &[(u8, bool)]) -> Result<(), GaveUp> {
        // Its names are as they were in the copy, whichever that was.
        let expected = expected.filter(|_| self.returns == self.history.returns());
        if self.returns != self.history.returns() {
            (self.returns, self.names) = (self.history.returns(), [None; NAMES as usize]);
        }
        let touched: Vec<u8> = match op {
            Op::Rename { name, to } => vec![name, to],
            Op::Make { name } | Op::Unlink { name } => vec![name],
            _ => Vec::new(),
        };
        let id = self.history.id();
        let path: &[u32] = match op {
            Op::Rename { name, to } if name != to => &[nfs::PUTFH, nfs::SAVEFH, nfs::PUTFH, nfs::RENAME],
            Op::Make { .. } => &[nfs::PUTFH, nfs::CREATE],
            Op::Unlink { .. } => &[nfs::PUTFH, nfs::REMOVE],
            _ => &[],
        };
        self.call_as(id, op, |c| {
            let a = c.request(ops, count)?;
            if a.status == nfs::OK && !path.is_empty() {
                let mut d = Dec(&a.rest);
                path.iter().try_for_each(|op| d.ok(*op)).and_then(|()| c.moved(id, &mut d)).map_err(GaveUp)?;
            }
            if a.crossed || expected.is_none() {
                // It may have run in the session that was lost: look.
                for name in touched {
                    let mut ops = Enc::default();
                    ops.word(nfs::PUTFH).opaque(&c.dir).word(nfs::LOOKUP).opaque(&c.named(name));
                    let found = c.request(&ops, 2)?;
                    c.names[usize::from(name)] = Some(found.status == nfs::OK);
                }
                return Ok((Outcome::Ok, a.resent));
            }
            if Some(a.status) != expected {
                return Ok((Outcome::Status(a.status), a.resent));
            }
            for &(name, there) in after {
                c.names[usize::from(name)] = Some(there);
            }
            Ok((Outcome::Ok, a.resent))
        })
        .map(drop)
    }

    fn open(&mut self, file: u8, by_handle: bool, alone: bool) -> Result<(), GaveUp> {
        let handle = self.handles.get(&file).cloned();
        if self.opens.contains_key(&file) || by_handle && handle.is_none() {
            return Ok(());
        }
        let id = self.history.id();
        let deny = if alone { BOTH } else { 0 };
        self.call_as(id, Op::Open { file, by_handle, alone }, |c| {
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(handle.as_ref().filter(|_| by_handle).unwrap_or(&c.dir));
            ops.words(&[nfs::OPEN, 0, BOTH, deny]).quad(c.clientid).opaque(b"o");
            if by_handle {
                // OPEN4_NOCREATE, CLAIM_FH.
                ops.words(&[0, 4]);
            } else {
                ops.words(&[1, 0, 2, 0, 2, 4, 0o600]).word(0).opaque(format!("file-{file}").as_bytes());
            }
            ops.word(nfs::GETFH);
            let a = c.request(&ops, 3)?;
            if a.status != nfs::OK {
                return Ok((if a.status == nfs::SHARE_DENIED { Outcome::Denied } else { Outcome::Status(a.status) }, a.resent));
            }
            let mut d = Dec(&a.rest);
            let read: Res<(StateId, Vec<u8>)> = (|| {
                d.ok(nfs::PUTFH)?;
                d.ok(nfs::OPEN)?;
                let stateid = d.stateid()?;
                if by_handle { d.take(20).map(drop)? } else { c.moved(id, &mut d)? }
                d.word()?;
                d.bitmap()?;
                d.word()?;
                d.ok(nfs::GETFH)?;
                Ok((stateid, d.opaque(128)?.to_vec()))
            })();
            let (stateid, fh) = read.map_err(GaveUp)?;
            let object = c.history.object(&fh);
            c.history.tell(Event::Named { client: c.n, id, object });
            c.handles.insert(file, fh.clone());
            c.opens.insert(file, Open { fh, id: stateid, object, lock: None, deny });
            Ok((Outcome::Ok, a.resent))
        })
        .map(drop)
    }

    fn write(&mut self, file: u8, open: &Open, block: u8, tag: u64) -> Result<(), GaveUp> {
        let id = self.history.id();
        self.call_as(id, Op::Write { object: open.object, block, tag, stable: false }, |c| {
            let sent = c.build(2, |c| {
                let open = c.opens.get(&file)?;
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(&open.fh).word(nfs::WRITE).stateid(open.id);
                ops.quad(u64::from(block) * 8).word(0).opaque(&tag.to_be_bytes());
                Some(ops)
            })?;
            let Some(mut a) = sent else { return Ok((Outcome::Denied, false)) };
            if revoked(a.status) && !a.crossed {
                // As Linux: the open alone is gone, so open the same file again and send the write again. The program is told nothing.
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(&open.fh);
                ops.words(&[nfs::OPEN, 0, BOTH, open.deny]).quad(c.clientid).opaque(b"o");
                // OPEN4_NOCREATE, CLAIM_FH.
                ops.words(&[0, 4]);
                let again = c.request(&ops, 2)?;
                if again.status == nfs::OK && !again.crossed {
                    let mut d = Dec(&again.rest);
                    let new = d.ok(nfs::PUTFH).and_then(|()| d.ok(nfs::OPEN)).and_then(|()| d.stateid()).map_err(GaveUp)?;
                    if let Some(o) = c.opens.get_mut(&file) {
                        (o.id, o.lock) = (new, None);
                    }
                    let mut ops = Enc::default();
                    ops.word(nfs::PUTFH).opaque(&open.fh).word(nfs::WRITE).stateid(new);
                    ops.quad(u64::from(block) * 8).word(0).opaque(&tag.to_be_bytes());
                    c.history.tell(Event::Sent { client: c.n, id, at_us: c.history.now() });
                    a = c.request(&ops, 2)?;
                }
            }
            let outcome = match a.status {
                nfs::OK => Outcome::Ok,
                nfs::DENIED | nfs::SHARE_DENIED => Outcome::Denied,
                s if revoked(s) => {
                    c.lost(file, s);
                    Outcome::Denied
                }
                s => Outcome::Status(s),
            };
            if outcome == Outcome::Ok {
                let mut d = Dec(&a.rest);
                let verifier: Res<[u8; 8]> = d.ok(nfs::PUTFH).and_then(|()| d.ok(nfs::WRITE)).and_then(|()| {
                    d.word()?;
                    d.word()?;
                    d.fixed::<8>()
                });
                c.unstable.entry(file).or_default().push((block, tag, verifier.map_err(GaveUp)?));
            }
            Ok((outcome, a.resent))
        })
        .map(drop)
    }

    /// COMMIT, and write again what was answered under another verifier (RFC 8881 §18.32.3), until all of it is committed.
    fn commit(&mut self, file: u8) -> Result<(), GaveUp> {
        for _ in 0..8 {
            let Some(open) = self.opens.get(&file).cloned() else { return Ok(()) };
            if self.unstable.get(&file).is_none_or(Vec::is_empty) {
                return Ok(());
            }
            let mut verifier = [0; 8];
            let outcome = self.call(Op::Commit { object: open.object }, |c| {
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(&open.fh).word(nfs::COMMIT).quad(0).word(0);
                let (outcome, a) = c.stateful(file, 2, |_, _| Some(ops.clone()))?;
                if outcome == Outcome::Ok {
                    let mut d = Dec(&a.rest);
                    verifier = d.ok(nfs::PUTFH).and_then(|()| d.ok(nfs::COMMIT)).and_then(|()| d.fixed::<8>()).map_err(GaveUp)?;
                }
                Ok((outcome, a.resent))
            })?;
            if outcome != Outcome::Ok {
                return Ok(());
            }
            let again: Vec<_> = self.unstable.remove(&file).unwrap_or_default().into_iter().filter(|w| w.2 != verifier).collect();
            for (block, tag, _) in again {
                let Some(open) = self.opens.get(&file).cloned() else { return Ok(()) };
                self.write(file, &open, block, tag)?;
            }
        }
        Err(GaveUp("the write verifier never stayed the same".into()))
    }

    fn read(&mut self, file: u8, block: u8) -> Result<(), GaveUp> {
        let Some(object) = self.opens.get(&file).map(|o| o.object) else { return Ok(()) };
        self.call(Op::Read { object, block }, |c| {
            let (outcome, a) = c.stateful(file, 2, |_, open| {
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(&open.fh).word(nfs::READ).stateid(open.id).quad(u64::from(block) * 8).word(8);
                Some(ops)
            })?;
            if outcome != Outcome::Ok {
                return Ok((outcome, a.resent));
            }
            let mut d = Dec(&a.rest);
            let data: Res<Vec<u8>> = d.ok(nfs::PUTFH).and_then(|()| d.ok(nfs::READ)).and_then(|()| {
                d.boolean()?;
                Ok(d.opaque(8)?.to_vec())
            });
            let mut value = [0; 8];
            let data = data.map_err(GaveUp)?;
            value[..data.len()].copy_from_slice(&data);
            Ok((Outcome::Value(u64::from_be_bytes(value)), a.resent))
        })
        .map(drop)
    }

    /// Two calls sent back to back in two slots, so that the server has both at once. The writes are asked to be stable. Until both are
    /// answered the same bytes go out again after a lost connection; what a lost session leaves open is settled after it.
    fn together(&mut self, file: u8, block: u8, pair: Pair) -> Result<(), GaveUp> {
        let closes = matches!(pair, Pair::WriteClose | Pair::ReadClose);
        if closes {
            self.unlock(file)?;
            self.commit(file)?;
        }
        // Both slots are of one session, and what the calls name is of it.
        if self.session.is_none() {
            self.renew()?;
        }
        let (Some(open), Some(session)) = (self.opens.get(&file).cloned(), self.session) else { return Ok(()) };
        let object = open.object;
        let mut write = |block: u8| {
            self.written += 1;
            let tag = u64::from(self.n + 1) << 56 | self.written;
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(&open.fh).word(nfs::WRITE).stateid(open.id);
            ops.quad(u64::from(block) * 8).word(2).opaque(&tag.to_be_bytes());
            (Op::Write { object, block, tag, stable: true }, ops)
        };
        let first = match pair {
            Pair::ReadClose => None,
            _ => Some(write(block)),
        };
        let second = match pair {
            Pair::WriteWrite => Some(write(block)),
            _ => None,
        };
        let read = || {
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(&open.fh).word(nfs::READ).stateid(open.id).quad(u64::from(block) * 8).word(8);
            (Op::Read { object, block }, ops)
        };
        let close = || {
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(&open.fh).words(&[nfs::CLOSE, 0]).stateid(open.id);
            (Op::Close { object }, ops)
        };
        let resize = || {
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(&open.fh).word(nfs::SETATTR).words(&[0, 0, 0, 0, 1, 1 << 4, 8]).quad(4096);
            (Op::Resize { object }, ops)
        };
        let calls = [
            first.unwrap_or_else(read),
            second.unwrap_or_else(|| match pair {
                Pair::WriteClose | Pair::ReadClose => close(),
                Pair::WriteResize => resize(),
                Pair::WriteRead | Pair::WriteWrite => read(),
            }),
        ];
        let ids = [self.history.id(), self.history.id()];
        let bodies: Vec<Enc> = calls.iter().zip([self.seq, self.second]).enumerate().map(|(slot, ((_, ops), seq))| {
            let mut all = Enc::default();
            all.word(nfs::SEQUENCE).fixed(&session).words(&[seq + 1, slot as u32, 1, 1]);
            all.append(ops);
            all
        }).collect();
        for (id, (op, _)) in ids.iter().zip(&calls) {
            self.asked += 1;
            self.history.tell(Event::Asked { client: self.n, id: *id, at_us: self.history.now(), op: op.clone() });
        }
        let mut answers: [Option<(u32, Vec<u8>, bool)>; 2] = [None, None];
        let (mut resent, mut gone) = (false, false);
        while !gone && answers.iter().any(Option::is_none) {
            if self.conn.is_none() {
                self.conn = Conn::open_at(self.port).ok();
            }
            let Some(conn) = self.conn.as_mut() else {
                self.pause_or_say(&ids, 100)?;
                continue;
            };
            let mut out = Vec::new();
            let mut sent = Ok(());
            for slot in (0..2).filter(|s| answers[*s].is_none()) {
                let xid = conn.next_xid();
                out.push((xid, slot));
                sent = sent.and_then(|()| conn.send(&call_record_as(1000, xid, Header::nfs4(1), &compound_args(&bodies[slot], 3).0)));
            }
            let mut wait = false;
            while sent.is_ok() && !out.is_empty() {
                let heard = conn.recv().and_then(|r| r.ok_or("closed".into())).and_then(|raw| {
                    let xid = Dec(&raw).word()?;
                    Ok((xid, parse_compound(&parse_reply(&raw)?.body)?))
                });
                let Ok((xid, reply)) = heard else {
                    sent = Err(String::new());
                    break;
                };
                let Some(at) = out.iter().position(|o| o.0 == xid) else { return Err(GaveUp(format!("a reply to no call: xid {xid}"))) };
                let slot = out.remove(at).1;
                let mut d = Dec(&reply.results);
                match d.op(nfs::SEQUENCE).map_err(GaveUp)? {
                    nfs::OK => {
                        d.fixed::<16>().and_then(|_| (0..5).try_for_each(|_| d.word().map(drop))).map_err(GaveUp)?;
                        self.renewed = Instant::now();
                        *if slot == 0 { &mut self.seq } else { &mut self.second } += 1;
                        answers[slot] = Some((reply.status, d.0.to_vec(), resent));
                        // As it comes: the other may be answered long after.
                        if !matches!(calls[slot].0, Op::Close { .. }) {
                            let outcome = said(&calls[slot].0, reply.status, d.0).map_err(GaveUp)?;
                            self.history.tell(Event::Answered { client: self.n, id: ids[slot], at_us: self.history.now(), outcome, resent });
                        }
                    }
                    nfs::DELAY => wait = true,
                    nfs::BADSESSION | DEADSESSION | STALE_CLIENTID => gone = true,
                    other => return Err(GaveUp(format!("SEQUENCE answered {other}"))),
                }
            }
            if sent.is_err() {
                self.conn = None;
                resent = true;
            }
            if sent.is_err() || wait {
                self.pause_or_say(&ids, 50)?;
            }
        }
        if gone {
            self.session = None;
            self.recover()?;
            for (slot, (op, _)) in calls.iter().enumerate() {
                // It may have run in the session that was lost.
                if answers[slot].is_none() && !matches!(op, Op::Close { .. }) {
                    self.history.tell(Event::Answered { client: self.n, id: ids[slot], at_us: self.history.now(), outcome: Outcome::Denied, resent });
                }
            }
        }
        if closes {
            // Asked again if it is not known to have run.
            if !answers[1].as_ref().is_some_and(|a| a.0 == nfs::OK) {
                self.closing = true;
                let sent = self.stateful(file, 2, |_, open| {
                    let mut ops = Enc::default();
                    ops.word(nfs::PUTFH).opaque(&open.fh).words(&[nfs::CLOSE, 0]).stateid(open.id);
                    Some(ops)
                });
                self.closing = false;
                sent?;
            }
            self.opens.remove(&file);
            self.history.tell(Event::Answered { client: self.n, id: ids[1], at_us: self.history.now(), outcome: Outcome::Ok, resent });
        } else if let Some(status) = answers.iter().flatten().map(|a| a.0).find(|s| revoked(*s)) {
            self.lost(file, status);
        }
        Ok(())
    }

    /// [`Client::pause`] while the calls `ids` are out: giving up is told of each.
    fn pause_or_say(&self, ids: &[u64], ms: u64) -> Result<(), GaveUp> {
        self.pause(ms).inspect_err(|GaveUp(why)| {
            for id in ids {
                self.history.tell(Event::Unanswered { client: self.n, id: *id, at_us: self.history.now(), why: why.clone() });
            }
        })
    }

    /// GETATTR as one user, and the same request on the same sequence id as another (RFC 8881 §2.10.6.1.3.1, a false retry).
    fn reuse(&mut self, file: u8) -> Result<(), GaveUp> {
        let Some(fh) = self.handles.get(&file).cloned() else { return Ok(()) };
        self.renew()?;
        let object = self.history.object(&fh);
        self.call(Op::Reuse { object }, |c| {
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(&fh).words(&[GETATTR, 1, 1 << 3]);
            let Some(first) = c.in_session(&ops, 2)? else { return Ok((Outcome::Ok, false)) };
            let (Some(session), Some(conn)) = (c.session, c.conn.as_mut()) else { return Ok((Outcome::Ok, false)) };
            let mut all = Enc::default();
            all.word(nfs::SEQUENCE).fixed(&session).words(&[c.seq, 0, 0, 1]);
            all.append(&ops);
            conn.uid = 1001;
            let again = conn.compound(&all, 3);
            conn.uid = 1000;
            let Ok(again) = again else {
                c.conn = None;
                return Ok((Outcome::Ok, first.resent));
            };
            let sequence = Dec(&again.results).op(nfs::SEQUENCE).map_err(GaveUp)?;
            Ok((if sequence == nfs::OK { Outcome::Status(nfs::OK) } else { Outcome::Ok }, first.resent))
        })
        .map(drop)
    }

    fn look(&mut self, file: u8) -> Result<(), GaveUp> {
        let Some(fh) = self.handles.get(&file).cloned() else { return Ok(()) };
        let object = self.history.object(&fh);
        self.call(Op::Look { object }, |c| {
            let mut ops = Enc::default();
            // `change` is attribute 3.
            ops.word(nfs::PUTFH).opaque(&fh).words(&[GETATTR, 1, 1 << 3]);
            let a = c.request(&ops, 2)?;
            if a.status != nfs::OK {
                return Ok((Outcome::Status(a.status), a.resent));
            }
            let mut d = Dec(&a.rest);
            let change = d.ok(nfs::PUTFH).and_then(|()| d.ok(GETATTR)).and_then(|()| d.bitmap()).and_then(|_| {
                d.word()?;
                d.quad()
            });
            Ok((Outcome::Value(change.map_err(GaveUp)?), a.resent))
        })
        .map(drop)
    }

    /// Tells the change_info4 that `d` is at, of the call `id`.
    fn moved(&self, id: u64, d: &mut Dec) -> Res<()> {
        let (atomic, before, after) = (d.boolean()?, d.quad()?, d.quad()?);
        if atomic {
            self.history.tell(Event::Moved { client: self.n, id, before, after });
        }
        Ok(())
    }

    fn remove(&mut self, file: u8) -> Result<(), GaveUp> {
        let id = self.history.id();
        self.call_as(id, Op::Remove { file }, |c| {
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(&c.dir).word(nfs::REMOVE).opaque(format!("file-{file}").as_bytes());
            let a = c.request(&ops, 2)?;
            if a.status == nfs::OK {
                let mut d = Dec(&a.rest);
                d.ok(nfs::PUTFH).and_then(|()| d.ok(nfs::REMOVE)).and_then(|()| c.moved(id, &mut d)).map_err(GaveUp)?;
            }
            let outcome = match a.status {
                nfs::OK => Outcome::Ok,
                // It may have been taken away by this call, sent in the session that was lost.
                nfs::NOENT if a.crossed => Outcome::Ok,
                nfs::NOENT | FILE_OPEN | nfs::SHARE_DENIED => Outcome::Denied,
                s => Outcome::Status(s),
            };
            Ok((outcome, a.resent))
        })
        .map(drop)
    }

    /// SETATTR of the size alone, with the anonymous stateid.
    fn resize(&mut self, file: u8) -> Result<(), GaveUp> {
        let Some(fh) = self.handles.get(&file).cloned() else { return Ok(()) };
        let object = self.history.object(&fh);
        self.call(Op::Resize { object }, |c| {
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(&fh).word(nfs::SETATTR).words(&[0, 0, 0, 0, 1, 1 << 4, 8]).quad(4096);
            let a = c.request(&ops, 2)?;
            let outcome = match a.status {
                nfs::OK => Outcome::Ok,
                nfs::DENIED | nfs::SHARE_DENIED | LOCKED => Outcome::Denied,
                s => Outcome::Status(s),
            };
            Ok((outcome, a.resent))
        })
        .map(drop)
    }

    /// One operation alone in its COMPOUND, on the connection `on`, until it is answered otherwise than to wait.
    fn alone(&mut self, on: Option<Conn>, ops: &Enc, count: u32) -> Result<u32, GaveUp> {
        self.conn = on;
        loop {
            match self.bare(ops, count)?.0 {
                nfs::DELAY => self.pause(20)?,
                status => return Ok(status),
            }
        }
    }

    fn leave(&mut self) -> Result<(), GaveUp> {
        for file in 0..sim_story::plan::FILES {
            self.carry_out(Act::Close { file })?;
        }
        // The session may be lost on the way, and with it the certainty that nothing is left.
        self.renew()?;
        let (Some(session), true) = (self.session, self.opens.is_empty()) else { return Ok(()) };
        self.call(Op::Leave, |c| {
            // Open before they are needed, so that each request is on its way as soon as the reply before it is read.
            let (first, second) = (Conn::open_at(c.port).ok(), Conn::open_at(c.port).ok());
            let mut ops = Enc::default();
            ops.word(nfs::SEQUENCE).fixed(&session).words(&[c.seq + 1, 0, 0, 0]).word(nfs::DESTROY_SESSION).fixed(&session);
            let ended = c.alone(first, &ops, 2)?;
            c.session = None;
            let mut ops = Enc::default();
            ops.word(nfs::DESTROY_CLIENT).quad(c.clientid);
            // The server had nothing of it but the session, which is gone.
            let status = c.alone(second, &ops, 1)?;
            c.recover()?;
            Ok((if ended == nfs::OK && ![nfs::OK, STALE_CLIENTID].contains(&status) { Outcome::Status(status) } else { Outcome::Ok }, false))
        })
        .map(drop)
    }

    fn unlock(&mut self, file: u8) -> Result<(), GaveUp> {
        let Some(object) = self.opens.get(&file).filter(|o| o.lock.is_some()).map(|o| o.object) else { return Ok(()) };
        self.call(Op::Unlock { object }, |c| {
            let (outcome, a) = c.stateful(file, 2, |_, open| {
                let lock = open.lock?;
                let (from, len) = span(lock.range);
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(&open.fh).words(&[nfs::LOCKU, if lock.exclusive { 2 } else { 1 }, 0]).stateid(lock.id);
                ops.quad(from).quad(len);
                Some(ops)
            })?;
            if let Some(open) = c.opens.get_mut(&file) {
                open.lock = None;
            }
            Ok((if a.crossed { Outcome::Ok } else { outcome }, a.resent))
        })
        .map(drop)
    }

    fn test(&mut self, file: u8) -> Result<(), GaveUp> {
        let Some(object) = self.opens.get(&file).filter(|o| o.lock.is_some()).map(|o| o.object) else { return Ok(()) };
        self.call(Op::Test { object }, |c| {
            let sent = c.build(1, |c| {
                let mut ops = Enc::default();
                ops.words(&[nfs::TEST_STATEID, 1]).stateid(c.opens.get(&file)?.lock?.id);
                Some(ops)
            })?;
            let Some(a) = sent else { return Ok((Outcome::Denied, false)) };
            let mut d = Dec(&a.rest);
            let status: Res<u32> = d.ok(nfs::TEST_STATEID).and_then(|()| {
                d.word()?;
                d.word()
            });
            Ok(match status.map_err(GaveUp)? {
                nfs::OK => (Outcome::Ok, a.resent),
                s if revoked(s) => {
                    c.lost(file, s);
                    (Outcome::Denied, a.resent)
                }
                s => (Outcome::Status(s), a.resent),
            })
        })
        .map(drop)
    }

    /// At the end of the story: what it holds is asked after, and every block of every file it can is read.
    pub(crate) fn finish(&mut self) -> Result<(), GaveUp> {
        for file in 0..sim_story::plan::FILES {
            self.test(file)?;
            // One who shuts the others out would keep them from looking.
            if self.opens.get(&file).is_some_and(|o| o.deny != 0) {
                self.carry_out(Act::Close { file })?;
            }
            self.look(file)?;
            self.open(file, false, false)?;
            for block in 0..sim_story::plan::BLOCKS {
                self.read(file, block)?;
            }
        }
        Ok(())
    }
}

/// The outcome of one of two calls sent at once. What the other did to its state is no fault, and what must wait did not run.
fn said(op: &Op, status: u32, rest: &[u8]) -> Res<Outcome> {
    Ok(match status {
        nfs::OK if matches!(op, Op::Read { .. }) => {
            let mut d = Dec(rest);
            d.ok(nfs::PUTFH)?;
            d.ok(nfs::READ)?;
            d.boolean()?;
            let data = d.opaque(8)?;
            let mut value = [0; 8];
            value[..data.len()].copy_from_slice(data);
            Outcome::Value(u64::from_be_bytes(value))
        }
        nfs::OK => Outcome::Ok,
        nfs::DENIED | nfs::SHARE_DENIED | LOCKED | nfs::DELAY | GRACE => Outcome::Denied,
        s if revoked(s) => Outcome::Denied,
        s => Outcome::Status(s),
    })
}

fn granted(a: &Answer) -> Res<StateId> {
    let mut d = Dec(&a.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(LOCK)?;
    d.stateid()
}


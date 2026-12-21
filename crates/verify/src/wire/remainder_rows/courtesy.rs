//! Rows of the pynfs courtesy tests (RFC 8881 §8.3, §8.4.3, §9.7): state held by clients whose lease has
//! lapsed, and a second client that conflicts with it. Holders go quiet for a lease; a client created after
//! the wait asks for the conflicting access. Each conflict is first sent by a client that was never idle,
//! before any lease ends, so the later grant is the lease's doing and not the absence of a conflict. A server
//! that has to revoke first may answer NFS4ERR_DELAY (RFC 8881 §15.1.1.3) and the case repeats the request
//! until the answer is not DELAY; every attempt carries the row, the last one decides it. The outcome each row
//! requires lives in verify/evidence/remainder.toml and is decided by verify/duvet/rowev.py, never here.
use super::super::commit_rows::{getfh, locate, putfh};
use super::super::evidence::{Recorder, Rows, ops, read_lease, then};
use super::super::locking_rows::{StateId, lock_new, lock_result, locku, open_result};
use super::super::restart_rows::{Boot, WRITE_LT, exchange};
use super::super::*;
use super::callbacks::compound_status;
use super::{COUR1, COUR2, COUR3, COUR4, COUR5, COUR6, COUR7};
use std::fs::File;
use std::path::Path;
use std::time::Duration;

const OP_OPEN: u32 = 18;
const OP_LOCK: u32 = 12;
const OP_REMOVE: u32 = 28;
/// `OPEN4_SHARE_ACCESS_*` and `OPEN4_SHARE_DENY_*` (RFC 8881 §18.16.1).
const READ: u32 = 1;
const WRITE: u32 = 2;
const BOTH: u32 = 3;
const DENY_NONE: u32 = 0;
const DENY_READ: u32 = 1;
const DENY_WRITE: u32 = 2;
/// OPEN4_CREATE with UNCHECKED4 and mode 0600 (nfsd creates mode 0 otherwise).
const OPEN4_CREATE: u32 = 1;
const UNCHECKED4: u32 = 0;
const MODE_WORD: u32 = 0b10;
const MODE_FILE: u32 = 0o600;
/// NFS4ERR_DELAY (RFC 8881 §15.1.1.3).
const DELAY: u32 = 10_008;
const SETTLE_TRIES: u32 = 40;
const SETTLE_WAIT: Duration = Duration::from_millis(500);
/// Seconds past the lease after which every holder's lease has ended (the guests' own slack, evidence.rs).
const LEASE_MARGIN: u64 = 3;
/// Clients that hold the file of COUR7 (pynfs opens it from 1,000).
const MANY: u64 = 8;
/// A byte range that covers the whole file (RFC 8881 §18.10.1: length NFS4_UINT64_MAX).
const WHOLE: (u64, u64) = (0, u64::MAX);
/// Salts that make the case's clients distinct owners.
const PROBE_SALT: u64 = 0xc00;
const TAKER_SALT: u64 = 0xc01;
const HOLDER_SALT: u64 = 0xc10;

/// One file and the access it is opened with: `(access, deny)`.
type Mode = (u32, u32);

fn open_named(
    client: u64,
    owner: &[u8],
    name: &str,
    (access, deny): Mode,
    create: bool,
) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, 0, access, deny]);
    call.quad(client);
    call.opaque(owner)?;
    if create {
        call.words(&[OPEN4_CREATE, UNCHECKED4, 2, 0, MODE_WORD, 4, MODE_FILE, 0]);
    } else {
        call.words(&[0, 0]);
    }
    call.opaque(name.as_bytes())?;
    Ok(call)
}

/// What the case shares: the fixture directory and the case's nonce.
struct Tree {
    directory: Vec<u8>,
    nonce: u64,
}

/// A client and the open it holds.
struct Holder {
    boot: Boot,
    open: StateId,
    handle: Vec<u8>,
}

/// One COMPOUND of `body` after SEQUENCE; with `settle` it repeats while the answer is DELAY.
fn send(
    rec: &mut Recorder<'_>,
    boot: &mut Boot,
    (step, rows, settle): (&'static str, Rows<'_>, bool),
    (body, count): (&Call, u32),
) -> Result<Vec<u8>> {
    for _ in 0..if settle { SETTLE_TRIES } else { 1 } {
        let call = then(boot.next(false), body);
        let reply = rec.call(step, rows, 1 + count, &call)?.reply;
        if compound_status(&reply)? != DELAY {
            return Ok(reply);
        }
        std::thread::sleep(SETTLE_WAIT);
    }
    Err(format!("{step}: still DELAY after {SETTLE_TRIES} attempts"))
}

impl Tree {
    fn client(&self, rec: &mut Recorder<'_>, salt: u64) -> Result<Boot> {
        let mut boot = Boot::open(rec, self.nonce ^ salt)?;
        boot.global_reclaim_complete(rec, "reclaim-complete")?;
        Ok(boot)
    }

    /// OPEN, GETFH of `name` by `boot`: the reply, and its answer.
    fn open(
        &self,
        rec: &mut Recorder<'_>,
        boot: &mut Boot,
        (step, rows, settle): (&'static str, Rows<'_>, bool),
        (name, mode, create): (&str, Mode, bool),
    ) -> Result<Vec<u8>> {
        let owner = format!("{step}-{name}");
        let open = open_named(boot.client, owner.as_bytes(), name, mode, create)?;
        let body = then(then(putfh(&self.directory)?, &open), &getfh());
        send(rec, boot, (step, rows, settle), (&body, 3))
    }

    /// A new client that opens `name` and keeps the open.
    fn holder(
        &self,
        rec: &mut Recorder<'_>,
        (salt, step, rows): (u64, &'static str, Rows<'_>),
        (name, mode, create): (&str, Mode, bool),
    ) -> Result<Holder> {
        let mut boot = self.client(rec, salt)?;
        let reply = self.open(rec, &mut boot, (step, rows, false), (name, mode, create))?;
        let (open, handle) = open_result(&reply)?;
        Ok(Holder { boot, open, handle })
    }

    /// LOCK of the whole file by a new lock owner on `open`.
    fn lock(
        &self,
        rec: &mut Recorder<'_>,
        who: (&mut Boot, &StateId, &[u8]),
        (step, rows, settle): (&'static str, Rows<'_>, bool),
        handle: &[u8],
    ) -> Result<Vec<u8>> {
        let (boot, open, owner) = who;
        let take = lock_new(
            (WRITE_LT, WHOLE.0, WHOLE.1),
            (open, 0, 0),
            (boot.client, owner),
        )?;
        let body = then(putfh(handle)?, &take);
        send(rec, boot, (step, rows, settle), (&body, 2))
    }

    /// REMOVE of `name` from the fixture directory by `boot`.
    fn remove(&self, rec: &mut Recorder<'_>, boot: &mut Boot, name: &str) -> Result<()> {
        let mut remove = ops(&[OP_REMOVE]);
        remove.opaque(name.as_bytes())?;
        let body = then(putfh(&self.directory)?, &remove);
        let reply = send(rec, boot, ("cleanup", &[], true), (&body, 2))?;
        ensure(
            compound_status(&reply)? == 0,
            "REMOVE of a courtesy file failed",
        )
    }
}

/// The files of the case, one per row.
const FILES: [&str; 7] = [
    "cour1", "cour2", "cour3", "cour4", "cour5", "cour6", "cour7",
];

/// The paired courtesy case (RFC 8881 §8.4.3, §9.7).
pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, File),
    case: &'static str,
    nonce: u64,
    (peer, build, dir): (Peer, &str, &Path),
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build);
    run(&mut rec, nonce)?;
    rec.finish(dir)
}

fn run(rec: &mut Recorder<'_>, nonce: u64) -> Result<()> {
    // The probe client is never idle for a lease before the wait ends: it makes every conflict while the
    // holders' leases still run.
    let mut probe = Boot::open(rec, nonce ^ PROBE_SALT)?;
    probe.global_reclaim_complete(rec, "reclaim-complete")?;
    let (directory, _) = locate(rec, &mut |cache| probe.next(cache))?;
    let tree = Tree { directory, nonce };

    // COUR1: a client with a write lock, then nothing for two leases.
    let mut quiet = tree.holder(
        rec,
        (HOLDER_SALT, "cour1-open", &[]),
        ("cour1", (BOTH, DENY_NONE), true),
    )?;
    let reply = tree.lock(
        rec,
        (&mut quiet.boot, &quiet.open, b"cour1-lock"),
        ("cour1-lock", &[], false),
        &quiet.handle,
    )?;
    let quiet_lock = lock_result(&reply, OP_LOCK)?;

    // COUR2: a write lock held by a client that goes quiet; a client that does not conflicts while it holds.
    let mut locker = tree.holder(
        rec,
        (HOLDER_SALT + 1, "cour2-open", &[]),
        ("cour2", (BOTH, DENY_NONE), true),
    )?;
    tree.lock(
        rec,
        (&mut locker.boot, &locker.open, b"cour2-lock"),
        ("cour2-lock-holder", &[], false),
        &locker.handle,
    )?;
    let reply = tree.open(
        rec,
        &mut probe,
        ("cour2-open-probe", &[], false),
        ("cour2", (BOTH, DENY_NONE), false),
    )?;
    let (probe_open, handle) = open_result(&reply)?;
    tree.lock(
        rec,
        (&mut probe, &probe_open, b"cour2-probe"),
        ("cour2-lock-before", &[COUR2], false),
        &handle,
    )?;

    // COUR3: a deny-write open refuses a second open of the same file, by its own client and by another.
    let mut denier = tree.holder(
        rec,
        (HOLDER_SALT + 2, "cour3-open", &[]),
        ("cour3", (BOTH, DENY_WRITE), true),
    )?;
    tree.open(
        rec,
        &mut denier.boot,
        ("cour3-reopen", &[COUR3], false),
        ("cour3", (BOTH, DENY_NONE), false),
    )?;
    tree.open(
        rec,
        &mut probe,
        ("cour3-before", &[COUR3], false),
        ("cour3", (WRITE, DENY_NONE), false),
    )?;

    // COUR4: two clients that open for write and deny read do not conflict.
    tree.holder(
        rec,
        (HOLDER_SALT + 3, "cour4-open", &[]),
        ("cour4", (WRITE, DENY_READ), true),
    )?;
    tree.holder(
        rec,
        (HOLDER_SALT + 4, "cour4-second-open", &[COUR4]),
        ("cour4", (WRITE, DENY_READ), false),
    )?;

    // COUR5: a write open and a read open that denies write.
    tree.holder(
        rec,
        (HOLDER_SALT + 5, "cour5-open", &[]),
        ("cour5", (WRITE, DENY_NONE), true),
    )?;
    tree.open(
        rec,
        &mut probe,
        ("cour5-before", &[COUR5], false),
        ("cour5", (READ, DENY_WRITE), false),
    )?;

    // COUR6: two write-deny-read opens, then a read.
    tree.holder(
        rec,
        (HOLDER_SALT + 6, "cour6-open", &[]),
        ("cour6", (WRITE, DENY_READ), true),
    )?;
    tree.holder(
        rec,
        (HOLDER_SALT + 7, "cour6-second-open", &[COUR6]),
        ("cour6", (WRITE, DENY_READ), false),
    )?;
    tree.open(
        rec,
        &mut probe,
        ("cour6-before", &[COUR6], false),
        ("cour6", (READ, DENY_NONE), false),
    )?;

    // COUR7: many clients hold one file open for write; a read that denies write conflicts with all of them.
    for i in 0..MANY {
        tree.holder(
            rec,
            (HOLDER_SALT + 8 + i, "cour7-open", &[]),
            ("cour7", (WRITE, DENY_NONE), i == 0),
        )?;
    }
    tree.open(
        rec,
        &mut probe,
        ("cour7-before", &[COUR7], false),
        ("cour7", (READ, DENY_WRITE), false),
    )?;

    // Every holder is quiet from here: the lease read renews only the probe client's.
    probe.seq += 1;
    let lease = u64::from(read_lease(rec, &probe.session, probe.seq, &[])?);
    std::thread::sleep(Duration::from_secs(lease + LEASE_MARGIN));

    let mut taker = tree.client(rec, TAKER_SALT)?;
    let reply = tree.open(
        rec,
        &mut taker,
        ("cour2-open-after", &[], true),
        ("cour2", (BOTH, DENY_NONE), false),
    )?;
    let (taker_open, handle) = open_result(&reply)?;
    tree.lock(
        rec,
        (&mut taker, &taker_open, b"cour2-taker"),
        ("cour2-lock-after", &[COUR2], true),
        &handle,
    )?;
    tree.open(
        rec,
        &mut taker,
        ("cour3-after", &[COUR3], true),
        ("cour3", (WRITE, DENY_NONE), false),
    )?;
    tree.open(
        rec,
        &mut taker,
        ("cour5-after", &[COUR5], true),
        ("cour5", (READ, DENY_WRITE), false),
    )?;
    tree.open(
        rec,
        &mut taker,
        ("cour6-after", &[COUR6], true),
        ("cour6", (READ, DENY_NONE), false),
    )?;
    tree.open(
        rec,
        &mut taker,
        ("cour7-after", &[COUR7], true),
        ("cour7", (READ, DENY_WRITE), false),
    )?;

    // COUR1: the quiet client has now been idle for two leases; nothing has conflicted with it.
    std::thread::sleep(Duration::from_secs(lease));
    let release = locku(WRITE_LT, 0, &quiet_lock, WHOLE.0, WHOLE.1);
    exchange(
        rec,
        &mut quiet.boot,
        ("cour1-locku", &[COUR1], &quiet.handle, release),
    )?;

    for name in FILES {
        tree.remove(rec, &mut taker, name)?;
    }
    Ok(())
}

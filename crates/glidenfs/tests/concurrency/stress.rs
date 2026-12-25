//! N seeded clients mix OPEN, CLOSE, LOCK, LOCKU, WRITE, READ, SETATTR(size)
//! and GETATTR against shared files of one export.
//!
//! Two runners share the step code. The exact runner is one thread: a seed
//! picks which client acts, so the whole history replays from the seed, and a
//! ledger models the share and lock tables exactly (every grant and every
//! refusal is checked against RFC 8881 §9.7 and §18.10). The threaded runner
//! gives each client a thread. A ledger entry is recorded after the reply that
//! granted it and removed before the request that releases it, so it is always
//! a subset of what the server holds: two incompatible entries are a real
//! violation, and a refusal can never be called wrong.
//!
//! Invariants after every step: no two incompatible shares or locks held; a
//! replay of a request on its slot carries the same results (the client does
//! this itself, `Client::replay_every`); a client's own WRITE reads back as
//! written (regions are private); change and size are one consistent
//! snapshot (the same change never shows two sizes), a change never goes
//! backwards, and a completed WRITE advances it.
use crate::ops::{self, Out, READ_LT, WRITE_LT};
use crate::wire::{Client, Enc, Res, StateId, fail, nfs};
use crate::{OPENMODE, Rng, SHARE_DENIED, budget, change_size, open_modes, read, serial};
use crate::{set_size, write, write_anon};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

/// Files with share and lock traffic. File 0 also holds the private regions.
const FILES: usize = 2;
/// Bytes of one client's region on file 0, and of one pattern in it.
const REGION: u64 = 256;
const PATTERN: usize = 64;
/// Byte-range lock span of the traffic.
const LOCK_SPAN: u64 = 48;
/// A replay is sent on every `REPLAY_EVERY`th request of a replaying client.
const REPLAY_EVERY: u32 = 5;
/// Sizes SETATTR draws from.
const LOCKED: u32 = 10012;
/// Longer than the 2 s lease of the courtesy run.
const PAUSE: std::time::Duration = std::time::Duration::from_millis(2600);
const DELAY: u32 = 10008;
const SIZES: [u64; 4] = [0, 100, 5000, 20000];

type Key = (usize, u64);

struct HeldOpen {
    key: Key,
    file: usize,
    access: u32,
    deny: u32,
}

struct HeldLock {
    key: Key,
    open: Key,
    file: usize,
    lo: u64,
    hi: u64,
    write: bool,
}

#[derive(Default)]
struct Ledger {
    opens: Vec<HeldOpen>,
    locks: Vec<HeldLock>,
}

impl Ledger {
    /// RFC 8881 §9.7: an open conflicts with an open of another open-owner
    /// whose deny bits hold back its access, or whose access its deny bits
    /// hold back.
    fn open_conflict(&self, new: &HeldOpen) -> Option<&HeldOpen> {
        self.opens.iter().find(|o| {
            o.file == new.file
                && o.key != new.key
                && (o.deny & new.access != 0 || new.deny & o.access != 0)
        })
    }

    /// RFC 8881 §9.1.2: locks of different lock-owners conflict when they
    /// overlap and at least one is a write lock.
    fn lock_conflict(&self, new: &HeldLock) -> Option<&HeldLock> {
        self.locks.iter().find(|l| {
            l.file == new.file
                && l.key != new.key
                && l.lo <= new.hi
                && new.lo <= l.hi
                && (l.write || new.write)
        })
    }

    fn drop_open(&mut self, key: Key) {
        self.locks.retain(|l| l.open != key);
        self.opens.retain(|o| o.key != key);
    }
}

struct World {
    ledger: Mutex<Ledger>,
    files: Vec<Vec<u8>>,
    tfile: Vec<u8>,
    host_f0: PathBuf,
    /// Change to size, as every observer has seen it.
    seen: Mutex<HashMap<u64, u64>>,
    /// The highest change any GETATTR has finished returning.
    completed: AtomicU64,
    exact: bool,
    /// Clients may go silent past the lease (RFC 8881 §8.3, §8.4.3).
    pausing: bool,
    /// When each client last finished a step (diagnostic).
    last: Mutex<Vec<std::time::Instant>>,
    /// Anonymous I/O on file 0 in flight now, and ever started: what makes
    /// an OPEN that denies, on file 0, legally NFS4ERR_DELAY.
    anon_inflight: AtomicU64,
    anon_started: AtomicU64,
    /// OPENs (new and reopen) that deny on file 0, and how many were delayed.
    deny_opens: AtomicU64,
    delayed: AtomicU64,
}

/// The anonymous I/O in flight and started, read just before a request.
struct AnonMark {
    inflight: u64,
    started: u64,
}

struct HeldByMe {
    id: StateId,
    key: Key,
    file: usize,
    /// The modes now in force: the union of `history`, or what a DOWNGRADE set.
    access: u32,
    deny: u32,
    owner: String,
    /// The (access, deny) of each OPEN in effect for this open-owner (RFC
    /// 8881 §18.18.3: the modes OPEN_DOWNGRADE may return to).
    history: Vec<(u32, u32)>,
    locks: Vec<MyLock>,
}

struct MyLock {
    id: StateId,
    key: Key,
    lo: u64,
    len: u64,
}

struct Actor {
    idx: usize,
    client: Client,
    rng: Rng,
    opens: Vec<HeldByMe>,
    serial: u64,
    topen: StateId,
    last_seen: u64,
    bumped: bool,
    region: HashMap<u64, Vec<u8>>,
    seed: u64,
    steps: u64,
}

impl Actor {
    fn fresh(&mut self) -> u64 {
        self.serial += 1;
        self.serial
    }

    fn why<T>(&self, what: impl std::fmt::Display) -> Res<T> {
        fail(format!(
            "client {} step {} (seed {:#x}): {what}",
            self.idx, self.steps, self.seed
        ))
    }

    /// Read before an OPEN that may be delayed.
    ///
    /// `started` is read first and an anonymous I/O raises `anon_inflight`
    /// first: one that had not raised `anon_started` when the mark read it
    /// shows as a change, and one that had is in flight unless it is over.
    fn anon_mark(w: &World) -> AnonMark {
        let started = w.anon_started.load(Ordering::SeqCst);
        AnonMark {
            inflight: w.anon_inflight.load(Ordering::SeqCst),
            started,
        }
    }

    /// RFC 8881 §15.1.1.3: NFS4ERR_DELAY means the server cannot do the
    /// request now and will later. This server answers it to an OPEN that
    /// denies (or truncates) while anonymous I/O holds the file, and to
    /// nothing else here: legal only for a deny OPEN of file 0 while an
    /// anonymous READ or WRITE of file 0 was in flight at some moment of
    /// the OPEN (in flight when it began, or started during it).
    fn judge_delay(&self, w: &World, file: usize, deny: u32, mark: &AnonMark) -> Res<()> {
        let overlapped = mark.inflight > 0 || w.anon_started.load(Ordering::SeqCst) != mark.started;
        if w.exact || file != 0 || deny == 0 || !overlapped {
            return self.why(format!(
                "OPEN deny {deny} on file {file} was answered DELAY with no anonymous I/O in flight on file 0"
            ));
        }
        w.delayed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn step(&mut self, w: &World) -> Res<()> {
        let r = self.step_inner(w);
        if let Some(t) = lock(&w.last).get_mut(self.idx) {
            *t = std::time::Instant::now();
        }
        r
    }

    fn step_inner(&mut self, w: &World) -> Res<()> {
        self.steps += 1;
        if w.pausing && self.rng.chance(1, 60) {
            return self.pause(w);
        }
        match self.rng.below(100) {
            0..=19 => self.open(w),
            20..=29 => self.close(w),
            30..=49 => self.lock(w),
            50..=61 => self.unlock(w),
            62..=71 => self.region_write(w),
            72..=79 => self.reopen(w),
            80..=85 => self.downgrade(w),
            86..=91 => self.anonymous(w),
            _ => self.tfile(w),
        }
    }

    fn open(&mut self, w: &World) -> Res<()> {
        let file = self.rng.below(FILES as u64) as usize;
        let access = 1 + self.rng.below(3) as u32;
        let deny = if self.rng.chance(1, 2) {
            0
        } else {
            self.rng.below(4) as u32
        };
        let serial = self.fresh();
        let owner = format!("c{}-o{serial}", self.idx);
        let held = HeldOpen {
            key: (self.idx, serial),
            file,
            access,
            deny,
        };
        let expect_conflict = lock(&w.ledger).open_conflict(&held).is_some();
        let mark = Self::anon_mark(w);
        if file == 0 && deny != 0 {
            w.deny_opens.fetch_add(1, Ordering::SeqCst);
        }
        let (status, id) = open_modes(
            &mut self.client,
            &w.files[file],
            access,
            deny,
            owner.as_bytes(),
        )?;
        match (status, id) {
            (nfs::OK, Some(id)) => {
                let mut ledger = lock(&w.ledger);
                if let Some(other) = ledger.open_conflict(&held) {
                    let quiet = lock(&w.last).get(other.key.0).map(|t| t.elapsed());
                    return self.why(format!(
                        "OPEN access {access} deny {deny} on file {file} was granted while owner {:?} holds access {} deny {} (that client quiet for {quiet:?})",
                        other.key, other.access, other.deny
                    ));
                }
                ledger.opens.push(held);
                drop(ledger);
                if w.exact && expect_conflict {
                    return self.why("OPEN granted despite a conflicting share");
                }
                self.opens.push(HeldByMe {
                    id,
                    key: (self.idx, serial),
                    file,
                    access,
                    deny,
                    owner,
                    history: vec![(access, deny)],
                    locks: Vec::new(),
                });
            }
            // A deny mode waits for anonymous I/O in flight (RFC 8881 §15.1.1.3).
            (DELAY, _) => self.judge_delay(w, file, deny, &mark)?,
            (SHARE_DENIED, _) => {
                if w.exact && !expect_conflict {
                    return self.why(format!("OPEN access {access} deny {deny} on file {file} refused with no conflicting share held"));
                }
            }
            (other, _) => return self.why(format!("OPEN status {other}")),
        }
        Ok(())
    }

    fn close(&mut self, w: &World) -> Res<()> {
        if self.opens.is_empty() {
            return Ok(());
        }
        let i = self.rng.below(self.opens.len() as u64) as usize;
        let mine = self.opens.swap_remove(i);
        lock(&w.ledger).drop_open(mine.key);
        let status = ops::close(&mut self.client, &w.files[mine.file], mine.id)?;
        if status != nfs::OK {
            return self.why(format!("CLOSE status {status}"));
        }
        Ok(())
    }

    fn lock(&mut self, w: &World) -> Res<()> {
        if self.opens.is_empty() {
            return Ok(());
        }
        let i = self.rng.below(self.opens.len() as u64) as usize;
        let write = self.rng.chance(1, 2);
        let lo = self.rng.below(LOCK_SPAN);
        let len = if self.rng.chance(1, 16) {
            u64::MAX
        } else {
            1 + self.rng.below(24)
        };
        let serial = self.fresh();
        let owner = format!("c{}-l{serial}", self.idx);
        let (id, key, file, access) = {
            let m = &self.opens[i];
            (m.id, m.key, m.file, m.access)
        };
        let kind = if write { WRITE_LT } else { READ_LT };
        let hi = if len == u64::MAX {
            u64::MAX
        } else {
            lo + len - 1
        };
        let held = HeldLock {
            key: (self.idx, serial),
            open: key,
            file,
            lo,
            hi,
            write,
        };
        let expect_conflict = lock(&w.ledger).lock_conflict(&held).is_some();
        let out = ops::lock_new(
            &mut self.client,
            &w.files[file],
            id,
            (kind, lo, len),
            owner.as_bytes(),
        )?;
        let permitted = access & if write { 2 } else { 1 } != 0;
        match out {
            Out::Granted(lock_id) if permitted => {
                let mut ledger = lock(&w.ledger);
                if let Some(other) = ledger.lock_conflict(&held) {
                    return self.why(format!(
                        "LOCK {kind} [{lo}, {hi}] on file {file} was granted while {:?} holds [{}, {}] write {}",
                        other.key, other.lo, other.hi, other.write
                    ));
                }
                ledger.locks.push(held);
                drop(ledger);
                if w.exact && expect_conflict {
                    return self.why("LOCK granted despite a conflicting lock");
                }
                self.opens[i].locks.push(MyLock {
                    id: lock_id,
                    key: (self.idx, serial),
                    lo,
                    len,
                });
            }
            Out::Denied { .. } if permitted => {
                if w.exact && !expect_conflict {
                    return self.why(format!("LOCK {kind} [{lo}, {hi}] on file {file} denied with no conflicting lock held"));
                }
            }
            Out::Status(OPENMODE) if !permitted => {}
            other => {
                return self.why(format!(
                    "LOCK kind {kind} on an open of access {access}: {other:?}"
                ));
            }
        }
        Ok(())
    }

    fn unlock(&mut self, w: &World) -> Res<()> {
        let with_locks: Vec<usize> = (0..self.opens.len())
            .filter(|&i| !self.opens[i].locks.is_empty())
            .collect();
        if with_locks.is_empty() {
            return Ok(());
        }
        let i = with_locks[self.rng.below(with_locks.len() as u64) as usize];
        let j = self.rng.below(self.opens[i].locks.len() as u64) as usize;
        let l = self.opens[i].locks.swap_remove(j);
        let file = self.opens[i].file;
        lock(&w.ledger).locks.retain(|h| h.key != l.key);
        let out = ops::locku(&mut self.client, &w.files[file], l.id, (l.lo, l.len))?;
        let Out::Granted(after) = out else {
            return self.why(format!("LOCKU of [{}, +{}]: {out:?}", l.lo, l.len));
        };
        if self.rng.chance(1, 2) {
            let status = ops::free_stateid(&mut self.client, &w.files[file], after)?;
            if status != nfs::OK {
                return self.why(format!(
                    "FREE_STATEID of an unlocked lock stateid: {status}"
                ));
            }
        }
        Ok(())
    }

    /// Go silent for longer than the lease, with state held. A request of
    /// another that conflicts meanwhile ends this client whole (RFC 8881
    /// §8.4.3): its session is gone. Otherwise it keeps all it had. The ledger
    /// forgets the state first: a silent client's state may stop binding
    /// others at any moment.
    fn pause(&mut self, w: &World) -> Res<()> {
        let held = std::mem::take(&mut self.opens);
        {
            let mut ledger = lock(&w.ledger);
            for m in &held {
                ledger.drop_open(m.key);
            }
        }
        std::thread::sleep(PAUSE);
        match self.client.run(&Enc::default(), 0) {
            Ok(_) => {}
            Err(e) if e.contains(&nfs::BADSESSION.to_string()) => return self.start_again(w),
            Err(e) => return Err(e),
        }
        for m in held {
            let file = &w.files[m.file];
            let status = ops::close(&mut self.client, file, m.id)?;
            if status != nfs::OK {
                return self.why(format!("CLOSE after a pause: {status}"));
            }
            for l in &m.locks {
                // They went with the CLOSE.
                let freed = ops::free_stateid(&mut self.client, file, l.id)?;
                if freed != nfs::OK && freed != nfs::BAD_STATEID {
                    return self.why(format!(
                        "FREE_STATEID of a lock stateid after a pause: {freed}"
                    ));
                }
            }
        }
        Ok(())
    }

    /// A new client in the ended one's place, with the shared file open.
    fn start_again(&mut self, w: &World) -> Res<()> {
        let mut client = Client::new(2)?;
        client.replay_every = self.client.replay_every;
        let serial = self.fresh();
        let owner = format!("t{}-{serial}", self.idx);
        let (status, id) = open_modes(&mut client, &w.tfile, 3, 0, owner.as_bytes())?;
        self.topen = id.ok_or_else(|| format!("OPEN of the shared file: {status}"))?;
        // The ended one cannot leave, and its directory holds the shared files.
        self.client.abandon = true;
        self.client = client;
        Ok(())
    }

    /// OPEN again as the same open-owner (RFC 8881 §9.7, §18.16.3): the open
    /// is upgraded to the union of the modes, and the new modes must not
    /// conflict with any other open-owner.
    fn reopen(&mut self, w: &World) -> Res<()> {
        if self.opens.is_empty() {
            return Ok(());
        }
        let i = self.rng.below(self.opens.len() as u64) as usize;
        let access = 1 + self.rng.below(3) as u32;
        let deny = if self.rng.chance(1, 2) {
            0
        } else {
            self.rng.below(4) as u32
        };
        let (key, file, owner, had) = {
            let m = &self.opens[i];
            (m.key, m.file, m.owner.clone(), m.id)
        };
        let asked = HeldOpen {
            key,
            file,
            access,
            deny,
        };
        // RFC 8881 §9.7: "the current file_state used in the algorithm
        // includes bits that reflect all current opens, including those for
        // the open-owner making the new OPEN request": its own count too.
        let own = &self.opens[i];
        let expect_conflict = lock(&w.ledger).open_conflict(&asked).is_some()
            || access & own.deny != 0
            || deny & own.access != 0;
        let mark = Self::anon_mark(w);
        if file == 0 && deny != 0 {
            w.deny_opens.fetch_add(1, Ordering::SeqCst);
        }
        let (status, id) = open_modes(
            &mut self.client,
            &w.files[file],
            access,
            deny,
            owner.as_bytes(),
        )?;
        match (status, id) {
            (nfs::OK, Some(id)) => {
                if id.other != had.other || id.seq <= had.seq {
                    return self.why(format!(
                        "the reopen returned seqid {} other {:02x?}, had {} {:02x?}",
                        id.seq, id.other, had.seq, had.other
                    ));
                }
                if w.exact && expect_conflict {
                    return self.why("reopen granted despite a conflicting share");
                }
                let m = &mut self.opens[i];
                m.history.push((access, deny));
                m.id = id;
                m.access = m.history.iter().fold(0, |a, h| a | h.0);
                m.deny = m.history.iter().fold(0, |d, h| d | h.1);
                let held = HeldOpen {
                    key,
                    file,
                    access: m.access,
                    deny: m.deny,
                };
                let mut ledger = lock(&w.ledger);
                if let Some(other) = ledger.open_conflict(&held) {
                    return self.why(format!("reopen to access {} deny {} is held while owner {:?} holds access {} deny {}", held.access, held.deny, other.key, other.access, other.deny));
                }
                ledger.opens.retain(|o| o.key != key);
                ledger.opens.push(held);
            }
            (DELAY, _) => self.judge_delay(w, file, deny, &mark)?,
            (SHARE_DENIED, _) => {
                if w.exact && !expect_conflict {
                    return self.why(format!(
                        "reopen access {access} deny {deny} refused with no conflicting share held"
                    ));
                }
            }
            (other, _) => return self.why(format!("reopen status {other}")),
        }
        Ok(())
    }

    /// OPEN_DOWNGRADE to the union of all OPENs (a no-op) or to the modes of
    /// one OPEN in effect: both are valid (RFC 8881 §18.18.3). The server
    /// "replaces the current access and deny modes".
    fn downgrade(&mut self, w: &World) -> Res<()> {
        if self.opens.is_empty() {
            return Ok(());
        }
        let i = self.rng.below(self.opens.len() as u64) as usize;
        let m = &self.opens[i];
        let (access, deny, keep) = if self.rng.chance(1, 2) {
            (m.access, m.deny, m.history.clone())
        } else {
            let pick = m.history[self.rng.below(m.history.len() as u64) as usize];
            (pick.0, pick.1, vec![pick])
        };
        let (key, file, id) = (m.key, m.file, m.id);
        // The ledger drops to the new modes before the request: it only ever
        // holds less than the server does.
        {
            let mut ledger = lock(&w.ledger);
            if let Some(o) = ledger.opens.iter_mut().find(|o| o.key == key) {
                o.access = access;
                o.deny = deny;
            }
        }
        let mut a = Enc::default();
        a.stateid(id).words(&[0, access, deny]);
        let (status, body) = ops::exec(&mut self.client, &w.files[file], nfs::OPEN_DOWNGRADE, &a)?;
        if status != nfs::OK {
            return self.why(format!(
                "OPEN_DOWNGRADE to access {access} deny {deny} from {:?}: status {status}",
                self.opens[i].history
            ));
        }
        let now = crate::wire::Dec(&body).stateid()?;
        let m = &mut self.opens[i];
        if now.other != id.other || now.seq <= id.seq {
            return self.why(format!(
                "the downgrade returned seqid {} (had {})",
                now.seq, id.seq
            ));
        }
        m.id = now;
        m.access = access;
        m.deny = deny;
        m.history = keep;
        Ok(())
    }

    /// READ or WRITE with the anonymous stateid (RFC 8881 §8.2.3). It is
    /// refused with NFS4ERR_LOCKED when any open denies it (§9.7: a deny
    /// applies "to all other opens ... and to anonymous stateids"), and
    /// served otherwise. The write goes to this client's own region.
    fn anonymous(&mut self, w: &World) -> Res<()> {
        let write = self.rng.chance(1, 2);
        let bit = if write { 2 } else { 1 };
        let offset =
            self.idx as u64 * REGION + self.rng.below(REGION / PATTERN as u64) * PATTERN as u64;
        let tag = self.fresh();
        let data: Vec<u8> = (0..PATTERN)
            .map(|i| (self.idx as u64 * 17 + tag * 5 + i as u64) as u8)
            .collect();
        let denied_by = |l: &Ledger| {
            l.opens
                .iter()
                .filter(|o| o.file == 0 && o.deny & bit != 0)
                .map(|o| o.key)
                .collect::<Vec<_>>()
        };
        let before = denied_by(&lock(&w.ledger));
        // In this order: see `anon_mark`.
        w.anon_inflight.fetch_add(1, Ordering::SeqCst);
        w.anon_started.fetch_add(1, Ordering::SeqCst);
        let io = if write {
            write_anon(&mut self.client, &w.files[0], offset, &data).map(|(s, _)| (s, Vec::new()))
        } else {
            read(
                &mut self.client,
                &w.files[0],
                StateId {
                    seq: 0,
                    other: [0; 12],
                },
                offset,
                PATTERN as u32,
            )
        };
        w.anon_inflight.fetch_sub(1, Ordering::SeqCst);
        let (status, got) = io?;
        let after = denied_by(&lock(&w.ledger));
        let held_throughout: Vec<_> = before.iter().filter(|k| after.contains(k)).collect();
        match status {
            nfs::OK => {
                if let Some(k) = held_throughout.first() {
                    return self.why(format!(
                        "anonymous {} served while {k:?} held a deny for it",
                        if write { "WRITE" } else { "READ" }
                    ));
                }
                if write {
                    self.region.insert(offset, data);
                } else if got.len() != PATTERN && !got.is_empty() {
                    // a short read of a file shorter than the offset is fine
                }
            }
            LOCKED => {
                if w.exact && before.is_empty() {
                    return self.why(format!(
                        "anonymous {} refused with no deny held",
                        if write { "WRITE" } else { "READ" }
                    ));
                }
            }
            other => {
                return self.why(format!(
                    "anonymous {} status {other}",
                    if write { "WRITE" } else { "READ" }
                ));
            }
        }
        Ok(())
    }

    /// WRITE a pattern into this client's private region of file 0 and read
    /// it back through an open that can read.
    fn region_write(&mut self, w: &World) -> Res<()> {
        let on0 = |m: &&HeldByMe| m.file == 0;
        let Some(writer) = self
            .opens
            .iter()
            .filter(on0)
            .find(|m| m.access & 2 != 0)
            .map(|m| m.id)
        else {
            return Ok(());
        };
        let reader = self
            .opens
            .iter()
            .filter(on0)
            .find(|m| m.access & 1 != 0)
            .map(|m| m.id);
        let offset =
            self.idx as u64 * REGION + self.rng.below(REGION / PATTERN as u64) * PATTERN as u64;
        let tag = self.fresh();
        let data: Vec<u8> = (0..PATTERN)
            .map(|i| (self.idx as u64 * 17 + tag * 5 + i as u64) as u8)
            .collect();
        let stable = if self.rng.chance(1, 2) { 0 } else { 2 };
        let (status, n) = write(&mut self.client, &w.files[0], writer, offset, stable, &data)?;
        if status != nfs::OK || n as usize != PATTERN {
            return self.why(format!(
                "WRITE of {PATTERN} bytes at {offset}: status {status}, count {n}"
            ));
        }
        self.region.insert(offset, data.clone());
        if let Some(reader) = reader {
            let (status, got) = read(
                &mut self.client,
                &w.files[0],
                reader,
                offset,
                PATTERN as u32,
            )?;
            if status != nfs::OK || got != data {
                return self.why(format!(
                    "READ at {offset} after WRITE: status {status}, {} bytes, expected the written pattern",
                    got.len()
                ));
            }
        }
        Ok(())
    }

    /// WRITE, SETATTR(size) and GETATTR on the file nobody takes shares on.
    fn tfile(&mut self, w: &World) -> Res<()> {
        match self.rng.below(3) {
            0 => {
                let before = w.completed.load(Ordering::Acquire);
                let (change, size) = change_size(&mut self.client, &w.tfile)?;
                if change < before || change < self.last_seen {
                    return self.why(format!(
                        "change went backwards: {change} after {before} (own {})",
                        self.last_seen
                    ));
                }
                if self.bumped && change <= self.last_seen {
                    return self.why(format!(
                        "a completed WRITE left change at {change}, already seen at {}",
                        self.last_seen
                    ));
                }
                let mut seen = lock(&w.seen);
                if let Some(&other) = seen.get(&change)
                    && other != size
                {
                    return self.why(format!("change {change} reported sizes {other} and {size}"));
                }
                seen.insert(change, size);
                drop(seen);
                self.last_seen = change;
                self.bumped = false;
                w.completed.fetch_max(change, Ordering::AcqRel);
            }
            1 => {
                let offset = self.rng.below(9000);
                let len = 1 + self.rng.below(100) as usize;
                let (status, n) = write(
                    &mut self.client,
                    &w.tfile,
                    self.topen,
                    offset,
                    0,
                    &vec![self.idx as u8; len],
                )?;
                if status != nfs::OK || n as usize != len {
                    return self.why(format!(
                        "WRITE to the shared file: status {status}, count {n}"
                    ));
                }
                self.bumped = true;
            }
            _ => {
                let size = SIZES[self.rng.below(SIZES.len() as u64) as usize];
                let status = set_size(&mut self.client, &w.tfile, self.topen, size)?;
                if status != nfs::OK {
                    return self.why(format!("SETATTR size {size}: status {status}"));
                }
            }
        }
        Ok(())
    }

    /// Close everything this client holds and check its regions on the host.
    fn release(&mut self, w: &World) -> Res<()> {
        while !self.opens.is_empty() {
            self.close(w)?;
        }
        Ok(())
    }

    fn finish(&mut self, w: &World) -> Res<()> {
        self.release(w)?;
        let status = ops::close(&mut self.client, &w.tfile, self.topen)?;
        if status != nfs::OK {
            return self.why(format!("CLOSE of the shared file's open: {status}"));
        }
        let bytes = std::fs::read(&w.host_f0).map_err(|e| e.to_string())?;
        for (&offset, want) in &self.region {
            let at = offset as usize;
            if bytes.get(at..at + PATTERN) != Some(want.as_slice()) {
                return self.why(format!("the file holds other bytes than the last WRITE at {offset}: a lost or doubled write"));
            }
        }
        Ok(())
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// One seed: `n` clients, `steps` steps each.
/// Returns how many deny OPENs of file 0 were answered DELAY, of how many.
fn run(seed: u64, n: usize, steps: u64, threaded: bool, pausing: bool) -> Res<(u64, u64)> {
    let mut clients = (0..n).map(|_| Client::new(2)).collect::<Res<Vec<_>>>()?;
    let mut names = Vec::new();
    for name in [&b"f0"[..], b"f1", b"t"] {
        let open = clients[0].open(3, 0, b"setup", crate::wire::How::Create(name))?;
        if clients[0].close(&open)? != nfs::OK {
            return fail("close of the setup open");
        }
        names.push(open.fh);
    }
    let tfile = names.pop().ok_or("no t")?;
    let world = World {
        ledger: Mutex::new(Ledger::default()),
        files: names,
        tfile,
        host_f0: clients[0].host_dir().join("f0"),
        seen: Mutex::new(HashMap::new()),
        completed: AtomicU64::new(0),
        exact: !threaded,
        pausing,
        last: Mutex::new(vec![std::time::Instant::now(); 16]),
        anon_inflight: AtomicU64::new(0),
        anon_started: AtomicU64::new(0),
        deny_opens: AtomicU64::new(0),
        delayed: AtomicU64::new(0),
    };
    let mut actors = Vec::new();
    for (idx, mut client) in clients.into_iter().enumerate() {
        if idx.is_multiple_of(2) {
            client.replay_every = REPLAY_EVERY;
        }
        let owner = format!("t{idx}");
        let (status, id) = open_modes(&mut client, &world.tfile, 3, 0, owner.as_bytes())?;
        let topen = id.ok_or_else(|| format!("OPEN of the shared file: {status}"))?;
        actors.push(Actor {
            idx,
            client,
            rng: Rng(seed ^ (idx as u64 + 1).wrapping_mul(0x9e37_79b9)),
            opens: Vec::new(),
            serial: 0,
            topen,
            last_seen: 0,
            bumped: false,
            region: HashMap::new(),
            seed,
            steps: 0,
        });
    }
    if threaded {
        let failed: Mutex<Option<String>> = Mutex::new(None);
        std::thread::scope(|s| {
            for actor in &mut actors {
                let (world, failed) = (&world, &failed);
                s.spawn(move || {
                    // A client that is done releases its state before it goes
                    // quiet: while the others still run, a lapsed lease would
                    // let them take it (RFC 8881 §8.4.3).
                    let result = (0..steps)
                        .try_for_each(|_| actor.step(world))
                        .and_then(|()| actor.release(world));
                    if let Err(e) = result {
                        lock(failed).get_or_insert(e);
                    }
                });
            }
            s.spawn(|| {
                let churn = churn(&world, steps / 8);
                if let Err(e) = churn {
                    lock(&failed).get_or_insert(e);
                }
            });
        });
        if let Some(e) = lock(&failed).take() {
            return Err(e);
        }
    } else {
        let mut pick = Rng(seed);
        for _ in 0..steps * n as u64 {
            let i = pick.below(n as u64) as usize;
            actors[i].step(&world)?;
        }
    }
    for actor in &mut actors {
        actor.finish(&world)?;
    }
    // Nothing leaked: every byte is lockable and every share is free.
    let c = &mut actors[0].client;
    for file in &world.files {
        let id = match open_modes(c, file, 3, 3, b"final")? {
            (nfs::OK, Some(id)) => id,
            (status, _) => {
                return fail(format!(
                    "the final deny-all OPEN: status {status}; a share leaked"
                ));
            }
        };
        if !ops::free_byte(c, file, 0)? || !ops::free_byte(c, file, 40)? {
            return fail("a byte-range lock leaked");
        }
        ops::close(c, file, id)?;
    }
    Ok((
        world.delayed.load(Ordering::SeqCst),
        world.deny_opens.load(Ordering::SeqCst),
    ))
}

/// A client that joins, takes a share and a lock, and leaves, while the
/// others run: session and client churn under load.
fn churn(w: &World, rounds: u64) -> Res<()> {
    for round in 0..rounds {
        let mut c = Client::new(2)?;
        let owner = format!("churn{round}");
        let (status, id) = open_modes(&mut c, &w.files[0], 1, 0, owner.as_bytes())?;
        if let (nfs::OK, Some(id)) = (status, id) {
            let out = ops::lock_new(&mut c, &w.files[0], id, (READ_LT, 60, 4), b"churn-lock")?;
            if let Out::Status(s) = out {
                return fail(format!("churn LOCK status {s}"));
            }
            let closed = ops::close(&mut c, &w.files[0], id)?;
            if closed != nfs::OK {
                return fail(format!("churn CLOSE status {closed}"));
            }
        } else if status != SHARE_DENIED {
            return fail(format!("churn OPEN status {status}"));
        }
    }
    Ok(())
}

/// Seeds per test by default; `GNFS_SEEDS` replaces all three. The claimed
/// 400 seeds is `GNFS_SEEDS=400`, run on demand (verify/audit/concurrency.md).
const EXACT_SEEDS: u64 = 40;
const THREADED_SEEDS: u64 = 40;
const COURTESY_SEEDS: u64 = 6;

fn seeds(label: &str, threaded: bool, pausing: bool, default_seeds: u64, default_steps: u64) {
    let _turn = serial();
    let _lease = pausing.then(|| crate::races::Lease::short(2));
    let (count, steps) = (
        budget("GNFS_SEEDS", default_seeds),
        budget("GNFS_STEPS", default_steps),
    );
    let first = budget("GNFS_SEED0", 0x5eed_0000);
    let mut ops_run = 0;
    let (mut delayed, mut attempts) = (0, 0);
    let parked_before = glidenfs::fixture_parked_requests();
    for seed in first..first + count {
        let n = 3 + (seed % 3) as usize;
        match run(seed, n, steps, threaded, pausing) {
            Ok((d, a)) => {
                delayed += d;
                attempts += a;
            }
            Err(e) => panic!("{label}: seed {seed:#x} with {n} clients: {e}"),
        }
        ops_run += steps * n as u64;
    }
    // Every DELAY was judged legal one by one (`judge_delay`). A server that
    // delayed half of the OPENs that deny, with anonymous I/O only 6% of the
    // steps (3% to 12% seen), would be starving them: bound the rate.
    assert!(
        delayed * 2 <= attempts,
        "{label}: {delayed} of {attempts} deny OPENs of file 0 were answered DELAY"
    );
    // The gate is exercised: with anonymous I/O in flight on 3% to 12% of the
    // deny OPENs, a run that neither delayed one nor made a request wait for
    // another has the gate off (RFC 8881 §9.7's share reservation then lets an
    // OPEN deny what an anonymous I/O uses). A claim that conflicts waits for
    // the other; past its deadline it answers DELAY.
    let gate_must_show = threaded && !pausing && count >= 10;
    let parked = glidenfs::fixture_parked_requests() - parked_before;
    assert!(
        !gate_must_show || delayed > 0 || parked > 0,
        "{label}: no deny OPEN of file 0 met anonymous I/O in {attempts} attempts: the gate was not exercised"
    );
    eprintln!(
        "{label}: {count} seeds, {ops_run} steps, all invariants held; {delayed} of {attempts} deny OPENs of file 0 delayed"
    );
}

/// Exact runner: every grant and refusal against the model, replayable.
#[test]
fn exact_model_of_shares_and_locks_over_many_seeds() {
    seeds("exact", false, false, EXACT_SEEDS, 120);
}

/// Threaded runner: real races, sound invariants.
#[test]
fn concurrent_clients_hold_no_incompatible_state() {
    seeds("threaded", true, false, THREADED_SEEDS, 150);
}

/// Threaded runner with a 2 s lease and clients that go silent past it with
/// state held: revocation by conflict races the others' OPEN and LOCK.
#[test]
fn clients_that_lapse_mid_run_are_ended_or_kept_whole() {
    seeds("courtesy", true, true, COURTESY_SEEDS, 200);
}

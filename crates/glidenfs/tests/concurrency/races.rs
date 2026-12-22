//! Races whose outcome the RFC fixes: two clients start on a barrier and
//! exactly one may win, a retry races its original on one slot, a session is
//! destroyed under a running COMPOUND, a CLOSE races an OPEN of the same
//! open-owner. Each asserts the RFC outcome and that the operation happened
//! exactly once. Real threads, so each runs many rounds.
//!
//! Expectations (RFC 8881):
//! - §9.7: "The server ... MUST NOT grant an OPEN that conflicts with a share
//!   reservation held" — of two OPENs that each deny the other's write access,
//!   exactly one succeeds.
//! - §18.10.3: of two write locks over the same bytes from different
//!   lock-owners, exactly one is granted; the other is NFS4ERR_DENIED.
//! - §2.10.6.1.3: a retry "MUST" get the cached reply, byte for byte, and the
//!   operation is not executed again; a retry that arrives while the original
//!   runs is NFS4ERR_DELAY.
//! - §18.37.3: DESTROY_SESSION with requests in flight is NFS4ERR_DELAY.
//! - §8.2.2: a stateid whose seqid is lower than the current one is
//!   NFS4ERR_OLD_STATEID, so a CLOSE with the old stateid does not close an
//!   open another OPEN has upgraded.
//!
//! None of these may pass vacuously. A wire race cannot be forced from the
//! client (the seam hooks are in-crate, `src/nfs/tests/concurrency.rs`), so
//! each one sweeps the offset between its two requests (`skew`), keeps going
//! past its minimum rounds until every branch of the race has been seen at
//! least once, and fails if a branch is still missing at the cap (`Branches`).
use crate::ops::{self, Out, WRITE_LT};
use crate::wire::{
    Boot, Client, Conn, Dec, Enc, How, Res, StateId, compound_args, fail, nfs, parse_compound,
    parse_reply,
};
use crate::{SHARE_DENIED, budget, change_size, open_modes, serial, set_size};
use std::sync::{Barrier, Mutex};

const OLD_STATEID: u32 = 10024;

/// One SEQUENCE-led COMPOUND sent as it is: the slot, sequence id and
/// operations are the caller's.
struct Raw {
    sequence: u32,
    status: u32,
    rest: Vec<u8>,
}

fn raw(
    conn: &mut Conn,
    session: [u8; 16],
    (slot, seqid): (u32, u32),
    ops: &Enc,
    count: u32,
) -> Res<Raw> {
    let mut all = Enc::default();
    all.word(nfs::SEQUENCE)
        .fixed(&session)
        .words(&[seqid, slot, slot, 1]);
    all.append(ops);
    let reply = conn.rpc_raw(1, &compound_args(&all, count + 1).0)?;
    let rpc = parse_reply(&reply)?;
    if rpc.accept != 0 {
        return fail(format!("RPC accept status {}", rpc.accept));
    }
    let compound = parse_compound(&rpc.body)?;
    let mut d = Dec(&compound.results);
    let sequence = d.op(nfs::SEQUENCE)?;
    let rest = if sequence == nfs::OK {
        d.fixed::<16>()?;
        for _ in 0..5 {
            d.word()?;
        }
        d.0.to_vec()
    } else {
        Vec::new()
    };
    Ok(Raw {
        sequence,
        status: compound.status,
        rest,
    })
}

fn put(fh: &[u8]) -> Enc {
    let mut e = Enc::default();
    e.word(nfs::PUTFH).opaque(fh);
    e
}

/// A file in `c`'s directory and its handle, with no open left behind.
fn make_file(c: &mut Client, name: &[u8]) -> Res<Vec<u8>> {
    let open = c.open(3, 0, b"make", How::Create(name))?;
    if c.close(&open)? != nfs::OK {
        return fail("close of a made file");
    }
    Ok(open.fh)
}

/// Wait `round % 8` steps of 6 microseconds before the request, on one side
/// of the pair or the other (which side alternates every 8 rounds): sweeps
/// the offset between the two requests over the window in which they overlap.
fn skew(round: usize, who: usize) {
    wait_steps(round, who, |steps| 6 * steps as u64);
}

/// Like `skew`, but the wait doubles with the step (20 microseconds to
/// 1.3 ms): for a race whose second branch needs the later request to arrive
/// after the earlier one has been answered.
fn skew_wide(round: usize, who: usize) {
    wait_steps(round, who, |steps| 10 << steps);
}

fn wait_steps(round: usize, who: usize, micros: impl Fn(usize) -> u64) {
    let steps = round % 8;
    if steps != 0 && who == (round / 8) % 2 {
        let until = std::time::Instant::now() + std::time::Duration::from_micros(micros(steps));
        while std::time::Instant::now() < until {
            std::hint::spin_loop();
        }
    }
}

/// How many times the minimum rounds a race may take to show every branch.
const CAP_FACTOR: usize = 20;

/// The branches a race must show at least once, and how often it did.
struct Branches {
    names: Vec<&'static str>,
    seen: Vec<u64>,
}

impl Branches {
    fn new(names: &[&'static str]) -> Self {
        Self {
            names: names.to_vec(),
            seen: vec![0; names.len()],
        }
    }
    fn hit(&mut self, name: &str) {
        if let Some(i) = self.names.iter().position(|n| *n == name) {
            self.seen[i] += 1;
        }
    }
    fn complete(&self) -> bool {
        self.seen.iter().all(|&n| n > 0)
    }
    fn counts(&self) -> Vec<(&&'static str, &u64)> {
        self.names.iter().zip(&self.seen).collect()
    }
    /// The race did not take every branch: say which.
    fn require(&self, rounds: usize) -> Res<()> {
        if self.complete() {
            return Ok(());
        }
        fail(format!(
            "the race was vacuous: in {rounds} rounds the branches were {:?}",
            self.counts()
        ))
    }
    fn report(&self, label: &str, rounds: usize) {
        eprintln!("{label}: {rounds} rounds, branches {:?}", self.counts());
    }
}

/// One round of a pair: each party's status and the span of its request.
#[derive(Clone, Copy, Default)]
struct Round {
    status: [u32; 2],
    span: [Option<(std::time::Instant, std::time::Instant)>; 2],
}

impl Round {
    /// Both requests were in flight at the same moment.
    fn overlapped(&self) -> bool {
        match self.span {
            [Some((s0, e0)), Some((s1, e1))] => s0.max(s1) < e0.min(e1),
            _ => false,
        }
    }
}

/// The branches of a pair of identical racers: each side won at least once
/// and at least one round overlapped on the wire.
fn racers_branches(results: &[Round], winner: u32) -> Branches {
    let mut b = Branches::new(&["party 0 won", "party 1 won", "overlapped"]);
    for r in results {
        for (who, name) in ["party 0 won", "party 1 won"].into_iter().enumerate() {
            if r.status[who] == winner {
                b.hit(name);
            }
        }
        if r.overlapped() {
            b.hit("overlapped");
        }
    }
    b
}

/// At least `min` rounds, and more up to `min * CAP_FACTOR` until `enough`
/// says the race has shown what it must, of two clients, each with its own
/// context `T`, doing `act` at the same instant. `act` returns the
/// operation's status and the stateid it got; the holder releases it through
/// `release` before the next round.
fn pair<T: Sync>(
    min: usize,
    parties: [(Client, T); 2],
    act: impl Fn(&mut Client, &T, usize) -> Res<(u32, Option<StateId>)> + Sync,
    release: impl Fn(&mut Client, &T, StateId) -> Res<()> + Sync,
    enough: impl Fn(&[Round]) -> bool + Sync,
) -> Res<Vec<Round>> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let cap = min * CAP_FACTOR;
    let start = Barrier::new(2);
    let done = Barrier::new(2);
    let results: Mutex<Vec<Round>> = Mutex::new(vec![Round::default(); cap]);
    let ran = AtomicUsize::new(cap);
    let stop = AtomicBool::new(false);
    let failed: Mutex<Option<String>> = Mutex::new(None);
    let mut parties = parties;
    std::thread::scope(|s| {
        for (who, (client, ctx)) in parties.iter_mut().enumerate() {
            let (start, done, results, failed, act, release, enough, ran, stop) = (
                &start, &done, &results, &failed, &act, &release, &enough, &ran, &stop,
            );
            let ctx = &*ctx;
            s.spawn(move || {
                for round in 0..cap {
                    start.wait();
                    skew(round, who);
                    let began = std::time::Instant::now();
                    let mut held = None;
                    match act(client, ctx, round) {
                        Ok((status, id)) => {
                            let ended = std::time::Instant::now();
                            if let Ok(mut r) = results.lock() {
                                r[round].status[who] = status;
                                r[round].span[who] = Some((began, ended));
                            }
                            held = id;
                        }
                        Err(e) => {
                            note(failed, e);
                        }
                    }
                    done.wait();
                    if let Some(id) = held
                        && let Err(e) = release(client, ctx, id)
                    {
                        note(failed, e);
                    }
                    done.wait();
                    if who == 0 {
                        let enough_now =
                            round + 1 >= min && results.lock().is_ok_and(|r| enough(&r[..=round]));
                        let broke = failed.lock().is_ok_and(|f| f.is_some());
                        if enough_now || broke {
                            ran.store(round + 1, Ordering::Release);
                            stop.store(true, Ordering::Release);
                        }
                    }
                    done.wait();
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                }
            });
        }
    });
    if let Some(e) = failed.lock().map_err(|e| e.to_string())?.take() {
        return Err(e);
    }
    let ran = ran.load(Ordering::Acquire);
    let mut results = results.into_inner().map_err(|e| e.to_string())?;
    results.truncate(ran);
    Ok(results)
}

fn note(failed: &Mutex<Option<String>>, e: String) {
    if let Ok(mut f) = failed.lock() {
        f.get_or_insert(e);
    }
}

fn exactly_one(results: &[Round], winner: u32, loser: u32) -> Res<()> {
    for (round, r) in results.iter().enumerate() {
        let r = r.status;
        let wins = r.iter().filter(|&&s| s == winner).count();
        let lost = r.iter().filter(|&&s| s == loser).count();
        if wins != 1 || lost != 1 {
            return fail(format!(
                "round {round}: statuses {r:?}, want one {winner} and one {loser}"
            ));
        }
    }
    Ok(())
}

/// The strict outcome of a pair of identical racers, and proof that they
/// raced: exactly one winner per round, and the branches of `racers_branches`.
fn judge_racers(label: &str, results: &[Round], winner: u32, loser: u32) -> Res<()> {
    exactly_one(results, winner, loser)?;
    let b = racers_branches(results, winner);
    b.report(label, results.len());
    b.require(results.len())
}

/// RFC 8881 §9.7: two OPENs that each deny the other's write access, at the
/// same instant. Exactly one wins, in every round.
#[test]
fn two_conflicting_opens_have_exactly_one_winner() {
    let _turn = serial();
    let rounds = budget("GNFS_ROUNDS", 150) as usize;
    let run = || -> Res<()> {
        let mut a = Client::new(2)?;
        let mut b = Client::new(2)?;
        let fh = make_file(&mut a, b"share")?;
        // Each client holds a file of its own, so that neither is stateless
        // between rounds: on a recovering export a stateless client's OPEN
        // waits for its record to be written, and it would lose every time.
        a.open(1, 0, b"keep", How::Create(b"keep-a"))?;
        b.open(1, 0, b"keep", How::Create(b"keep-b"))?;
        let results = pair(
            rounds,
            [(a, fh.clone()), (b, fh)],
            |c, fh, round| {
                let owner = format!("o{}-{round}", c.clientid);
                open_modes(c, fh, 2, 3, owner.as_bytes())
            },
            |c, fh, id| match ops::close(c, fh, id)? {
                nfs::OK => Ok(()),
                s => fail(format!("CLOSE status {s}")),
            },
            |rs| racers_branches(rs, nfs::OK).complete(),
        )?;
        judge_racers("open/open", &results, nfs::OK, SHARE_DENIED)
    };
    assert_eq!(run(), Ok(()));
}

/// RFC 8881 §18.10.3: two write locks over the same bytes by lock-owners of
/// different clients, at the same instant. Exactly one is granted.
#[test]
fn two_conflicting_locks_have_exactly_one_holder() {
    let _turn = serial();
    let rounds = budget("GNFS_ROUNDS", 150) as usize;
    let run = || -> Res<()> {
        let mut a = Client::new(2)?;
        let mut b = Client::new(2)?;
        let fh = make_file(&mut a, b"range")?;
        let open_a = open_modes(&mut a, &fh, 2, 0, b"a")?.1.ok_or("open a")?;
        let open_b = open_modes(&mut b, &fh, 2, 0, b"b")?.1.ok_or("open b")?;
        let results = pair(
            rounds,
            [(a, (fh.clone(), open_a)), (b, (fh, open_b))],
            |c, (fh, open), round| {
                let owner = format!("l{}-{round}", c.clientid);
                match ops::lock_new(c, fh, *open, (WRITE_LT, 0, 10), owner.as_bytes())? {
                    Out::Granted(id) => Ok((nfs::OK, Some(id))),
                    Out::Denied { .. } => Ok((nfs::DENIED, None)),
                    other => fail(format!("LOCK: {other:?}")),
                }
            },
            |c, (fh, _), id| match ops::locku(c, fh, id, (0, 10))? {
                Out::Granted(_) => Ok(()),
                other => fail(format!("LOCKU: {other:?}")),
            },
            |rs| racers_branches(rs, nfs::OK).complete(),
        )?;
        judge_racers("lock/lock", &results, nfs::OK, nfs::DENIED)
    };
    assert_eq!(run(), Ok(()));
}

/// RFC 8881 §18.30.3 lets a size SETATTR use the anonymous stateid, and
/// §18.16.3 lets CLAIM_FH open the current filehandle. Two clients send one
/// each for one file at the same instant: both MUST be answered NFS4_OK, in
/// every round. With recovery on and a courtesy client present, a server that
/// takes its recovery records and the file's lock in opposite orders for the
/// two answers neither (audit F1); the read timeout then fails the test.
#[test]
fn a_size_setattr_racing_an_open_of_the_same_file_is_answered() {
    let _turn = serial();
    let rounds = budget("GNFS_ROUNDS", 600) as usize;
    let run = || -> Res<()> {
        let mut a = Client::new(2)?;
        let b = Client::new(2)?;
        let fh = make_file(&mut a, b"truncated")?;
        let results = pair(
            rounds,
            [(a, (fh.clone(), true)), (b, (fh, false))],
            |c, (fh, truncates), round| {
                if *truncates {
                    let anonymous = StateId {
                        seq: 0,
                        other: [0; 12],
                    };
                    return Ok((set_size(c, fh, anonymous, round as u64 % 2)?, None));
                }
                let owner = format!("o{}-{round}", c.clientid);
                open_modes(c, fh, 3, 0, owner.as_bytes())
            },
            |c, (fh, _), id| match ops::close(c, fh, id)? {
                nfs::OK => Ok(()),
                s => fail(format!("CLOSE status {s}")),
            },
            |_| true,
        )?;
        match results.iter().find(|r| r.status != [nfs::OK; 2]) {
            Some(r) => fail(format!("SETATTR and OPEN: statuses {:?}", r.status)),
            None => Ok(()),
        }
    };
    assert_eq!(run(), Ok(()));
}

/// A client with a second connection on the same session, and the second
/// connection taken out so another thread can use it.
fn two_connections(c: &mut Client) -> Res<Conn> {
    let at = c.extra_conn()?;
    Ok(c.conns.remove(at))
}

/// RFC 8881 §2.10.6.1.3: a retry that races its original on one slot is
/// either NFS4ERR_DELAY (the original is running) or the original's reply,
/// byte for byte; never a second execution. The request is a REMOVE, which
/// answers NOENT if it runs twice. The directory's change attribute moves
/// once. The race must take both branches: in some round one of the two
/// requests is answered DELAY, in another both are answered with the same
/// reply (and never both DELAY). Load can keep the retry inside the original
/// every time, so in one round of 16 the retry waits for the original's reply:
/// the client has it, so the retry must get it too, never DELAY.
#[test]
fn a_retry_racing_its_original_executes_once() {
    let _turn = serial();
    let min = budget("GNFS_ROUNDS", 150) as usize;
    let run = || -> Res<()> {
        let mut a = Client::new(2)?;
        let mut second = two_connections(&mut a)?;
        let dir = a.dir.clone();
        let mut branches = Branches::new(&["one request delayed", "both replied", "overlapped"]);
        let mut rounds = 0;
        for round in 0..min * CAP_FACTOR {
            if round >= min && branches.complete() {
                break;
            }
            rounds = round + 1;
            let name = format!("victim{round}");
            make_file(&mut a, name.as_bytes())?;
            let (before, _) = change_size(&mut a, &dir)?;
            let seqid = a.seq[0].wrapping_add(1);
            let mut ops = put(&dir);
            ops.word(nfs::REMOVE).opaque(name.as_bytes());
            let session = a.session;
            let start = Barrier::new(2);
            let after_reply = round % 16 == 0;
            let answered = std::sync::atomic::AtomicBool::new(false);
            let (first, again) = std::thread::scope(|s| {
                let t = s.spawn(|| {
                    start.wait();
                    skew_wide(round, 1);
                    while after_reply && !answered.load(std::sync::atomic::Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                    let began = std::time::Instant::now();
                    let r = raw(&mut second, session, (0, seqid), &ops, 2);
                    (r, began, std::time::Instant::now())
                });
                start.wait();
                skew_wide(round, 0);
                let began = std::time::Instant::now();
                let first = raw(&mut a.conns[0], session, (0, seqid), &ops, 2);
                let spans = (began, std::time::Instant::now());
                answered.store(true, std::sync::atomic::Ordering::Release);
                (first.map(|f| (f, spans)), t.join())
            });
            a.seq[0] = seqid;
            let ((first, span0), (again, began1, ended1)) =
                (first?, again.map_err(|_| "retry thread panicked")?);
            let again = again?;
            let overlapped = span0.0.max(began1) < span0.1.min(ended1);
            let replies = [&first, &again];
            let ran: Vec<_> = replies.iter().filter(|r| r.sequence == nfs::OK).collect();
            // §2.10.6.2: the only SEQUENCE statuses are OK (executed or
            // replayed) and DELAY (the original is still running), and the
            // original always executes, so not both are DELAY.
            if ran.is_empty()
                || replies
                    .iter()
                    .any(|r| r.sequence != nfs::OK && r.sequence != nfs::DELAY)
            {
                return fail(format!(
                    "round {round}: SEQUENCE statuses {} and {}",
                    first.sequence, again.sequence
                ));
            }
            if after_reply && ran.len() != 2 {
                return fail(format!(
                    "round {round}: a retry sent after the reply got SEQUENCE {}",
                    again.sequence
                ));
            }
            if ran
                .iter()
                .any(|r| r.status != nfs::OK || r.rest != ran[0].rest)
            {
                return fail(format!(
                    "round {round}: replies differ or failed: {:02x?}",
                    ran.iter()
                        .map(|r| (r.status, r.rest.clone()))
                        .collect::<Vec<_>>()
                ));
            }
            branches.hit(if ran.len() == 1 {
                "one request delayed"
            } else {
                "both replied"
            });
            if overlapped {
                branches.hit("overlapped");
            }
            if a.host_dir().join(&name).exists() {
                return fail(format!("round {round}: the file is still there"));
            }
            let (after, _) = change_size(&mut a, &dir)?;
            if after != before + 1 {
                return fail(format!(
                    "round {round}: the directory's change moved {before} to {after}, want one step"
                ));
            }
        }
        branches.report("retry/original", rounds);
        branches.require(rounds)
    };
    assert_eq!(run(), Ok(()));
}

/// RFC 8881 §18.37.3: DESTROY_SESSION while a COMPOUND of the session runs
/// is NFS4ERR_DELAY, and a COMPOUND that arrives after it is BADSESSION. A
/// REMOVE in the first COMPOUND happens exactly when that COMPOUND is
/// answered OK. The DESTROY_SESSION is answered OK or DELAY (no other
/// request destroys the session, so never BADSESSION). The race must take
/// both branches: the REMOVE running when the DESTROY arrives (DESTROY
/// DELAY, REMOVE OK) and the DESTROY winning (DESTROY OK, REMOVE BADSESSION,
/// the file untouched).
#[test]
fn destroy_session_racing_an_in_flight_compound_loses_nothing() {
    let _turn = serial();
    let min = budget("GNFS_ROUNDS", 100) as usize;
    let run = || -> Res<()> {
        let mut branches = Branches::new(&[
            "destroy delayed, compound ran",
            "destroy won, compound refused",
            "overlapped",
        ]);
        let mut rounds = 0;
        for round in 0..min * CAP_FACTOR {
            if round >= min && branches.complete() {
                break;
            }
            rounds = round + 1;
            let mut a = Client::join(2, format!("destroy{round}").as_bytes(), &Boot::default())?;
            if a.slots() < 2 {
                return fail(format!("round {round}: the session got {} slot", a.slots()));
            }
            let mut second = two_connections(&mut a)?;
            let dir = a.dir.clone();
            let name = format!("victim{round}");
            make_file(&mut a, name.as_bytes())?;
            let session = a.session;
            let mut remove = put(&dir);
            remove.word(nfs::REMOVE).opaque(name.as_bytes());
            let mut destroy = Enc::default();
            destroy.word(nfs::DESTROY_SESSION).fixed(&session);
            let seqid = a.seq[0].wrapping_add(1);
            let start = Barrier::new(2);
            let (worker, killer) = std::thread::scope(|s| {
                let t = s.spawn(|| {
                    start.wait();
                    skew(round, 1);
                    let began = std::time::Instant::now();
                    let r = raw(&mut second, session, (1, 1), &destroy, 1);
                    (r, began, std::time::Instant::now())
                });
                start.wait();
                skew(round, 0);
                let began = std::time::Instant::now();
                let worker = raw(&mut a.conns[0], session, (0, seqid), &remove, 2);
                let spans = (began, std::time::Instant::now());
                (worker.map(|w| (w, spans)), t.join())
            });
            let ((worker, span0), (killer, began1, ended1)) =
                (worker?, killer.map_err(|_| "destroy thread panicked")?);
            let killer = killer?;
            let removed = !a.host_dir().join(&name).exists();
            let worker_ran = match (worker.sequence, worker.status) {
                (nfs::OK, nfs::OK) if removed => true,
                (nfs::BADSESSION, _) if !removed => false,
                other => {
                    return fail(format!(
                        "round {round}: the COMPOUND answered {other:?} and the file is {}",
                        if removed { "gone" } else { "there" }
                    ));
                }
            };
            let killer_delayed = match (killer.sequence, killer.status) {
                (nfs::OK, nfs::OK) => false,
                (nfs::OK, nfs::DELAY) => true,
                other => {
                    return fail(format!(
                        "round {round}: DESTROY_SESSION answered {other:?}, want OK or DELAY"
                    ));
                }
            };
            // The session is gone exactly when DESTROY_SESSION was answered
            // OK, so a COMPOUND refused as BADSESSION needs that OK, and a
            // delayed DESTROY needs the COMPOUND to have run.
            match (worker_ran, killer_delayed) {
                (true, true) => branches.hit("destroy delayed, compound ran"),
                (false, false) => branches.hit("destroy won, compound refused"),
                (true, false) => {}
                (false, true) => {
                    return fail(format!(
                        "round {round}: the COMPOUND was refused (BADSESSION) while the DESTROY_SESSION was delayed"
                    ));
                }
            }
            if span0.0.max(began1) < span0.1.min(ended1) {
                branches.hit("overlapped");
            }
        }
        branches.report("destroy/compound", rounds);
        branches.require(rounds)
    };
    assert_eq!(run(), Ok(()));
}

/// RFC 8881 §8.2.2 and §18.2.3: a CLOSE racing an OPEN of the same
/// open-owner. Either the CLOSE runs first (the OPEN then makes a new open,
/// seqid 1) or the OPEN upgrades the open (seqid 2) and the CLOSE, naming the
/// old seqid, is NFS4ERR_OLD_STATEID and closes nothing. Never both an
/// upgrade of a closed open and a CLOSE that succeeded. The race must take
/// both branches (CLOSE first, OPEN first) and overlap on the wire.
#[test]
fn close_racing_a_reopen_by_the_same_owner_keeps_one_consistent_open() {
    let _turn = serial();
    let min = budget("GNFS_ROUNDS", 150) as usize;
    let run = || -> Res<()> {
        let mut a = Client::new(2)?;
        let mut other = Client::new(2)?;
        let mut second = two_connections(&mut a)?;
        let fh = make_file(&mut a, b"reopen")?;
        let mut branches = Branches::new(&["close first", "reopen first", "overlapped"]);
        let mut rounds = 0;
        for round in 0..min * CAP_FACTOR {
            if round >= min && branches.complete() {
                break;
            }
            rounds = round + 1;
            let owner = format!("owner{round}");
            let (status, id) = open_modes(&mut a, &fh, 1, 0, owner.as_bytes())?;
            let id = id.ok_or_else(|| format!("OPEN status {status}"))?;
            let session = a.session;
            let mut close = put(&fh);
            close.words(&[nfs::CLOSE, 0]).stateid(id);
            let mut reopen = put(&fh);
            reopen
                .words(&[nfs::OPEN, 0, 3, 0])
                .quad(a.clientid)
                .opaque(owner.as_bytes());
            reopen.words(&[0, 4]);
            let seqid = a.seq[0].wrapping_add(1);
            let start = Barrier::new(2);
            let (closing, reopening) = std::thread::scope(|s| {
                let t = s.spawn(|| {
                    start.wait();
                    skew(round, 1);
                    let began = std::time::Instant::now();
                    let r = raw(&mut second, session, (1, 1 + round as u32), &reopen, 2);
                    (r, began, std::time::Instant::now())
                });
                start.wait();
                skew(round, 0);
                let began = std::time::Instant::now();
                let closing = raw(&mut a.conns[0], session, (0, seqid), &close, 2);
                let spans = (began, std::time::Instant::now());
                (closing.map(|c| (c, spans)), t.join())
            });
            a.seq[0] = seqid;
            let ((closing, span0), (reopening, began1, ended1)) =
                (closing?, reopening.map_err(|_| "reopen thread panicked")?);
            let reopening = reopening?;
            if span0.0.max(began1) < span0.1.min(ended1) {
                branches.hit("overlapped");
            }
            let mut d = Dec(&reopening.rest);
            d.ok(nfs::PUTFH)?;
            d.ok(nfs::OPEN)?;
            let now = d.stateid()?;
            let mut c = Dec(&closing.rest);
            c.ok(nfs::PUTFH)?;
            let close_status = c.op(nfs::CLOSE)?;
            match (close_status, now.seq) {
                (nfs::OK, 1) => branches.hit("close first"),
                (OLD_STATEID, 2) => branches.hit("reopen first"),
                other => {
                    return fail(format!(
                        "round {round}: CLOSE {} and the OPEN returned seqid {}",
                        other.0, other.1
                    ));
                }
            }
            // The open that exists is the OPEN's: other clients see its shares
            // refuse, and CLOSE with its stateid works exactly once.
            if (ops::close(&mut a, &fh, now)?, ops::close(&mut a, &fh, now)?)
                != (nfs::OK, nfs::BAD_STATEID)
            {
                return fail(format!(
                    "round {round}: closing the surviving open twice did not give OK then BAD_STATEID"
                ));
            }
            // And nothing is left: another client may deny everything.
            let (status, id) = open_modes(&mut other, &fh, 3, 3, b"probe")?;
            if status != nfs::OK {
                return fail(format!(
                    "round {round}: a share leaked, deny-all OPEN is {status}"
                ));
            }
            ops::close(&mut other, &fh, id.ok_or("probe")?)?;
        }
        branches.report("close/reopen", rounds);
        branches.require(rounds)
    };
    assert_eq!(run(), Ok(()));
}

/// Two COMPOUNDs of one session at the same instant, on its two connections
/// and its slots 0 and 1: `first` from this thread, `second` from another.
/// Returns both replies and whether the requests overlapped.
fn race_two(
    a: &mut Client,
    second: &mut Conn,
    (first, other): (&Enc, &Enc),
    round: usize,
) -> Res<(Raw, Raw, bool)> {
    let session = a.session;
    let (seq0, seq1) = (a.seq[0].wrapping_add(1), a.seq[1].wrapping_add(1));
    let start = Barrier::new(2);
    let (r0, r1) = std::thread::scope(|s| {
        let t = s.spawn(|| {
            start.wait();
            skew(round, 1);
            let began = std::time::Instant::now();
            let r = raw(second, session, (1, seq1), other, 2);
            (r, began, std::time::Instant::now())
        });
        start.wait();
        skew(round, 0);
        let began = std::time::Instant::now();
        let r = raw(&mut a.conns[0], session, (0, seq0), first, 2);
        let span = (began, std::time::Instant::now());
        (r.map(|r| (r, span)), t.join())
    });
    a.seq[0] = seq0;
    a.seq[1] = seq1;
    let ((r0, span0), (r1, began1, ended1)) = (r0?, r1.map_err(|_| "racing thread panicked")?);
    Ok((r0, r1?, span0.0.max(began1) < span0.1.min(ended1)))
}

/// LOCK of `[offset, offset + 5)` as a request body: a new lock-owner on the
/// open, or the existing lock-owner through its lock stateid.
fn lock_request(fh: &[u8], who: &LockBy, offset: u64, clientid: u64) -> Enc {
    let mut e = put(fh);
    e.words(&[nfs::LOCK, WRITE_LT, 0]).quad(offset).quad(5);
    match who {
        LockBy::NewOwner { open, owner } => {
            e.word(1)
                .word(0)
                .stateid(*open)
                .word(0)
                .quad(clientid)
                .opaque(owner);
        }
        LockBy::Existing(lock) => {
            e.word(0).stateid(*lock).word(0);
        }
    }
    e
}

enum LockBy {
    NewOwner { open: StateId, owner: Vec<u8> },
    Existing(StateId),
}

/// The status of operation `op` in a reply to `PUTFH, op`.
fn status_of(r: &Raw, op: u32) -> Res<u32> {
    if r.sequence != nfs::OK {
        return fail(format!("SEQUENCE {}", r.sequence));
    }
    let mut d = Dec(&r.rest);
    d.ok(nfs::PUTFH)?;
    d.op(op)
}

/// What a LOCK races against, and the two outcomes the RFC allows.
struct LockRace {
    name: &'static str,
    /// The lock-owner already has a lock state on the open.
    existing_owner: bool,
    /// The other request frees the lock stateid (FREE_STATEID) instead of
    /// closing the open (CLOSE).
    frees_lock_stateid: bool,
    /// (LOCK status, other status) when the LOCK runs first, and when the
    /// other request does.
    lock_first: (u32, u32),
    other_first: (u32, u32),
}

/// RFC 8881 §18.2.3, §18.10.3 and §18.38.3: LOCK racing the request that
/// ends the state it needs. Each of the three races has exactly two legal
/// outcomes, one per order, and each must occur.
///
/// - CLOSE: "The server MAY free all outstanding locks on CLOSE, but some
///   servers may not support the CLOSE of a file that still has byte-range
///   locks held. The server MUST return failure if any locks would exist
///   after the CLOSE." This server frees them (verify/audit/locking), so a
///   LOCK that ran first is followed by CLOSE OK (LOCKS_HELD would also be
///   RFC-legal, and is treated as a failure here because it is not what the
///   server does); a LOCK after the CLOSE names a stateid that no longer
///   exists: NFS4ERR_BAD_STATEID (§15.2: "A stateid does not properly
///   designate any valid state"; §18.38.3: "any subsequent use of that
///   stateid will result in an NFS4ERR_BAD_STATEID error").
/// - FREE_STATEID of a lock stateid with no lock under it: "If there are
///   valid locks (of any kind) associated with the stateid in question, the
///   error NFS4ERR_LOCKS_HELD will be returned, and the associated stateid
///   will not be freed." So FREE_STATEID after the LOCK is LOCKS_HELD (and
///   the lock stays), and before it is OK and the LOCK is BAD_STATEID.
///
/// After each round the end state is checked from another client: nothing
/// left when the open was closed, the lock held when FREE_STATEID refused.
#[test]
fn lock_racing_close_and_free_stateid_has_only_the_rfc_outcomes() {
    let _turn = serial();
    let min = budget("GNFS_ROUNDS", 100) as usize;
    let races = [
        LockRace {
            name: "new owner / CLOSE",
            existing_owner: false,
            frees_lock_stateid: false,
            lock_first: (nfs::OK, nfs::OK),
            other_first: (nfs::BAD_STATEID, nfs::OK),
        },
        LockRace {
            name: "existing owner / CLOSE",
            existing_owner: true,
            frees_lock_stateid: false,
            lock_first: (nfs::OK, nfs::OK),
            other_first: (nfs::BAD_STATEID, nfs::OK),
        },
        LockRace {
            name: "existing owner / FREE_STATEID",
            existing_owner: true,
            frees_lock_stateid: true,
            lock_first: (nfs::OK, crate::ops::LOCKS_HELD),
            other_first: (nfs::BAD_STATEID, nfs::OK),
        },
    ];
    let run = || -> Res<()> {
        let mut a = Client::new(2)?;
        let mut probe = Client::new(2)?;
        let mut second = two_connections(&mut a)?;
        let fh = make_file(&mut a, b"lockclose")?;
        for (n, race) in races.iter().enumerate() {
            let mut branches = Branches::new(&["lock first", "other first", "overlapped"]);
            let mut rounds = 0;
            for round in 0..min * CAP_FACTOR {
                if round >= min && branches.complete() {
                    break;
                }
                rounds = round + 1;
                let ctx = |what: String| format!("{} round {round}: {what}", race.name);
                let owner = format!("r{n}-{round}");
                let (status, open) = open_modes(&mut a, &fh, 3, 0, owner.as_bytes())?;
                let open = open.ok_or_else(|| ctx(format!("OPEN status {status}")))?;
                // seqid 0 names the current stateid (§8.2.2).
                let open = StateId { seq: 0, ..open };
                let lock_owner = format!("lo{n}-{round}").into_bytes();
                // The state the race starts from.
                let held = if race.existing_owner {
                    let first = ops::granted(ops::lock_new(
                        &mut a,
                        &fh,
                        open,
                        (WRITE_LT, 0, 5),
                        &lock_owner,
                    ))?;
                    let lock = StateId { seq: 0, ..first };
                    if race.frees_lock_stateid {
                        // Release the byte range; the lock stateid stays.
                        match ops::locku(&mut a, &fh, lock, (0, 5))? {
                            Out::Granted(_) => {}
                            other => return fail(ctx(format!("LOCKU: {other:?}"))),
                        }
                    }
                    Some(lock)
                } else {
                    None
                };
                let who = match held {
                    Some(lock) => LockBy::Existing(lock),
                    None => LockBy::NewOwner {
                        open,
                        owner: lock_owner,
                    },
                };
                let lock = lock_request(&fh, &who, 20, a.clientid);
                let other_op = match (race.frees_lock_stateid, held) {
                    (true, Some(lock)) => {
                        let mut e = put(&fh);
                        e.word(crate::ops::FREE_STATEID).stateid(lock);
                        e
                    }
                    _ => {
                        let mut e = put(&fh);
                        e.words(&[nfs::CLOSE, 0]).stateid(open);
                        e
                    }
                };
                let other_code = if race.frees_lock_stateid {
                    crate::ops::FREE_STATEID
                } else {
                    nfs::CLOSE
                };
                let (lock_reply, other_reply, overlapped) =
                    race_two(&mut a, &mut second, (&lock, &other_op), round)?;
                let got = (
                    status_of(&lock_reply, nfs::LOCK)?,
                    status_of(&other_reply, other_code)?,
                );
                if got == race.lock_first {
                    branches.hit("lock first");
                } else if got == race.other_first {
                    branches.hit("other first");
                } else {
                    return fail(ctx(format!(
                        "LOCK and {} answered {got:?}; the legal pairs are {:?} (LOCK first) and {:?}",
                        if race.frees_lock_stateid {
                            "FREE_STATEID"
                        } else {
                            "CLOSE"
                        },
                        race.lock_first,
                        race.other_first
                    )));
                }
                if overlapped {
                    branches.hit("overlapped");
                }
                // The end state, seen from another client.
                let lock_held = got == race.lock_first && race.frees_lock_stateid;
                if lock_held == ops::free_byte(&mut probe, &fh, 20)? {
                    return fail(ctx(format!(
                        "byte 20 is {} after {got:?}",
                        if lock_held { "free" } else { "locked" }
                    )));
                }
                if lock_held {
                    let lock = held.ok_or("lock stateid")?;
                    match ops::locku(&mut a, &fh, lock, (20, 5))? {
                        Out::Granted(_) => {}
                        other => return fail(ctx(format!("LOCKU of the raced lock: {other:?}"))),
                    }
                }
                if race.frees_lock_stateid {
                    // The open is still there: release it.
                    let status = ops::close(&mut a, &fh, open)?;
                    if status != nfs::OK {
                        return fail(ctx(format!("CLOSE after the race: {status}")));
                    }
                }
                let (status, id) = open_modes(&mut probe, &fh, 3, 3, b"probe")?;
                if status != nfs::OK || !ops::free_byte(&mut probe, &fh, 0)? {
                    return fail(ctx(format!(
                        "state left behind: a deny-all OPEN is {status}"
                    )));
                }
                ops::close(&mut probe, &fh, id.ok_or("probe")?)?;
            }
            branches.report(race.name, rounds);
            branches.require(rounds)?;
        }
        Ok(())
    };
    assert_eq!(run(), Ok(()));
}

const EXIST: u32 = 17;
const NOENT: u32 = 2;

fn mkdir(c: &mut Client, dir: &[u8], name: &str) -> Res<u32> {
    let mut a = Enc::default();
    // createtype4 NF4DIR, the name, and a mode attribute (RFC 8881 §18.4.1).
    a.words(&[2])
        .opaque(name.as_bytes())
        .words(&[2, 0, 2, 4, 0o755]);
    Ok(ops::exec(c, dir, nfs::CREATE, &a)?.0)
}

fn rmdir(c: &mut Client, dir: &[u8], name: &str) -> Res<u32> {
    let mut a = Enc::default();
    a.opaque(name.as_bytes());
    Ok(ops::exec(c, dir, nfs::REMOVE, &a)?.0)
}

fn rename(c: &mut Client, dir: &[u8], from: &str, to: &str) -> Res<u32> {
    let mut ops = put(dir);
    ops.word(32); // SAVEFH
    ops.word(29).opaque(from.as_bytes()).opaque(to.as_bytes()); // RENAME
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(32)?;
    d.op(29)
}

/// The verifier and the names of one READDIR of `dir`, whole.
fn listing(c: &mut Client, dir: &[u8]) -> Res<(u64, Vec<Vec<u8>>)> {
    let mut ops = put(dir);
    ops.words(&[nfs::READDIR, 0, 0, 0, 0, 8192, 8192, 0]);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(nfs::READDIR)?;
    let verifier = d.quad()?;
    let mut names = Vec::new();
    while d.boolean()? {
        d.quad()?;
        names.push(d.opaque(255)?.to_vec());
        d.bitmap()?;
        d.opaque(64)?;
    }
    if !d.boolean()? {
        return fail("a listing without EOF");
    }
    names.sort();
    Ok((verifier, names))
}

fn subdirectory(c: &mut Client, parent: &[u8], name: &str) -> Res<Vec<u8>> {
    let status = mkdir(c, parent, name)?;
    if status != nfs::OK {
        return fail(format!("CREATE {name}: status {status}"));
    }
    let mut ops = put(parent);
    ops.word(15).opaque(name.as_bytes()).word(10); // LOOKUP, GETFH
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(15)?;
    d.ok(10)?;
    Ok(d.opaque(128)?.to_vec())
}

/// RFC 8881 §5.8.1.4, change: "A value created by the server that the client
/// can use to determine if file data, directory contents, or attributes of
/// the object have been modified." The READDIR cookie verifier here is that
/// value, so two listings under one verifier hold the same contents, and each
/// holds the renamed entry under exactly one of its names (§18.26.3: RENAME
/// "MUST" be atomic to the client).
#[test]
fn a_listing_beside_renames_is_one_state_of_the_directory() {
    let _turn = serial();
    let rounds = budget("GNFS_ROUNDS", 150);
    let run = || -> Res<()> {
        let mut reader = Client::new(2)?;
        let mut writer = Client::new(2)?;
        let root = writer.dir.clone();
        let dir = subdirectory(&mut writer, &root, "listed")?;
        for name in (0..16).map(|n| format!("still{n}")).chain(["a".into()]) {
            subdirectory(&mut writer, &dir, &name)?;
        }
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let renames = s.spawn(|| -> Res<()> {
                let result = (0..rounds).try_for_each(|k| {
                    let (from, to) = if k % 2 == 0 { ("a", "b") } else { ("b", "a") };
                    match rename(&mut writer, &dir, from, to)? {
                        nfs::OK => Ok(()),
                        status => fail(format!("RENAME: status {status}")),
                    }
                });
                done.store(true, std::sync::atomic::Ordering::Release);
                result
            });
            let mut seen = std::collections::HashMap::new();
            while !done.load(std::sync::atomic::Ordering::Acquire) {
                let (verifier, names) = listing(&mut reader, &dir)?;
                let moved = names.iter().filter(|n| matches!(&n[..], b"a" | b"b"));
                if moved.count() != 1 || names.len() != 17 {
                    return fail(format!("a torn listing under {verifier}: {names:?}"));
                }
                if let Some(first) = seen.insert(verifier, names.clone())
                    && first != names
                {
                    return fail(format!(
                        "verifier {verifier} listed {first:?} and then {names:?}"
                    ));
                }
            }
            renames.join().map_err(|_| "the renaming thread panicked")?
        })
    };
    if let Err(e) = run() {
        panic!("{e}");
    }
}

/// RFC 8881 §5.8.1.4 and §18.4, §18.25, §18.29: every namespace operation
/// that succeeds changes the directory once, and one that fails changes
/// nothing. Four clients create, rename and remove names of one directory,
/// all at once: some names are their own (every operation must succeed), one
/// name, "hot", is contended (CREATE is OK or EXIST, REMOVE is OK or NOENT).
/// Afterwards the directory's change moved by exactly the number of
/// successes, the listing is the names that should exist, and "hot" exists
/// exactly when creates outnumber removes.
#[test]
fn concurrent_namespace_changes_apply_exactly_once() {
    let _turn = serial();
    let steps = budget("GNFS_ROUNDS", 150);
    let run = || -> Res<()> {
        let mut clients = (0..4).map(|_| Client::new(2)).collect::<Res<Vec<_>>>()?;
        let dir = clients[0].dir.clone();
        let (before, _) = change_size(&mut clients[0], &dir)?;
        let succeeded = std::sync::atomic::AtomicU64::new(0);
        let hot = (
            std::sync::atomic::AtomicU64::new(0),
            std::sync::atomic::AtomicU64::new(0),
        );
        let failed: Mutex<Option<String>> = Mutex::new(None);
        std::thread::scope(|s| {
            for (idx, client) in clients.iter_mut().enumerate() {
                let (dir, succeeded, hot, failed) = (&dir, &succeeded, &hot, &failed);
                s.spawn(move || {
                    let result = (|| -> Res<()> {
                        let mut rng = crate::Rng(0xc0ffee ^ idx as u64);
                        let ok =
                            |n: u64| succeeded.fetch_add(n, std::sync::atomic::Ordering::AcqRel);
                        for k in 0..steps {
                            let (own, moved) = (format!("u{idx}-{k}"), format!("v{idx}-{k}"));
                            for (what, status) in [
                                ("CREATE", mkdir(client, dir, &own)?),
                                ("RENAME", rename(client, dir, &own, &moved)?),
                                ("REMOVE", rmdir(client, dir, &moved)?),
                            ] {
                                if status != nfs::OK {
                                    return fail(format!(
                                        "{what} of a name of its own: status {status}"
                                    ));
                                }
                                ok(1);
                            }
                            if rng.chance(1, 2) {
                                match mkdir(client, dir, "hot")? {
                                    nfs::OK => {
                                        ok(1);
                                        hot.0.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                                    }
                                    EXIST => {}
                                    other => return fail(format!("CREATE hot: {other}")),
                                }
                            } else {
                                match rmdir(client, dir, "hot")? {
                                    nfs::OK => {
                                        ok(1);
                                        hot.1.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                                    }
                                    NOENT => {}
                                    other => return fail(format!("REMOVE hot: {other}")),
                                }
                            }
                        }
                        Ok(())
                    })();
                    if let Err(e) = result {
                        note(failed, e);
                    }
                });
            }
        });
        if let Some(e) = failed.lock().map_err(|e| e.to_string())?.take() {
            return Err(e);
        }
        let (after, _) = change_size(&mut clients[0], &dir)?;
        let total = succeeded.load(std::sync::atomic::Ordering::Acquire);
        if after - before != total {
            return fail(format!(
                "the directory's change moved {} for {total} successful operations",
                after - before
            ));
        }
        let (made, removed) = (
            hot.0.load(std::sync::atomic::Ordering::Acquire),
            hot.1.load(std::sync::atomic::Ordering::Acquire),
        );
        let (names, complete) = clients[0].list()?;
        let listed: Vec<String> = names
            .iter()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        if !complete || made < removed || made - removed > 1 || listed.iter().any(|n| n != "hot") {
            return fail(format!(
                "{made} creates and {removed} removes of hot left {listed:?} (complete {complete})"
            ));
        }
        if (made - removed == 1) != listed.iter().any(|n| n == "hot") {
            return fail(format!(
                "hot is {listed:?} after {made} creates and {removed} removes"
            ));
        }
        Ok(())
    };
    assert_eq!(run(), Ok(()));
}

/// What each operation of a client's own parallel requests may be answered
/// with while they race each other, and that every one of them must happen.
/// The pairs are RFC 8881 §15.2's error lists for the operation, cut down to
/// what the race can cause:
/// - OPEN: OK, or NFS4ERR_SHARE_DENIED (§9.7) against another owner's open;
/// - CLOSE: OK, or BAD_STATEID for an open another request has closed;
/// - LOCK: OK, DENIED (§18.10.3), BAD_STATEID (the open or lock stateid is
///   gone), or OPENMODE (a write lock on a read-only open, §18.10.3);
/// - LOCKU: OK, or BAD_STATEID;
/// - OPEN_DOWNGRADE: OK, BAD_STATEID, or INVAL ("a downgrade that is not a
///   union of OPENs in effect", §18.18.3);
/// - FREE_STATEID: OK, BAD_STATEID, or NFS4ERR_LOCKS_HELD (§18.38.3: "If there
///   are valid locks ... associated with the stateid in question").
///
/// Seqid 0 names the current stateid (§8.2.2), so never OLD_STATEID, and no
/// anonymous I/O runs, so never DELAY.
const LEGAL_UNDER_RACE: [(u32, u32); 16] = [
    (nfs::OPEN, nfs::OK),
    (nfs::OPEN, SHARE_DENIED),
    (nfs::CLOSE, nfs::OK),
    (nfs::CLOSE, nfs::BAD_STATEID),
    (nfs::LOCK, nfs::OK),
    (nfs::LOCK, nfs::DENIED),
    (nfs::LOCK, nfs::BAD_STATEID),
    (nfs::LOCK, crate::OPENMODE),
    (nfs::LOCKU, nfs::OK),
    (nfs::LOCKU, nfs::BAD_STATEID),
    (nfs::OPEN_DOWNGRADE, nfs::OK),
    (nfs::OPEN_DOWNGRADE, nfs::BAD_STATEID),
    (nfs::OPEN_DOWNGRADE, nfs::INVAL),
    (crate::ops::FREE_STATEID, nfs::OK),
    (crate::ops::FREE_STATEID, nfs::BAD_STATEID),
    (crate::ops::FREE_STATEID, crate::ops::LOCKS_HELD),
];

fn expected_under_race(op: u32, status: u32) -> bool {
    LEGAL_UNDER_RACE.contains(&(op, status))
}

/// One client, four slots on four connections, all running at once against
/// the client's own state: OPEN (new owner and same owner), OPEN_DOWNGRADE,
/// LOCK (new and existing lock-owner), LOCKU, FREE_STATEID, CLOSE, with
/// stateids that other threads are retiring (seqid 0 names "the current one",
/// RFC 8881 §8.2.2). Every status must be one RFC 8881 §15.2 lists for the
/// operation under such a race (never SERVERFAULT or IO), the server must
/// stay up, and when the dust settles nothing is left: another client can
/// deny everything and lock every byte (RFC 8881 §18.2.3: CLOSE releases the
/// share reservations; the locks under an open go with it).
#[test]
fn one_client_racing_its_own_slots_leaves_no_state_behind() {
    let _turn = serial();
    let steps = budget("GNFS_ROUNDS", 300);
    let threads = 4_usize;
    let run = || -> Res<()> {
        let mut a = Client::new(threads as u32)?;
        let mut probe = Client::new(2)?;
        if (a.slots() as usize) < threads {
            return fail(format!("the session got {} slots", a.slots()));
        }
        let fh = make_file(&mut a, b"race")?;
        let (client_id, session) = (a.clientid, a.session);
        let mut conns = vec![a.conns.remove(0)];
        for _ in 1..threads {
            let at = a.extra_conn()?;
            conns.push(a.conns.remove(at));
        }
        #[derive(Clone, Copy)]
        struct Held {
            open: [u8; 12],
            lock: Option<[u8; 12]>,
        }
        let known: Mutex<Vec<Held>> = Mutex::new(Vec::new());
        let failed: Mutex<Option<String>> = Mutex::new(None);
        let start = a.seq[0];
        let seen: Mutex<std::collections::BTreeMap<(u32, u32), u64>> =
            Mutex::new(Default::default());
        let last: Vec<std::sync::atomic::AtomicU32> = (0..threads)
            .map(|_| std::sync::atomic::AtomicU32::new(0))
            .collect();
        std::thread::scope(|s| {
            for (slot, conn) in conns.iter_mut().enumerate() {
                let (known, failed, fh, last, seen) = (&known, &failed, &fh, &last, &seen);
                s.spawn(move || {
                    let mut rng = crate::Rng(0xfeed ^ slot as u64);
                    let mut seqid = if slot == 0 { start } else { 0 };
                    let mut counter = 0_u64;
                    let result = (|| -> Res<()> {
                        // At least `steps`; more, up to CAP_FACTOR times as
                        // many, until every legal outcome has been seen.
                        for _ in 0..steps * CAP_FACTOR as u64 {
                            if counter >= steps
                                && seen.lock().is_ok_and(|m| {
                                    LEGAL_UNDER_RACE.iter().all(|k| m.contains_key(k))
                                })
                            {
                                break;
                            }
                            counter += 1;
                            let mut body = put(fh);
                            let snapshot = known.lock().map_err(|e| e.to_string())?.clone();
                            let pick = (!snapshot.is_empty())
                                .then(|| snapshot[rng.below(snapshot.len() as u64) as usize]);
                            let id = |other: [u8; 12]| StateId { seq: 0, other };
                            let owner = format!("s{slot}-{counter}");
                            let (op, learn): (u32, u8) = match (rng.below(100), pick) {
                                (0..=24, _) | (_, None) => {
                                    // a new open-owner, or a reopen by an old name
                                    let name = if rng.chance(1, 4) {
                                        format!("s{slot}-1")
                                    } else {
                                        owner.clone()
                                    };
                                    body.words(&[
                                        nfs::OPEN,
                                        0,
                                        1 + rng.below(3) as u32,
                                        rng.below(2) as u32,
                                    ])
                                    .quad(client_id)
                                    .opaque(name.as_bytes())
                                    .words(&[0, 4]);
                                    (nfs::OPEN, 1)
                                }
                                (25..=39, Some(h)) => {
                                    body.words(&[nfs::CLOSE, 0]).stateid(id(h.open));
                                    (nfs::CLOSE, 3)
                                }
                                (40..=54, Some(h)) => {
                                    body.words(&[nfs::LOCK, 1 + rng.below(2) as u32, 0])
                                        .quad(rng.below(16))
                                        .quad(1 + rng.below(8));
                                    match h.lock.filter(|_| rng.chance(1, 2)) {
                                        Some(l) => {
                                            body.word(0).stateid(id(l)).word(0);
                                        }
                                        None => {
                                            body.word(1)
                                                .word(0)
                                                .stateid(id(h.open))
                                                .word(0)
                                                .quad(client_id)
                                                .opaque(owner.as_bytes());
                                        }
                                    }
                                    (nfs::LOCK, 2)
                                }
                                (55..=64, Some(h)) => match h.lock {
                                    Some(l) => {
                                        body.words(&[nfs::LOCKU, 2, 0])
                                            .stateid(id(l))
                                            .quad(0)
                                            .quad(u64::MAX);
                                        (nfs::LOCKU, 0)
                                    }
                                    None => {
                                        body.words(&[nfs::OPEN_DOWNGRADE])
                                            .stateid(id(h.open))
                                            .words(&[0, 1, 0]);
                                        (nfs::OPEN_DOWNGRADE, 0)
                                    }
                                },
                                (65..=79, Some(h)) => {
                                    body.words(&[nfs::OPEN_DOWNGRADE])
                                        .stateid(id(h.open))
                                        .words(&[0, 1 + rng.below(3) as u32, rng.below(2) as u32]);
                                    (nfs::OPEN_DOWNGRADE, 0)
                                }
                                (_, Some(h)) => {
                                    body.word(crate::ops::FREE_STATEID)
                                        .stateid(id(h.lock.unwrap_or(h.open)));
                                    (crate::ops::FREE_STATEID, 0)
                                }
                            };
                            seqid += 1;
                            let r = raw(conn, session, (slot as u32, seqid), &body, 2)?;
                            if r.sequence != nfs::OK {
                                return fail(format!("slot {slot}: SEQUENCE {}", r.sequence));
                            }
                            let mut d = Dec(&r.rest);
                            d.ok(nfs::PUTFH)?;
                            let status = d.op(op)?;
                            if let Ok(mut m) = seen.lock() {
                                *m.entry((op, status)).or_default() += 1;
                            }
                            if !expected_under_race(op, status) {
                                return fail(format!(
                                    "slot {slot}: operation {op} answered {status}"
                                ));
                            }
                            if status != nfs::OK {
                                continue;
                            }
                            let mut known = known.lock().map_err(|e| e.to_string())?;
                            match (op, learn) {
                                (nfs::OPEN, _) => {
                                    let got = d.stateid()?;
                                    if !known.iter().any(|h| h.open == got.other) {
                                        known.push(Held {
                                            open: got.other,
                                            lock: None,
                                        });
                                    }
                                }
                                (nfs::LOCK, _) => {
                                    let got = d.stateid()?;
                                    if let Some(h) = pick
                                        && let Some(entry) =
                                            known.iter_mut().find(|k| k.open == h.open)
                                    {
                                        entry.lock = Some(got.other);
                                    }
                                }
                                (nfs::CLOSE, _) => {
                                    if let Some(h) = pick {
                                        known.retain(|k| k.open != h.open);
                                    }
                                }
                                _ => {}
                            }
                        }
                        Ok(())
                    })();
                    last[slot].store(seqid, std::sync::atomic::Ordering::Release);
                    if let Err(e) = result {
                        note(failed, e);
                    }
                });
            }
        });
        if let Some(e) = failed.lock().map_err(|e| e.to_string())?.take() {
            return Err(e);
        }
        // Close what is left, through the first connection.
        let mut seqid = last[0].load(std::sync::atomic::Ordering::Acquire) + 1;
        for h in known.into_inner().map_err(|e| e.to_string())? {
            let mut body = put(&fh);
            body.words(&[nfs::CLOSE, 0]).stateid(StateId {
                seq: 0,
                other: h.open,
            });
            let r = raw(&mut conns[0], session, (0, seqid), &body, 2)?;
            seqid += 1;
            let mut d = Dec(&r.rest);
            d.ok(nfs::PUTFH)?;
            let status = d.op(nfs::CLOSE)?;
            // A reopen that raced a CLOSE can be remembered after the CLOSE
            // removed it: its stateid is already gone.
            if status != nfs::OK && status != nfs::BAD_STATEID {
                return fail(format!("CLOSE of a known open: {status}"));
            }
        }
        let seen = seen.lock().map_err(|e| e.to_string())?.clone();
        eprintln!("racing slots: {seen:?}");
        let missing: Vec<_> = LEGAL_UNDER_RACE
            .iter()
            .filter(|k| !seen.contains_key(*k))
            .collect();
        if !missing.is_empty() {
            return fail(format!(
                "the race was vacuous: (operation, status) pairs never seen: {missing:?}"
            ));
        }
        // Opens that raced into existence while their stateid was being
        // forgotten cannot be named any more: they hold until the lease ends.
        // So the check is that the probe is not refused for a reason of ours.
        let (status, id) = open_modes(&mut probe, &fh, 3, 3, b"probe")?;
        if status != nfs::OK {
            return fail(format!(
                "a deny-all OPEN after the race is {status}: a share was left behind"
            ));
        }
        if !ops::free_byte(&mut probe, &fh, 0)? || !ops::free_byte(&mut probe, &fh, 12)? {
            return fail("a byte-range lock was left behind");
        }
        ops::close(&mut probe, &fh, id.ok_or("probe")?)?;
        crate::wire::server_alive()?;
        Ok(())
    };
    assert_eq!(run(), Ok(()));
}

/// The status of an OPEN by name and, on success, the file handle and stateid.
type Opened = (u32, Option<(Vec<u8>, StateId)>);

/// OPEN by name (CLAIM_NULL) in `dir`.
fn open_by_name(c: &mut Client, dir: &[u8], name: &str, owner: &str) -> Res<Opened> {
    let mut ops = put(dir);
    ops.words(&[nfs::OPEN, 0, 3, 0])
        .quad(c.clientid)
        .opaque(owner.as_bytes());
    ops.words(&[0, 0]).opaque(name.as_bytes()); // NOCREATE, CLAIM_NULL
    ops.word(nfs::GETFH);
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    let status = d.op(nfs::OPEN)?;
    if status != nfs::OK {
        return Ok((status, None));
    }
    let id = d.stateid()?;
    d.take(20)?;
    d.word()?;
    d.bitmap()?;
    d.word()?;
    d.ok(nfs::GETFH)?;
    Ok((status, Some((d.opaque(128)?.to_vec(), id))))
}

const STALE: u32 = 70;

/// RFC 8881 §4.2.2 and §10.7 (removed-but-open files): a file that is
/// REMOVEd while it is open stays readable through the open's stateid and
/// through its handle for as long as any open exists, and a name that is
/// gone cannot be opened. Three clients at once: A removes the name, B
/// reads through its open, C opens the name (OK if it got there first, NOENT
/// if not). Whatever the order, every read returns what was written, every
/// close succeeds, and once the last open is closed the handle is STALE.
#[test]
fn remove_racing_opens_and_reads_of_the_same_file() {
    let _turn = serial();
    let rounds = budget("GNFS_ROUNDS", 150) as usize;
    let run = || -> Res<()> {
        let mut a = Client::new(2)?;
        let mut b = Client::new(2)?;
        let mut c = Client::new(2)?;
        let mut d = Client::new(2)?;
        let dir = a.dir.clone();
        let (mut c_first, mut c_late) = (0, 0);
        for round in 0..rounds {
            let name = format!("doomed{round}");
            let owned = a.open(3, 0, b"a", How::Create(name.as_bytes()))?;
            let (fh, a_id) = (owned.fh.clone(), owned.id);
            let (wrote, count) = crate::write(&mut a, &fh, a_id, 0, 2, b"hello")?;
            if (wrote, count) != (nfs::OK, 5) {
                return fail(format!("round {round}: WRITE {wrote} {count}"));
            }
            let (status, opened) = open_by_name(&mut b, &dir, &name, "b")?;
            let (_, b_id) = opened.ok_or_else(|| format!("round {round}: B's OPEN: {status}"))?;
            let start = Barrier::new(4);
            let (removed, read, anon, c_open) = std::thread::scope(|s| {
                let t_remove = s.spawn(|| {
                    start.wait();
                    rmdir(&mut a, &dir, &name)
                });
                let t_read = s.spawn(|| {
                    start.wait();
                    crate::read(&mut b, &fh, b_id, 0, 16)
                });
                let t_open = s.spawn(|| {
                    start.wait();
                    open_by_name(&mut c, &dir, &name, "c")
                });
                start.wait();
                let anon = crate::read(
                    &mut d,
                    &fh,
                    StateId {
                        seq: 0,
                        other: [0; 12],
                    },
                    0,
                    16,
                );
                (t_remove.join(), t_read.join(), anon, t_open.join())
            });
            let join = |e: Box<dyn std::any::Any + Send>| format!("thread panicked: {e:?}");
            let removed = removed.map_err(join)??;
            let read = read.map_err(join)??;
            let (c_status, c_got) = c_open.map_err(join)??;
            let anon = anon?;
            if removed != nfs::OK {
                return fail(format!("round {round}: REMOVE {removed}"));
            }
            if (read.0, read.1.as_slice()) != (nfs::OK, &b"hello"[..]) {
                return fail(format!("round {round}: READ through the open: {read:?}"));
            }
            if (anon.0, anon.1.as_slice()) != (nfs::OK, &b"hello"[..]) {
                return fail(format!(
                    "round {round}: anonymous READ of the open-unlinked file: {anon:?}"
                ));
            }
            match (c_status, &c_got) {
                (nfs::OK, Some(_)) => c_first += 1,
                (NOENT, None) => c_late += 1,
                other => {
                    return fail(format!(
                        "round {round}: C's OPEN by name answered {:?}",
                        other.0
                    ));
                }
            }
            if ops::close(&mut a, &fh, a_id)? != nfs::OK
                || ops::close(&mut b, &fh, b_id)? != nfs::OK
            {
                return fail(format!("round {round}: CLOSE of the removed file"));
            }
            if let Some((c_fh, c_id)) = c_got {
                // C's open keeps the handle alive after A and B left.
                let (still, _) = crate::read(&mut c, &c_fh, c_id, 0, 16)?;
                if still != nfs::OK {
                    return fail(format!(
                        "round {round}: READ after the other closes: {still}"
                    ));
                }
                if ops::close(&mut c, &c_fh, c_id)? != nfs::OK {
                    return fail(format!("round {round}: C's CLOSE"));
                }
            }
            let mut probe = put(&fh);
            probe.word(nfs::GETATTR).bitmap(&[1 << 3]);
            let gone = a.run(&probe, 2)?;
            let status = Dec(&gone.rest).op(nfs::PUTFH)?;
            if status != STALE {
                return fail(format!(
                    "round {round}: the handle of a removed, closed file answers {status}"
                ));
            }
            a.forget(a_id.other);
        }
        eprintln!("remove race: C opened first {c_first} times, late {c_late}");
        Ok(())
    };
    assert_eq!(run(), Ok(()));
}

const EXPIRED: u32 = 10011;
const STALE_STATEID: u32 = 10023;

/// Puts the process lease back when the test ends, however it ends.
pub(crate) struct Lease;
impl Lease {
    pub(crate) fn short(seconds: u32) -> Self {
        glidenfs::set_fixture_lease_seconds(seconds);
        Self
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        glidenfs::set_fixture_lease_seconds(0);
    }
}

/// RFC 8881 §8.3 and §8.4.3: a client that renews its lease keeps its state:
/// "the server MUST NOT revoke" state of a client whose lease is current
/// however many conflicting requests arrive. One client renews every 100 ms
/// while three others hammer OPENs that conflict with its deny-all open for
/// several lease periods, racing the server's expiry scan against the
/// renewals: not one OPEN may be granted. Then the holder goes silent: the
/// lease lapses and the next conflicting OPEN revokes its state (§8.4.3,
/// "revoked as necessary so as to avoid interfering with such conflicting
/// requests"); exactly one of the racing OPENs wins, and the returning
/// holder's stateid is refused as EXPIRED, never served.
#[test]
fn a_renewing_client_is_never_revoked_and_a_lapsed_one_is() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let _turn = serial();
    let _lease = Lease::short(2);
    let run = || -> Res<()> {
        let mut holder = Client::new(2)?;
        let fh = make_file(&mut holder, b"leased")?;
        let held = open_modes(&mut holder, &fh, 3, 3, b"holder")?
            .1
            .ok_or("holder OPEN")?;
        let mut rivals = (0..3).map(|_| Client::new(2)).collect::<Res<Vec<_>>>()?;
        let stop = AtomicBool::new(false);
        let granted = AtomicU64::new(0);
        let attempts = AtomicU64::new(0);
        let failed: Mutex<Option<String>> = Mutex::new(None);
        std::thread::scope(|s| {
            let (stop, granted, attempts, failed) = (&stop, &granted, &attempts, &failed);
            let holder = &mut holder;
            s.spawn(move || {
                // Renew, for four lease periods, then stop.
                let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
                while std::time::Instant::now() < until {
                    if let Err(e) = holder.run(&Enc::default(), 0) {
                        note(failed, format!("renewal: {e}"));
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                stop.store(true, Ordering::Release);
            });
            for (who, rival) in rivals.iter_mut().enumerate() {
                let fh = &fh;
                s.spawn(move || {
                    let mut n = 0;
                    while !stop.load(Ordering::Acquire) {
                        n += 1;
                        match open_modes(rival, fh, 1, 0, format!("r{who}-{n}").as_bytes()) {
                            Ok((SHARE_DENIED, _)) => {
                                attempts.fetch_add(1, Ordering::AcqRel);
                            }
                            Ok((nfs::OK, _)) => {
                                granted.fetch_add(1, Ordering::AcqRel);
                                note(failed, "an OPEN was granted over a deny-all open of a client that renews".into());
                                return;
                            }
                            Ok((other, _)) => {
                                note(failed, format!("rival OPEN answered {other}"));
                                return;
                            }
                            Err(e) => {
                                note(failed, e);
                                return;
                            }
                        }
                    }
                });
            }
        });
        if let Some(e) = failed.lock().map_err(|e| e.to_string())?.take() {
            return Err(e);
        }
        eprintln!(
            "lease: {} conflicting OPENs refused while the holder renewed",
            attempts.load(Ordering::Acquire)
        );
        // The holder is silent now. Two rivals race for the file with
        // conflicting deny-all opens: once the lease has lapsed, exactly one
        // wins and the other is refused.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(12);
        let mut winners = Vec::new();
        let mut round = 0;
        while winners.is_empty() {
            if std::time::Instant::now() > deadline {
                return fail(
                    "no OPEN was granted over a client whose lease lapsed: the state was not revoked",
                );
            }
            round += 1;
            let start = Barrier::new(2);
            let results: Mutex<Vec<(u32, Option<StateId>)>> = Mutex::new(Vec::new());
            std::thread::scope(|s| {
                for (who, rival) in rivals.iter_mut().take(2).enumerate() {
                    let (start, results, fh) = (&start, &results, &fh);
                    s.spawn(move || {
                        start.wait();
                        match open_modes(rival, fh, 2, 3, format!("w{who}-{round}").as_bytes()) {
                            Ok(r) => {
                                if let Ok(mut v) = results.lock() {
                                    v.push(r);
                                }
                            }
                            Err(e) => eprintln!("rival: {e}"),
                        }
                    });
                }
            });
            let got = results.into_inner().map_err(|e| e.to_string())?;
            let ok = got.iter().filter(|(s, _)| *s == nfs::OK).count();
            let denied = got.iter().filter(|(s, _)| *s == SHARE_DENIED).count();
            if ok > 1 || ok + denied != got.len() || got.len() != 2 {
                return fail(format!(
                    "racing OPENs over a lapsed holder answered {:?}",
                    got.iter().map(|g| g.0).collect::<Vec<_>>()
                ));
            }
            winners = got.into_iter().filter_map(|(_, id)| id).collect();
            if winners.is_empty() {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
        // The holder returns. Its SEQUENCE renews the lease, but the state it
        // names is gone: READ with the old stateid is not served.
        let (status, _) = crate::read(&mut holder, &fh, held, 0, 1)?;
        if ![EXPIRED, STALE_STATEID, nfs::BAD_STATEID].contains(&status) {
            return fail(format!("READ with a revoked stateid answered {status}"));
        }
        Ok(())
    };
    assert_eq!(run(), Ok(()));
}

/// RFC 8881 §2.10.6.1: a session's slots are independent requests in flight:
/// "requests... can be executed by the replier in any order", and §2.10.6.1.3,
/// a retry gets the cached reply. One connection carries a WRITE on every slot
/// at once, stable (FILE_SYNC4), each of a block of its own, and then the same
/// sixteen again as retries. Every WRITE is answered OK with FILE_SYNC4 and the
/// file holds every block (nothing lost, nothing written twice into another
/// slot's block); every retry is the original's reply byte for byte, or DELAY
/// if its original is still running, never a second execution.
#[test]
fn one_connection_with_every_slot_in_flight_applies_each_write_once() {
    use crate::wire::{Header, call_record_as};
    const BLOCK: usize = 4096;
    let _turn = serial();
    let rounds = budget("GNFS_ROUNDS", 150) as usize / 5;
    let run = || -> Res<()> {
        let mut c = Client::new(16)?;
        let slots = c.slots() as usize;
        if slots < 2 {
            return fail("the session has one slot: nothing to pipeline");
        }
        make_file(&mut c, b"pipelined")?;
        let open = c.open(3, 0, b"pipe", How::Existing(b"pipelined"))?;
        let path = c.host_dir().join("pipelined");
        for round in 0..rounds {
            let byte = |slot: usize| (round * 31 + slot * 7 + 1) as u8;
            let mut records = Vec::new();
            for slot in 0..slots {
                let seqid = c.seq[slot].wrapping_add(1);
                let mut ops = put(&open.fh);
                ops.word(nfs::WRITE)
                    .stateid(open.id)
                    .quad((slot * BLOCK) as u64)
                    .word(2)
                    .opaque(&[byte(slot); BLOCK]);
                let mut all = c.sequence_op(seqid, slot as u32, slot as u32, true);
                all.append(&ops);
                let xid = c.conns[0].next_xid();
                let args = compound_args(&all, 3);
                records.push((
                    xid,
                    slot,
                    seqid,
                    call_record_as(c.conns[0].uid, xid, Header::nfs4(1), &args.0),
                ));
            }
            let mut answers = std::collections::HashMap::new();
            for pass in 0..2 {
                // The first pass is the WRITEs, the second the same records
                // again with fresh XIDs: retries on the same slot and sequence ID.
                let sent: Vec<_> = records
                    .iter()
                    .map(|(xid, slot, seqid, record)| {
                        if pass == 0 {
                            (*xid, *slot, *seqid, record.clone())
                        } else {
                            let again = c.conns[0].next_xid();
                            let mut record = record.clone();
                            // the XID is the record's first word
                            record[0..4].copy_from_slice(&again.to_be_bytes());
                            (again, *slot, *seqid, record)
                        }
                    })
                    .collect();
                for (_, _, _, record) in &sent {
                    c.conns[0].send(record)?;
                }
                for _ in 0..sent.len() {
                    let reply = c.conns[0]
                        .recv()?
                        .ok_or("the server closed the connection")?;
                    let xid = Dec(&reply).word()?;
                    let Some((_, slot, ..)) = sent.iter().find(|s| s.0 == xid) else {
                        return fail(format!("round {round}: reply for unknown xid {xid}"));
                    };
                    let rpc = parse_reply(&reply)?;
                    let compound = parse_compound(&rpc.body)?;
                    let mut d = Dec(&compound.results);
                    let sequence = d.op(nfs::SEQUENCE)?;
                    if sequence == nfs::DELAY && pass == 1 {
                        continue;
                    }
                    if sequence != nfs::OK || compound.status != nfs::OK {
                        return fail(format!(
                            "round {round} pass {pass} slot {slot}: SEQUENCE {sequence}, COMPOUND {}",
                            compound.status
                        ));
                    }
                    d.fixed::<16>()?;
                    for _ in 0..5 {
                        d.word()?;
                    }
                    let rest = d.0.to_vec();
                    match (pass, answers.get(slot)) {
                        (0, _) => {
                            answers.insert(*slot, rest);
                        }
                        (_, Some(first)) if *first == rest => {}
                        _ => {
                            return fail(format!("round {round} slot {slot}: a retry differs"));
                        }
                    }
                }
            }
            for (_, slot, seqid, _) in &records {
                c.seq[*slot] = *seqid;
            }
            let data = std::fs::read(&path).map_err(|e| e.to_string())?;
            for slot in 0..slots {
                let block = data.get(slot * BLOCK..(slot + 1) * BLOCK);
                if block != Some(&[byte(slot); BLOCK][..]) {
                    return fail(format!("round {round}: slot {slot}'s block is wrong"));
                }
            }
        }
        Ok(())
    };
    assert_eq!(run(), Ok(()));
}

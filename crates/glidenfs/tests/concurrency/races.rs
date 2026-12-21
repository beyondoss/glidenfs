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
use crate::ops::{self, Out, WRITE_LT};
use crate::wire::{
    Boot, Client, Conn, Dec, Enc, How, Res, StateId, compound_args, fail, nfs, parse_compound,
    parse_reply,
};
use crate::{SHARE_DENIED, budget, change_size, open_modes, serial};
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

/// `rounds` rounds of two clients, each with its own context `T`, doing `act`
/// at the same instant. `act` returns the operation's status and the stateid
/// it got; the holder releases it through `release` before the next round.
fn pair<T: Sync>(
    rounds: usize,
    parties: [(Client, T); 2],
    act: impl Fn(&mut Client, &T, usize) -> Res<(u32, Option<StateId>)> + Sync,
    release: impl Fn(&mut Client, &T, StateId) -> Res<()> + Sync,
) -> Res<Vec<[u32; 2]>> {
    let start = Barrier::new(2);
    let done = Barrier::new(2);
    let results: Mutex<Vec<[u32; 2]>> = Mutex::new(vec![[0; 2]; rounds]);
    let failed: Mutex<Option<String>> = Mutex::new(None);
    let mut parties = parties;
    std::thread::scope(|s| {
        for (who, (client, ctx)) in parties.iter_mut().enumerate() {
            let (start, done, results, failed, act, release) =
                (&start, &done, &results, &failed, &act, &release);
            let ctx = &*ctx;
            s.spawn(move || {
                for round in 0..rounds {
                    start.wait();
                    let mut held = None;
                    match act(client, ctx, round) {
                        Ok((status, id)) => {
                            if let Ok(mut r) = results.lock() {
                                r[round][who] = status;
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
                }
            });
        }
    });
    if let Some(e) = failed.lock().map_err(|e| e.to_string())?.take() {
        return Err(e);
    }
    results.into_inner().map_err(|e| e.to_string())
}

fn note(failed: &Mutex<Option<String>>, e: String) {
    if let Ok(mut f) = failed.lock() {
        f.get_or_insert(e);
    }
}

fn exactly_one(results: &[[u32; 2]], winner: u32, loser: u32) -> Res<()> {
    for (round, r) in results.iter().enumerate() {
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

/// RFC 8881 §9.7: two OPENs that each deny the other's write access, at the
/// same instant. Exactly one wins, in every round.
#[test]
fn two_conflicting_opens_have_exactly_one_winner() {
    let _turn = serial();
    let rounds = budget("GNFS_ROUNDS", 150) as usize;
    let run = || -> Res<()> {
        let mut a = Client::new(2)?;
        let b = Client::new(2)?;
        let fh = make_file(&mut a, b"share")?;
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
        )?;
        exactly_one(&results, nfs::OK, SHARE_DENIED)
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
        )?;
        exactly_one(&results, nfs::OK, nfs::DENIED)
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
/// once.
#[test]
fn a_retry_racing_its_original_executes_once() {
    let _turn = serial();
    let rounds = budget("GNFS_ROUNDS", 150) as usize;
    let run = || -> Res<()> {
        let mut a = Client::new(2)?;
        let mut second = two_connections(&mut a)?;
        let dir = a.dir.clone();
        for round in 0..rounds {
            let name = format!("victim{round}");
            make_file(&mut a, name.as_bytes())?;
            let (before, _) = change_size(&mut a, &dir)?;
            let seqid = a.seq[0].wrapping_add(1);
            let mut ops = put(&dir);
            ops.word(nfs::REMOVE).opaque(name.as_bytes());
            let session = a.session;
            let start = Barrier::new(2);
            let (first, again) = std::thread::scope(|s| {
                let t = s.spawn(|| {
                    start.wait();
                    raw(&mut second, session, (0, seqid), &ops, 2)
                });
                start.wait();
                let first = raw(&mut a.conns[0], session, (0, seqid), &ops, 2);
                (first, t.join())
            });
            a.seq[0] = seqid;
            let (first, again) = (first?, again.map_err(|_| "retry thread panicked")??);
            let replies = [&first, &again];
            let ran: Vec<_> = replies.iter().filter(|r| r.sequence == nfs::OK).collect();
            if ran.is_empty() || replies.iter().any(|r| r.sequence != nfs::OK && r.sequence != nfs::DELAY) {
                return fail(format!("round {round}: SEQUENCE statuses {} and {}", first.sequence, again.sequence));
            }
            if ran.iter().any(|r| r.status != nfs::OK || r.rest != ran[0].rest) {
                return fail(format!("round {round}: replies differ or failed: {:02x?}", ran.iter().map(|r| (r.status, r.rest.clone())).collect::<Vec<_>>()));
            }
            if a.host_dir().join(&name).exists() {
                return fail(format!("round {round}: the file is still there"));
            }
            let (after, _) = change_size(&mut a, &dir)?;
            if after != before + 1 {
                return fail(format!("round {round}: the directory's change moved {before} to {after}, want one step"));
            }
        }
        Ok(())
    };
    assert_eq!(run(), Ok(()));
}

/// RFC 8881 §18.37.3: DESTROY_SESSION while a COMPOUND of the session runs
/// is NFS4ERR_DELAY, and a COMPOUND that arrives after it is BADSESSION. A
/// REMOVE in the first COMPOUND happens exactly when that COMPOUND is
/// answered OK.
#[test]
fn destroy_session_racing_an_in_flight_compound_loses_nothing() {
    let _turn = serial();
    let rounds = budget("GNFS_ROUNDS", 100) as usize;
    let run = || -> Res<()> {
        let mut delayed = 0;
        let mut destroyed = 0;
        for round in 0..rounds {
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
                    raw(&mut second, session, (1, 1), &destroy, 1)
                });
                start.wait();
                let worker = raw(&mut a.conns[0], session, (0, seqid), &remove, 2);
                (worker, t.join())
            });
            let (worker, killer) = (worker?, killer.map_err(|_| "destroy thread panicked")??);
            let removed = !a.host_dir().join(&name).exists();
            match (worker.sequence, worker.status) {
                (nfs::OK, nfs::OK) if removed => {}
                (nfs::BADSESSION, _) if !removed => destroyed += 1,
                other => return fail(format!("round {round}: the COMPOUND answered {other:?} and the file is {}", if removed { "gone" } else { "there" })),
            }
            match killer.sequence {
                nfs::OK if killer.status == nfs::OK => {}
                nfs::OK if killer.status == nfs::DELAY => delayed += 1,
                nfs::BADSESSION => {}
                other => return fail(format!("round {round}: DESTROY_SESSION answered SEQUENCE {other}, status {}", killer.status)),
            }
        }
        eprintln!("destroy race: {rounds} rounds, {destroyed} COMPOUNDs lost the race, {delayed} DESTROYs were delayed");
        Ok(())
    };
    assert_eq!(run(), Ok(()));
}

/// RFC 8881 §8.2.2 and §18.2.3: a CLOSE racing an OPEN of the same
/// open-owner. Either the CLOSE runs first (the OPEN then makes a new open,
/// seqid 1) or the OPEN upgrades the open (seqid 2) and the CLOSE, naming the
/// old seqid, is NFS4ERR_OLD_STATEID and closes nothing. Never both an
/// upgrade of a closed open and a CLOSE that succeeded.
#[test]
fn close_racing_a_reopen_by_the_same_owner_keeps_one_consistent_open() {
    let _turn = serial();
    let rounds = budget("GNFS_ROUNDS", 150) as usize;
    let run = || -> Res<()> {
        let mut a = Client::new(2)?;
        let mut other = Client::new(2)?;
        let mut second = two_connections(&mut a)?;
        let fh = make_file(&mut a, b"reopen")?;
        let (mut closed_first, mut upgraded) = (0, 0);
        for round in 0..rounds {
            let owner = format!("owner{round}");
            let (status, id) = open_modes(&mut a, &fh, 1, 0, owner.as_bytes())?;
            let id = id.ok_or_else(|| format!("OPEN status {status}"))?;
            let session = a.session;
            let mut close = put(&fh);
            close.words(&[nfs::CLOSE, 0]).stateid(id);
            let mut reopen = put(&fh);
            reopen.words(&[nfs::OPEN, 0, 3, 0]).quad(a.clientid).opaque(owner.as_bytes());
            reopen.words(&[0, 4]);
            let seqid = a.seq[0].wrapping_add(1);
            let start = Barrier::new(2);
            let (closing, reopening) = std::thread::scope(|s| {
                let t = s.spawn(|| {
                    start.wait();
                    raw(&mut second, session, (1, 1 + round as u32), &reopen, 2)
                });
                start.wait();
                let closing = raw(&mut a.conns[0], session, (0, seqid), &close, 2);
                (closing, t.join())
            });
            a.seq[0] = seqid;
            let (closing, reopening) = (closing?, reopening.map_err(|_| "reopen thread panicked")??);
            let mut d = Dec(&reopening.rest);
            d.ok(nfs::PUTFH)?;
            d.ok(nfs::OPEN)?;
            let now = d.stateid()?;
            let mut c = Dec(&closing.rest);
            c.ok(nfs::PUTFH)?;
            let close_status = c.op(nfs::CLOSE)?;
            match (close_status, now.seq) {
                (nfs::OK, 1) => closed_first += 1,
                (OLD_STATEID, 2) => upgraded += 1,
                other => return fail(format!("round {round}: CLOSE {} and the OPEN returned seqid {}", other.0, other.1)),
            }
            // The open that exists is the OPEN's: other clients see its shares
            // refuse, and CLOSE with its stateid works exactly once.
            if (ops::close(&mut a, &fh, now)?, ops::close(&mut a, &fh, now)?) != (nfs::OK, nfs::BAD_STATEID) {
                return fail(format!("round {round}: closing the surviving open twice did not give OK then BAD_STATEID"));
            }
            // And nothing is left: another client may deny everything.
            let (status, id) = open_modes(&mut other, &fh, 3, 3, b"probe")?;
            if status != nfs::OK {
                return fail(format!("round {round}: a share leaked, deny-all OPEN is {status}"));
            }
            ops::close(&mut other, &fh, id.ok_or("probe")?)?;
        }
        eprintln!("reopen race: {closed_first} closes won, {upgraded} reopens won");
        Ok(())
    };
    assert_eq!(run(), Ok(()));
}

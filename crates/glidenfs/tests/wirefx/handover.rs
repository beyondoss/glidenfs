//! A new server takes over from the running one (`--handoff-from`). It is the
//! same instance going on (RFC 8881 §8.4.2 does not apply: nothing restarted),
//! so a client's session, opens and locks are good, its write verifier is the
//! one it had, and no call of it fails.
use crate::{
    grace::{BOTH, DENY_NONE},
    launched::{Folder, LO, Launched, WAIT},
    launcher::{Load, folders},
    ops::{self, Out, WRITE_LT},
    restored::{commit, write_unstable},
    server::{Turn, fresh_root},
    wire::{Client, How, Res, fail},
};
use std::{
    net::TcpListener,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

/// Handovers in a row, under load.
const TIMES: usize = 30;

#[test]
fn handovers_under_load_fail_no_call_and_lose_no_lock() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("handover", 2)?;
    let all: Vec<_> = folders.iter().collect();
    let mut server = Launched::start(&all)?;
    server.ready(&all)?;
    let [a, b] = &folders[..] else {
        return fail("two folders");
    };
    let mut holder = a.client(b"holder", false)?;
    let file = holder.open(BOTH, DENY_NONE, b"o", How::Create(b"locked"))?;
    let Out::Granted(_) = ops::lock_new(&mut holder, &file.fh, file.id, (WRITE_LT, 0, 10), b"l")?
    else {
        return fail("the lock was not granted");
    };
    let mut other = a.client(b"other", false)?;
    other.open(BOTH, DENY_NONE, b"p", How::Create(b"locked"))?;
    let verifier = write_unstable(&mut holder, &file.fh, b"before")?;
    let loads = [Load::start(a)?, Load::start(b)?];
    for turn in 0..TIMES {
        server.hand_over()?;
        let got = write_unstable(&mut holder, &file.fh, b"after")?;
        if got != verifier || commit(&mut holder, &file.fh)? != verifier {
            return fail(format!("handover {turn}: the write verifier changed"));
        }
        let asked = ops::lockt(&mut other, &file.fh, (WRITE_LT, 0, 10))?;
        if !matches!(asked, Out::Denied { .. }) {
            return fail(format!("handover {turn}: the lock is gone: {asked:?}"));
        }
    }
    for load in loads {
        if load.finish()? == 0 {
            return fail("a load did nothing");
        }
    }
    // The launcher's connection is the successor's now.
    if server.stop(a)? != "clean" || server.stop(b)? != "clean" {
        return fail("a volume did not stop clean");
    }
    Ok(())
}

// A successor that dies before it is committed to costs nothing: the old
// server goes on with everything.
#[test]
fn a_successor_with_other_flags_is_refused_and_the_server_goes_on() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("handover-refused", 1)?;
    let all: Vec<_> = folders.iter().collect();
    let mut server = Launched::start(&all)?;
    server.ready(&all)?;
    let [a] = &folders[..] else {
        return fail("one folder");
    };
    let mut client = a.client(b"holder", false)?;
    let file = client.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?;
    let verifier = write_unstable(&mut client, &file.fh, b"data")?;
    let mut flags = server.flags.clone();
    server.flags.extend(["--owners".to_owned()]);
    if server.hand_over().is_ok() {
        return fail("another command line was taken");
    }
    std::mem::swap(&mut server.flags, &mut flags);
    if commit(&mut client, &file.fh)? != verifier {
        return fail("the server restarted");
    }
    server.hand_over()?;
    if commit(&mut client, &file.fh)? != verifier {
        return fail("the successor is another instance");
    }
    Ok(())
}

/// A client with a lock, and the verifier of what it wrote.
fn holder(folder: &Folder) -> Res<(Client, Vec<u8>, [u8; 8])> {
    let mut client = folder.client(b"holder", false)?;
    let file = client.open(BOTH, DENY_NONE, b"o", How::Create(b"locked"))?;
    let Out::Granted(_) = ops::lock_new(&mut client, &file.fh, file.id, (WRITE_LT, 0, 10), b"l")?
    else {
        return fail("the lock was not granted");
    };
    let verifier = write_unstable(&mut client, &file.fh, b"acknowledged")?;
    Ok((client, file.fh, verifier))
}

// A successor killed before it said it is ready costs nothing: the old server
// goes on with everything, and hands over to the next.
#[test]
fn a_successor_killed_before_the_commit_costs_nothing() -> Res<()> {
    let _turn = Turn::real_lease();
    for at in ["new-asked", "new-loaded"] {
        let folders = folders(&format!("handover-{at}"), 1)?;
        let all: Vec<_> = folders.iter().collect();
        let mut server = Launched::start(&all)?;
        server.ready(&all)?;
        let [a] = &folders[..] else {
            return fail("one folder");
        };
        let (mut client, fh, verifier) = holder(a)?;
        if server
            .hand_over_with(&[("GLIDENFS_HANDOVER_KILL", at)])
            .is_ok()
        {
            return fail(format!("{at}: a dead successor serves"));
        }
        if commit(&mut client, &fh)? != verifier {
            return fail(format!("{at}: the old server did not go on"));
        }
        server.hand_over()?;
        if commit(&mut client, &fh)? != verifier {
            return fail(format!("{at}: the successor is another instance"));
        }
        if server.stop(a)? != "clean" {
            return fail("not stopped clean");
        }
    }
    Ok(())
}

// An old server killed once its successor holds everything: the successor
// sees it dead and serves, with nothing lost.
#[test]
fn an_old_server_killed_after_it_sent_everything_is_succeeded() -> Res<()> {
    let _turn = Turn::real_lease();
    for at in ["old-sent", "old-ready", "old-committed"] {
        let folders = folders(&format!("handover-{at}"), 1)?;
        let all: Vec<_> = folders.iter().collect();
        let mut server =
            Launched::with_env(&["--recovery"], &all, &[("GLIDENFS_HANDOVER_KILL", at)])?;
        server.ready(&all)?;
        let [a] = &folders[..] else {
            return fail("one folder");
        };
        let (mut client, fh, verifier) = holder(a)?;
        let status = server.hand_over_with(&[("GLIDENFS_HANDOVER_KILL", "")])?;
        if status.success() {
            return fail(format!("{at}: the old server was not killed"));
        }
        if commit(&mut client, &fh)? != verifier {
            return fail(format!("{at}: the successor is another instance"));
        }
        if server.stop(a)? != "clean" {
            return fail("not stopped clean");
        }
    }
    Ok(())
}

/// [`folders`] past the ports a test may hold at once: their ports are picked
/// together and let go just before the server binds them.
fn many(name: &str, count: usize) -> Res<Vec<Folder>> {
    let probes = (0..count)
        .map(|_| TcpListener::bind((LO, 0)))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| e.to_string())?;
    probes
        .iter()
        .enumerate()
        .map(|(at, probe)| {
            let port = probe.local_addr().map_err(|e| e.to_string())?.port();
            let root = fresh_root(&format!("{name}-{at}"), true)?;
            Ok(Folder { port, root })
        })
        .collect()
}

/// The pauses of [`TIMES`] handovers under load, with as many volumes as
/// `GLIDENFS_HANDOVER_VOLUMES` says. What the server measured is from its
/// stopping to its successor serving; what a client measured is its longest
/// call.
#[test]
#[ignore = "a measurement, run by name"]
fn pauses_of_handovers_under_load() -> Res<()> {
    let _turn = Turn::real_lease();
    let count = std::env::var("GLIDENFS_HANDOVER_VOLUMES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(1);
    let folders = many("handover-pause", count)?;
    let all: Vec<_> = folders.iter().collect();
    // Every volume takes its floors at ADD (ARCHITECTURE: the sum over volumes).
    let memory = count.saturating_mul(6).max(256).to_string();
    let mut server = Launched::with_flags(&["--memory", &memory, "--recovery"], &all)?;
    server.ready(&all)?;
    let Some(first) = folders.first() else {
        return fail("no folder");
    };
    let (mut client, fh, verifier) = holder(first)?;
    let loads = folders
        .iter()
        .skip(1)
        .take(3)
        .map(Load::start)
        .collect::<Res<Vec<_>>>()?;
    let stop = AtomicBool::new(false);
    let (longest, calls) = std::thread::scope(|scope| {
        let timed = scope.spawn(|| -> Res<(Duration, u64)> {
            let (mut longest, mut calls) = (Duration::ZERO, 0);
            while !stop.load(Ordering::Acquire) {
                let asked = Instant::now();
                if commit(&mut client, &fh)? != verifier {
                    return fail("the write verifier changed");
                }
                longest = longest.max(asked.elapsed());
                calls += 1;
            }
            Ok((longest, calls))
        });
        let handed = (0..TIMES).try_for_each(|_| {
            server.hand_over()?;
            std::thread::sleep(Duration::from_millis(100));
            Ok::<(), String>(())
        });
        stop.store(true, Ordering::Release);
        let timed = timed.join().map_err(|_| "the client panicked")??;
        handed?;
        Ok::<_, String>(timed)
    })?;
    for load in loads {
        load.finish()?;
    }
    // The last successor says its line after the old server's exit.
    let end = Instant::now() + WAIT;
    let mut pauses = loop {
        let pauses: Vec<u64> = server
            .stderr()
            .lines()
            .filter_map(|line| line.split_once("handover: taken over, "))
            .filter_map(|(_, rest)| rest.split_once(" ms")?.0.parse().ok())
            .collect();
        if pauses.len() == TIMES {
            break pauses;
        }
        if Instant::now() >= end {
            return fail(format!("{} pauses: {}", pauses.len(), server.stderr()));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    pauses.sort_unstable();
    let at = |percent: usize| pauses.get(pauses.len() * percent / 100).copied();
    println!(
        "PAUSE volumes={count} handovers={TIMES} p50={:?} p95={:?} max={:?} ms; longest of {calls} calls {longest:?}",
        at(50),
        at(95),
        pauses.last()
    );
    Ok(())
}

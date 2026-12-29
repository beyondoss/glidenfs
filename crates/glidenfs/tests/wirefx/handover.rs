//! A new server takes over from the running one (`--handoff-from`). It is the
//! same instance going on (RFC 8881 §8.4.2 does not apply: nothing restarted),
//! so a client's session, opens and locks are good, its write verifier is the
//! one it had, and no call of it fails.
use crate::{
    grace::{BOTH, DENY_NONE},
    launched::{Folder, Launched},
    launcher::{Load, folders},
    ops::{self, Out, WRITE_LT},
    restored::{commit, write_unstable},
    server::Turn,
    wire::{Client, How, Res, fail},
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

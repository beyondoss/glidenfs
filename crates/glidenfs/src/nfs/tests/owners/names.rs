//! How many partial NAMES the server holds after a restart.
use super::*;
use crate::{owner::held::NAMES_HELD, seam, status::INVAL};
use glidenfs_kernels::ownership::OwnerId;
use std::{sync::Arc, thread, time::Duration};

/// `sandboxes` sandboxes, each holding a folder of its own, and after them one
/// more holder in the first's sandbox; then the server restarts and all of them
/// say HELLO.
fn restarted(sandboxes: usize) -> Result<(Fixture, Vec<Client>)> {
    let disk = crate::volume::ext4::Ext4::sized(96 << 30)?;
    let mut fixture = Fixture::within(&disk.export(), None)?;
    fixture._disk = Some(disk);
    let last = sandboxes;
    let peer = |n: usize| {
        100 + if n == last {
            0
        } else {
            u32::try_from(n).unwrap_or(0)
        }
    };
    let owner = |n: usize| (9 << 64) | n as u128;
    let met = |fixture: &Fixture, n: usize| -> Result<(Client, Answer<wire::Hello>)> {
        let mut client = fixture.client(peer(n), format!("holder{n}").as_bytes())?;
        client.bindings.pusher = Some(Arc::new(Calls::default()));
        let answer = fixture.hello(&mut client, owner(n), 1)?;
        Ok((client, answer))
    };
    // The export root stays unlent, so each folder is a grant of its own.
    for n in 0..=last {
        fs::create_dir(fixture.root.join(format!("d{n}")))?;
    }
    let root = fixture
        .export
        .volume
        .folder_chain(&fixture.export.core, &fixture.lent_handle()?)?;
    fixture
        .export
        .owners
        .as_deref()
        .ok_or(ACCESS)?
        .contend_for_test(root);
    for n in 0..=last {
        let (mut client, _) = met(&fixture, n)?;
        let handle = fixture.handle_of(&format!("d{n}"))?;
        let args = wire::GrantArgs {
            session: wire::SessionId(client.session),
            handle: Bytes(&handle),
        };
        let mut results = Output::default();
        let answer: Answer<Option<wire::Granted>> = fixture.call(
            &mut client,
            procedure::GRANT,
            &encoded(&args)?,
            &mut results,
        )?;
        assert!(matches!(answer, Answer::Done(Some(_))), "{n}: {answer:?}");
    }

    let private = fixture.root.with_extension("private");
    fixture.export.owners = Some(Box::new(owners(&private, &fixture.root)?));
    let mut holders = Vec::new();
    for n in 0..=last {
        let (client, answer) = met(&fixture, n)?;
        assert!(
            matches!(answer, Answer::Done(wire::Hello::Restarted { .. })),
            "{n}: {answer:?}"
        );
        holders.push(client);
    }
    Ok((fixture, holders))
}

/// Send holder `n`'s page of `count` entries after `before`: the status, OK if
/// taken.
fn page(
    fixture: &Fixture,
    holders: &mut [Client],
    n: usize,
    before: u32,
    end: bool,
    count: u32,
) -> Result<Status> {
    let client = holders.get_mut(n).ok_or(SERVERFAULT)?;
    let names = (before..before + count)
        .map(|at| wire::Named {
            at: wire::Seq(u64::from(at) + 1),
            change: wire::Change::Drop {
                id: wire::Made(u64::from(at) + 1),
            },
        })
        .collect();
    let args = encoded(&wire::NamesArgs {
        session: wire::SessionId(client.session),
        before,
        last: end,
        names: wire::List::new(names).ok_or(SERVERFAULT)?,
    })?;
    let mut results = Output::default();
    let answer: Answer<wire::NamesMade> =
        fixture.call(client, procedure::NAMES, &args, &mut results)?;
    Ok(match answer {
        Answer::Done(_) => OK,
        Answer::Refused(status) | Answer::Failed { status, .. } => status,
    })
}

/// A first page past what is held waits, a later page does not, and whoever
/// is let in finishes. What is not finished within a lease is dropped.
#[test]
fn partial_names_are_bounded_and_do_not_last() -> Result<()> {
    let (fixture, mut holders) = restarted(NAMES_HELD + 1)?;
    let last = NAMES_HELD + 1;
    let mut page = |n, before, end, count| page(&fixture, &mut holders, n, before, end, count);

    assert_eq!(page(0, 0, false, 1)?, OK);
    assert_eq!(page(last, 0, false, 0)?, DELAY, "one sandbox holds one");
    for n in 1..NAMES_HELD {
        assert_eq!(page(n, 0, false, 0)?, OK, "{n}");
    }
    let ninth = NAMES_HELD;
    assert_eq!(page(ninth, 0, false, 0)?, DELAY, "past the budget");
    assert_eq!(page(ninth, 0, true, 0)?, OK, "one page holds nothing");
    let owners = || fixture.export.owners.as_deref().ok_or(ACCESS);
    owners()?.pass_for_test(Millis(45_000));
    assert_eq!(page(0, 1, false, 1)?, OK, "a later page is never refused");
    assert_eq!(page(1, 0, true, 0)?, OK);
    assert_eq!(page(ninth, 0, false, 0)?, OK, "after one finished");

    // A lease after the first page, whatever came since.
    owners()?.pass_for_test(Millis(45_000));
    owners()?.tick(&fixture.export);
    assert_eq!(page(0, 2, false, 1)?, INVAL, "what was held is gone");
    assert_eq!(page(0, 0, false, 1)?, OK);
    assert_eq!(page(0, 0, true, 0)?, OK);
    Ok(())
}

/// Sandboxes that never finish are dropped after a lease and ask again before
/// the one that waited does: its slot is kept for it.
#[test]
fn a_freed_slot_goes_to_who_waited() -> Result<()> {
    let ninth = NAMES_HELD;
    let (fixture, mut holders) = restarted(NAMES_HELD + 1)?;
    let mut ask = |n| page(&fixture, &mut holders, n, 0, false, 0);
    let owners = || fixture.export.owners.as_deref().ok_or(ACCESS);
    for n in 0..NAMES_HELD {
        assert_eq!(ask(n)?, OK, "{n}");
    }
    assert_eq!(ask(ninth)?, DELAY);
    owners()?.pass_for_test(Millis(45_000));
    assert_eq!(ask(ninth)?, DELAY, "asked within a lease");
    owners()?.pass_for_test(Millis(45_000));
    owners()?.tick(&fixture.export);
    for n in 0..NAMES_HELD - 1 {
        assert_eq!(ask(n)?, OK, "{n}: the other slots are free");
    }
    assert_eq!(ask(NAMES_HELD - 1)?, DELAY, "the last is spoken for");
    assert_eq!(ask(ninth)?, OK);
    Ok(())
}

/// A slot is taken back after a lease whatever its owner's log is doing, so one
/// that keeps its log busy (SYNC after SYNC) keeps no slot, and what it had
/// sent is gone (audit 9 N-2).
#[test]
fn a_busy_log_does_not_keep_its_slot() -> Result<()> {
    let same_sandbox = NAMES_HELD + 1;
    let (fixture, mut holders) = restarted(same_sandbox)?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    assert_eq!(page(&fixture, &mut holders, 0, 0, false, 1)?, OK);
    owners.pass_for_test(Millis(90_000));
    let log = owners.log_for_test(OwnerId(9 << 64))?;
    let busy = crate::sync::lock(&log)?;
    owners.tick(&fixture.export);
    assert!(crate::sync::lock(&owners.table)?.partial.is_empty());
    drop(busy);
    let mut page = |n, before, end, count| page(&fixture, &mut holders, n, before, end, count);
    assert_eq!(page(same_sandbox, 0, false, 0)?, OK, "the slot is free");
    assert_eq!(page(same_sandbox, 0, true, 0)?, OK);
    assert_eq!(page(0, 1, false, 1)?, INVAL, "what was held is gone");
    assert_eq!(page(0, 0, false, 1)?, OK);
    assert_eq!(page(0, 0, true, 0)?, OK);
    Ok(())
}

/// Audit 10 L10-1: a last page the server is still looking up keeps its slot,
/// whatever the lease says, since its entries are in memory.
#[test]
fn a_slot_is_kept_while_its_names_are_looked_up() -> Result<()> {
    let (fixture, mut holders) = restarted(NAMES_HELD + 1)?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    assert_eq!(page(&fixture, &mut holders, 0, 0, false, 1)?, OK);
    let (first, others) = holders.split_at_mut(1);
    let entered = Arc::new(seam::Gate::default());
    let release = Arc::new(seam::Gate::default());
    thread::scope(|scope| -> Result<()> {
        // A failed assertion lets the held page go.
        let _release = release.opens_on_drop();
        let last = scope.spawn(|| {
            let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
            let _armed = seam::arm_during_recovery(move || {
                entered.open();
                release.wait(Duration::from_secs(60));
            });
            page(&fixture, first, 0, 1, true, 0)
        });
        assert!(entered.wait(Duration::from_secs(30)), "not looked up");
        owners.pass_for_test(Millis(90_000));
        owners.tick(&fixture.export);
        // `others` starts at holder 1: the other slots, then the ninth sandbox.
        for n in 0..NAMES_HELD - 1 {
            assert_eq!(page(&fixture, others, n, 0, false, 0)?, OK, "{n}");
        }
        let ninth = NAMES_HELD - 1;
        assert_eq!(page(&fixture, others, ninth, 0, false, 0)?, DELAY);
        release.open();
        assert_eq!(last.join().map_err(|_| SERVERFAULT)??, OK);
        assert_eq!(page(&fixture, others, ninth, 0, false, 0)?, OK);
        Ok(())
    })
}

//! How many partial NAMES the server holds after a restart.
use super::*;
use crate::{
    core::ObjectId,
    owner::{
        held::NAMES_HELD,
        replay::{Obj, Place, find},
    },
    seam,
    status::{GRACE, INVAL},
};
use glidenfs_kernels::ownership::{Most, OwnerId, TOLD};
use std::{collections::HashMap, sync::Arc, thread, time::Duration};

/// The owner id of holder `n`.
pub(super) fn owner(n: usize) -> u128 {
    (9 << 64) | n as u128
}

/// `sandboxes` sandboxes, each holding a folder of its own, and after them one
/// more holder in the first's sandbox; then the server restarts and all of them
/// say HELLO.
pub(super) fn restarted(sandboxes: usize) -> Result<(Fixture, Vec<Client>)> {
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
    let at = (before..before + count).map(|at| u64::from(at) + 1);
    named(fixture, holders, n, (before, end), at)
}

/// The same, naming the positions `at`.
fn named(
    fixture: &Fixture,
    holders: &mut [Client],
    n: usize,
    (before, end): (u32, bool),
    at: impl Iterator<Item = u64>,
) -> Result<Status> {
    let client = holders.get_mut(n).ok_or(SERVERFAULT)?;
    let names = at
        .map(|at| wire::Named {
            at: wire::Seq(at),
            change: wire::Change::Drop { id: wire::Made(at) },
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

/// Audit 12 L12-1: what NAMES make is told apart too, so a first page is told
/// to wait while its sandbox holds all the creates it may.
#[test]
fn names_past_the_told_budget_wait() -> Result<()> {
    let (fixture, mut holders) = restarted(1)?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    owners.told.most_for_test(Most { sandbox: 0, ..TOLD })?;
    assert_eq!(page(&fixture, &mut holders, 0, 0, false, 1)?, DELAY);
    owners.told.most_for_test(TOLD)?;
    assert_eq!(page(&fixture, &mut holders, 0, 0, false, 1)?, OK);
    Ok(())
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
        assert_eq!(
            page(&fixture, others, ninth, 0, false, 0)?,
            DELAY,
            "kept for the repeat"
        );
        owners.pass_for_test(Millis(90_000));
        owners.tick(&fixture.export);
        assert_eq!(page(&fixture, others, ninth, 0, false, 0)?, OK);
        Ok(())
    })
}

/// The grant holder `n`, not heard to run anything yet, is told it holds.
fn grant(fixture: &Fixture, holders: &mut [Client], n: usize) -> Result<wire::GrantId> {
    let client = holders.get_mut(n).ok_or(SERVERFAULT)?;
    let Answer::Done(wire::Hello::Restarted { held, .. }) = fixture.hello(client, owner(n), 1)?
    else {
        return Err(SERVERFAULT);
    };
    held.first().copied().ok_or(SERVERFAULT)
}

/// APPLY of holder `n`'s entry `seq`, a Drop: the status, OK if it ran.
fn apply(
    fixture: &Fixture,
    holders: &mut [Client],
    n: usize,
    grant: wire::GrantId,
    seq: u64,
) -> Result<Status> {
    let client = holders.get_mut(n).ok_or(SERVERFAULT)?;
    let args = encoded(&wire::ApplyArgs {
        session: wire::SessionId(client.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(seq),
        },
        time: glidenfs_wire::attr::Time {
            seconds: 1,
            nanos: 0,
        },
        change: wire::Change::Drop {
            id: wire::Made(seq),
        },
    })?;
    let mut results = Output::default();
    let answer: Answer<wire::Apply> =
        fixture.call(client, procedure::APPLY, &args, &mut results)?;
    Ok(match answer {
        Answer::Done(_) => OK,
        Answer::Refused(status) | Answer::Failed { status, .. } => status,
    })
}

/// Audit 11 L11-2: what a repeat keeps of the names is in memory, so its owner
/// keeps its slot until the repeat is over, also with names of one page. One
/// that runs nothing for a lease loses both: it is told GRACE, hears at HELLO
/// that the server wants its names, also after changes of it have run, and
/// sends them again.
#[test]
fn a_repeat_holds_its_slot_until_it_is_over() -> Result<()> {
    let ninth = NAMES_HELD;
    let (fixture, mut holders) = restarted(NAMES_HELD + 1)?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    let (two, one) = (
        grant(&fixture, &mut holders, 0)?,
        grant(&fixture, &mut holders, 1)?,
    );
    assert_eq!(page(&fixture, &mut holders, 0, 0, true, 2)?, OK);
    for n in 1..NAMES_HELD {
        assert_eq!(page(&fixture, &mut holders, n, 0, true, 1)?, OK, "{n}");
    }
    assert_eq!(page(&fixture, &mut holders, ninth, 0, true, 1)?, DELAY);
    // Its one change run, the repeat of holder 1 is over.
    assert_eq!(apply(&fixture, &mut holders, 1, one, 1)?, OK);
    let kept = |n| -> Result<bool> {
        let table = crate::sync::lock(&owners.table)?;
        Ok(table.replays.contains_key(&OwnerId(owner(n))))
    };
    assert!(!kept(1)?);
    assert_eq!(page(&fixture, &mut holders, ninth, 0, true, 1)?, OK);

    // Holder 0 runs one of its two, and then nothing for a lease.
    assert_eq!(apply(&fixture, &mut holders, 0, two, 1)?, OK);
    assert!(kept(0)?);
    owners.pass_for_test(Millis(90_000));
    owners.tick(&fixture.export);
    for n in 0..=ninth {
        assert!(!kept(n)?, "{n}: what was kept is dropped");
    }
    assert_eq!(apply(&fixture, &mut holders, 0, two, 2)?, GRACE);
    assert_eq!(
        grant(&fixture, &mut holders, 0)?,
        two,
        "the names are wanted"
    );
    assert_eq!(page(&fixture, &mut holders, 0, 0, true, 2)?, OK);
    assert_eq!(apply(&fixture, &mut holders, 0, two, 2)?, OK);
    assert!(!kept(0)?);
    Ok(())
}

/// Audit 12 C1: a repeat that runs a change every half lease has its slot no
/// longer than two leases, and goes on once its names are sent again.
#[test]
fn a_repeat_that_goes_on_still_loses_its_slot() -> Result<()> {
    let (fixture, mut holders) = restarted(1)?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    let grant = grant(&fixture, &mut holders, 0)?;
    assert_eq!(page(&fixture, &mut holders, 0, 0, true, 8)?, OK);
    for seq in 1..=4 {
        assert_eq!(apply(&fixture, &mut holders, 0, grant, seq)?, OK, "{seq}");
        owners.pass_for_test(Millis(45_000));
        owners.tick(&fixture.export);
    }
    assert_eq!(apply(&fixture, &mut holders, 0, grant, 5)?, GRACE);
    assert_eq!(page(&fixture, &mut holders, 0, 0, true, 8)?, OK);
    assert_eq!(apply(&fixture, &mut holders, 0, grant, 5)?, OK);
    Ok(())
}

/// Audit 12 C1: an owner in line for a slot is not overdue while it waits,
/// though its folder is wanted for longer than a lease. With the slot, what it
/// repeats is its for two leases and no more, however it goes on.
#[test]
fn waiting_in_line_is_not_held_against_an_owner() -> Result<()> {
    let ninth = NAMES_HELD;
    let (fixture, mut holders) = restarted(NAMES_HELD + 1)?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    let mut plain = fixture.client(2, b"plain")?;
    let mut ask = || fixture.look_into(&mut plain, &format!("d{ninth}"));
    let fenced = || -> Result<bool> {
        let table = crate::sync::lock(&owners.table)?;
        let of = OwnerId(owner(ninth));
        let log = table.server.logs.iter().find(|log| log.owner == of);
        Ok(log.ok_or(SERVERFAULT)?.fenced.is_some())
    };
    let held = grant(&fixture, &mut holders, ninth)?;
    for n in 0..NAMES_HELD {
        assert_eq!(page(&fixture, &mut holders, n, 0, false, 1)?, OK, "{n}");
    }
    assert_eq!(ask()?, DELAY);
    // A lease in line, at the end of which the slots are still taken.
    for _ in 0..2 {
        owners.pass_for_test(Millis(45_000));
        assert_eq!(grant(&fixture, &mut holders, ninth)?, held);
        assert_eq!(page(&fixture, &mut holders, ninth, 0, true, 8)?, DELAY);
        assert_eq!(ask()?, DELAY);
        assert!(!fenced()?, "waiting in line");
    }
    owners.tick(&fixture.export);
    assert_eq!(page(&fixture, &mut holders, ninth, 0, true, 8)?, OK);
    for seq in 1..=4 {
        assert_eq!(
            apply(&fixture, &mut holders, ninth, held, seq)?,
            OK,
            "{seq}"
        );
        owners.pass_for_test(Millis(45_000));
        owners.tick(&fixture.export);
        assert_eq!(ask()?, DELAY);
    }
    assert_eq!(apply(&fixture, &mut holders, ninth, held, 5)?, GRACE);
    // Audit 13 L13-2: it waits in line again, and is forgiven again.
    for n in 0..NAMES_HELD {
        assert_eq!(page(&fixture, &mut holders, n, 0, false, 1)?, OK, "{n}");
    }
    for _ in 0..4 {
        assert_eq!(page(&fixture, &mut holders, ninth, 0, true, 8)?, DELAY);
        owners.pass_for_test(Millis(45_000));
        assert_eq!(ask()?, DELAY);
        assert!(!fenced()?, "in line again");
    }
    Ok(())
}

/// Audit 13 C13-2: an owner whose own sandbox has the slot waits as one in line
/// does, and is not overdue for it, though its folder is wanted for longer than
/// a lease.
#[test]
fn a_wait_behind_its_own_sandbox_is_forgiven() -> Result<()> {
    // The second holder is of the first's sandbox.
    let twin = 1;
    let (fixture, mut holders) = restarted(twin)?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    let mut plain = fixture.client(2, b"plain")?;
    grant(&fixture, &mut holders, twin)?;
    assert_eq!(page(&fixture, &mut holders, 0, 0, false, 1)?, OK);
    for _ in 0..4 {
        assert_eq!(page(&fixture, &mut holders, twin, 0, true, 8)?, DELAY);
        assert_eq!(fixture.look_into(&mut plain, "d1")?, DELAY);
        owners.pass_for_test(Millis(45_000));
    }
    assert_eq!(page(&fixture, &mut holders, twin, 0, true, 8)?, DELAY);
    let table = crate::sync::lock(&owners.table)?;
    let of = OwnerId(owner(twin));
    let log = table.server.logs.iter().find(|log| log.owner == of);
    assert!(log.ok_or(SERVERFAULT)?.fenced.is_none());
    Ok(())
}

/// Audit 12 C1: names at a position no holder's log reaches are refused.
#[test]
fn names_far_past_the_mark_are_refused() -> Result<()> {
    let (fixture, mut holders) = restarted(1)?;
    let far = [1, 1_000_000_000_000].into_iter();
    assert_eq!(named(&fixture, &mut holders, 0, (0, true), far)?, INVAL);
    assert_eq!(page(&fixture, &mut holders, 0, 0, true, 2)?, OK);
    Ok(())
}

/// Audit 11 L11-3, on the lookup alone, so that looks can be counted: a chain of
/// folders each made in the one before, and creates under names that are
/// not there in the last of them, take one look each.
#[test]
fn a_large_send_is_looked_up_once_a_place() -> Result<()> {
    const CHAIN: u64 = 2_000;
    const DECOYS: u64 = 2_000;
    let lent = Obj::Held(ObjectId::new(&[1; 8]).ok_or(INVAL)?);
    let folder = |id: u64| {
        let parent = match id {
            1 => lent,
            _ => Obj::Made(id - 1),
        };
        vec![Place::Name {
            folder: parent,
            name: b"n",
        }]
    };
    let mut places: HashMap<u64, Vec<Place<'_>>> = (1..=CHAIN).map(|id| (id, folder(id))).collect();
    for id in CHAIN + 1..=CHAIN + DECOYS {
        places.insert(
            id,
            vec![Place::Name {
                folder: Obj::Made(CHAIN),
                name: b"decoy",
            }],
        );
    }
    let found = ObjectId::new(&[2; 8]).ok_or(INVAL)?;
    let mut resolved = HashMap::new();
    let mut looks = 0;
    find(&places, &mut resolved, |id, _, _| {
        looks += 1;
        Ok((id <= CHAIN).then_some(found))
    })?;
    assert_eq!(u64::try_from(resolved.len()).ok(), Some(CHAIN));
    assert_eq!(looks, CHAIN + DECOYS);
    Ok(())
}

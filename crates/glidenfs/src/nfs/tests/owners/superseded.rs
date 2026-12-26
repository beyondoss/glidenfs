//! A call that was checked on a connection its holder has since replaced, and
//! only then gets the log: nothing of it runs (audit 14 C14-1, N14-1). The
//! holder forgets what it had out on the old connection, so what it says
//! `known` on the new one frees ids such a call still names.
use super::{
    names::{owner as restarted_owner, restarted},
    told::sync_known,
    *,
};
use crate::{seam, status::STALE_CLIENT};
use std::{thread, time::Duration};

/// The same NFS client and session over another connection.
fn second_link(old: &Client) -> Client {
    let mut bindings = Bindings::default();
    bindings.principal.clone_from(&old.bindings.principal);
    bindings.pusher = Some(Arc::new(Calls::default()));
    Client {
        bindings,
        session: old.session,
        slot_serial: old.slot_serial,
    }
}

/// Send `number` on `old` and hold it, its connection checked, before it takes
/// its log; run `meanwhile`, which says HELLO on a newer connection; then let
/// it go. What `old` is answered.
fn overtaken<T: for<'a> Xdr<'a>>(
    fixture: &Fixture,
    old: &mut Client,
    number: u32,
    args: &Output,
    meanwhile: impl FnOnce() -> Result<()>,
) -> Result<Status> {
    let entered = Arc::new(seam::Gate::default());
    let release = Arc::new(seam::Gate::default());
    thread::scope(|scope| -> Result<Status> {
        // A failed assertion lets the held call go.
        let _release = release.opens_on_drop();
        let held = scope.spawn(|| -> Result<Status> {
            let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
            let _armed = seam::arm_before_log(move || {
                entered.open();
                release.wait(Duration::from_secs(60));
            });
            let mut results = Output::default();
            let answer: Answer<T> = fixture.call(old, number, args, &mut results)?;
            Ok(match answer {
                Answer::Done(_) => OK,
                Answer::Refused(status) | Answer::Failed { status, .. } => status,
            })
        });
        assert!(entered.wait(Duration::from_secs(30)), "never at its log");
        meanwhile()?;
        release.open();
        held.join().map_err(|_| SERVERFAULT)?
    })
}

/// APPLY of `change` as the entry `seq`.
fn entry(
    client: &Client,
    grant: wire::GrantId,
    seq: u64,
    change: wire::Change<'_>,
) -> Result<Output> {
    encoded(&wire::ApplyArgs {
        session: wire::SessionId(client.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(seq),
        },
        time: glidenfs_wire::attr::Time::default(),
        change,
    })
}

fn taken(fixture: &Fixture, client: &mut Client, args: &Output, seq: u64) -> Result<()> {
    let mut results = Output::default();
    let answer: Answer<wire::Apply> = fixture.call(client, procedure::APPLY, args, &mut results)?;
    assert!(
        matches!(answer, Answer::Done(wire::Apply::Taken(a)) if a.upto.seq.0 == seq),
        "{seq}: {answer:?}"
    );
    Ok(())
}

fn welcomed(fixture: &Fixture, client: &mut Client) -> Result<()> {
    let answer = fixture.hello(client, OWNER, 1)?;
    assert!(
        matches!(answer, Answer::Done(wire::Hello::Welcome { .. })),
        "{answer:?}"
    );
    Ok(())
}

/// One byte written to `file`.
fn write(file: wire::Object<'_>) -> wire::Change<'_> {
    wire::Change::Write {
        file,
        offset: 0,
        data: Bytes(b"x"),
    }
}

/// A write that names a file by id is overtaken by the SYNC that says the id
/// is no longer needed. It must not run: run, it fails as STALE, uses up its
/// position, and the holder's resend of it by handle is answered that it
/// failed.
#[test]
fn a_write_of_a_replaced_connection_does_not_run_after_the_new_ones_sync() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut old = owner(&fixture, &Arc::new(Calls::default()))?;
    let lent = fixture.lent_handle()?;
    let grant = fixture.grant_handle(&mut old, &lent)?.ok_or(ACCESS)?.grant;
    let create = wire::Change::Create {
        parent: wire::Object::Held {
            handle: Bytes(&lent),
        },
        name: Bytes(b"f"),
        id: wire::Made(1),
        new: wire::New::File {},
        mode: 0o644,
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    };
    let create = entry(&old, grant, 1, create)?;
    taken(&fixture, &mut old, &create, 1)?;
    let mut new = second_link(&old);
    let by_id = write(wire::Object::Created { id: wire::Made(1) });
    let by_id = entry(&old, grant, 2, by_id)?;
    let said = overtaken::<wire::Apply>(&fixture, &mut old, procedure::APPLY, &by_id, || {
        welcomed(&fixture, &mut new)?;
        sync_known(&fixture, &mut new, 1)
    })?;
    assert_eq!(said, STALE_CLIENT);

    let path = fixture.root.join("lent/f");
    let made = crate::volume::handle_for_test(&fixture.export.volume, &fs::File::open(&path)?)?;
    let by_handle = write(wire::Object::Held {
        handle: Bytes(&made),
    });
    let by_handle = entry(&new, grant, 2, by_handle)?;
    taken(&fixture, &mut new, &by_handle, 2)?;
    assert_eq!(fs::read(path)?, b"x");
    Ok(())
}

/// SYNC, which frees ids itself, and ADOPT, which looks opens up by them, are
/// fenced under the log too.
#[test]
fn a_sync_or_adopt_of_a_replaced_connection_is_refused() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut old = owner(&fixture, &Arc::new(Calls::default()))?;
    let lent = fixture.lent_handle()?;
    let grant = fixture.grant_handle(&mut old, &lent)?.ok_or(ACCESS)?.grant;
    let session = wire::SessionId(old.session);

    let mut new = second_link(&old);
    let sync = encoded(&wire::SyncArgs {
        session,
        upto: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(0),
        },
        known: wire::Seq(0),
    })?;
    let said = overtaken::<wire::Synced>(&fixture, &mut old, procedure::SYNC, &sync, || {
        welcomed(&fixture, &mut new)
    })?;
    assert_eq!(said, STALE_CLIENT, "SYNC");

    let mut newer = second_link(&new);
    let adopt = encoded(&wire::AdoptArgs {
        session,
        grant,
        opens: wire::List::default(),
        locks: wire::List::default(),
    })?;
    let said = overtaken::<wire::Adopted>(&fixture, &mut new, procedure::ADOPT, &adopt, || {
        welcomed(&fixture, &mut newer)
    })?;
    assert_eq!(said, STALE_CLIENT, "ADOPT");
    Ok(())
}

/// NAMES too: a page left over from the replaced connection would start the
/// new one's pages again.
#[test]
fn names_of_a_replaced_connection_are_refused() -> Result<()> {
    let (fixture, mut holders) = restarted(1)?;
    let old = holders.first_mut().ok_or(SERVERFAULT)?;
    let mut new = second_link(old);
    let page = encoded(&wire::NamesArgs {
        session: wire::SessionId(old.session),
        before: 0,
        last: false,
        names: wire::List::default(),
    })?;
    let said = overtaken::<wire::NamesMade>(&fixture, old, procedure::NAMES, &page, || {
        let answer = fixture.hello(&mut new, restarted_owner(0), 1)?;
        assert!(
            matches!(answer, Answer::Done(wire::Hello::Restarted { .. })),
            "{answer:?}"
        );
        Ok(())
    })?;
    assert_eq!(said, STALE_CLIENT);
    Ok(())
}

//! A call that was checked on a connection its holder has since replaced, and
//! only then gets the log: nothing of it runs (audit 14 C14-1, N14-1). What the
//! holder sends on the new one moves the window past ids such a call names.
use super::*;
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

/// Make `call` on `old` and hold it, its connection checked, before it takes
/// its log; run `meanwhile`, which says HELLO on a newer connection; then let
/// it go. What `old` is answered.
fn overtaken(
    old: &mut Client,
    call: impl FnOnce(&mut Client) -> Result<Status> + Send,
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
            call(old)
        });
        assert!(entered.wait(Duration::from_secs(30)), "never at its log");
        meanwhile()?;
        release.open();
        held.join().map_err(|_| SERVERFAULT)?
    })
}

fn status<T>(answer: Answer<T>) -> Status {
    match answer {
        Answer::Done(_) => OK,
        Answer::Refused(status) | Answer::Failed { status, .. } => status,
    }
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
        redo: wire::Redo::Run {},
    })
}

fn taken(fixture: &Fixture, client: &mut Client, args: &Output, seq: u64) -> Result<()> {
    let mut results = Output::default();
    let answer: Answer<wire::Apply> = fixture.call(client, procedure::APPLY, args, &mut results)?;
    assert!(
        matches!(answer, Answer::Done(wire::Apply::Taken(ref a)) if a.upto.seq.0 == seq),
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

/// A write that names a file by id is overtaken by a HELLO. It must not run:
/// run late, it may find its id gone, use up its position and end the log, and
/// the holder's resend of it by handle is answered that it failed.
#[test]
fn a_write_of_a_replaced_connection_does_not_run_after_the_new_ones_hello() -> Result<()> {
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
    let send = |old: &mut Client| {
        let mut results = Output::default();
        let answer: Answer<wire::Apply> =
            fixture.call(old, procedure::APPLY, &by_id, &mut results)?;
        Ok(status(answer))
    };
    let said = overtaken(&mut old, send, || welcomed(&fixture, &mut new))?;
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

/// ADOPT, which looks opens up by ids, and FIND are fenced under the log too.
#[test]
fn an_adopt_or_find_of_a_replaced_connection_is_refused() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut old = owner(&fixture, &Arc::new(Calls::default()))?;
    let lent = fixture.lent_handle()?;
    let grant = fixture.grant_handle(&mut old, &lent)?.ok_or(ACCESS)?.grant;
    let session = wire::SessionId(old.session);

    let mut new = second_link(&old);
    let adopt = encoded(&wire::AdoptArgs {
        session,
        grant,
        opens: wire::List::default(),
        locks: wire::List::default(),
    })?;
    let send = |old: &mut Client| {
        let mut results = Output::default();
        let answer: Answer<wire::Adopted> =
            fixture.call(old, procedure::ADOPT, &adopt, &mut results)?;
        Ok(status(answer))
    };
    let said = overtaken(&mut old, send, || welcomed(&fixture, &mut new))?;
    assert_eq!(said, STALE_CLIENT, "ADOPT");

    let mut newer = second_link(&new);
    let find = encoded(&wire::FindArgs {
        session,
        items: wire::List::default(),
    })?;
    let send = |new: &mut Client| {
        let mut results = Output::default();
        let answer: Answer<wire::Found> =
            fixture.call(new, procedure::FIND, &find, &mut results)?;
        Ok(status(answer))
    };
    let said = overtaken(&mut new, send, || welcomed(&fixture, &mut newer))?;
    assert_eq!(said, STALE_CLIENT, "FIND");
    Ok(())
}

/// RELEASE takes the log like APPLY, so the check that no change runs and the
/// give-back are one step: one of a replaced connection gives nothing back.
#[test]
fn a_release_of_a_replaced_connection_is_refused() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut old = owner(&fixture, &Arc::new(Calls::default()))?;
    let grant = fixture.grant(&mut old)?.ok_or(ACCESS)?.grant;
    let mut new = second_link(&old);
    let args = encoded(&wire::ReleaseArgs {
        session: wire::SessionId(old.session),
        grant,
    })?;
    let send = |old: &mut Client| {
        let mut results = Output::default();
        let answer: Answer<wire::Released> =
            fixture.call(old, procedure::RELEASE, &args, &mut results)?;
        Ok(status(answer))
    };
    let said = overtaken(&mut old, send, || welcomed(&fixture, &mut new))?;
    assert_eq!(said, STALE_CLIENT);
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    assert_eq!(crate::sync::lock(&owners.table)?.server.grants.len(), 1);
    Ok(())
}

/// A grant that ends while a FIND waits for its log is not looked in: the
/// folder may be another's by then.
#[test]
fn a_find_looks_only_in_what_is_lent_once_it_has_its_log() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut client = owner(&fixture, &Arc::new(Calls::default()))?;
    let lent = fixture.lent_handle()?;
    let grant = fixture
        .grant_handle(&mut client, &lent)?
        .ok_or(ACCESS)?
        .grant;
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
    let create = entry(&client, grant, 1, create)?;
    taken(&fixture, &mut client, &create, 1)?;
    let args = encoded(&wire::FindArgs {
        session: wire::SessionId(client.session),
        items: wire::List::new(vec![wire::Sought {
            id: wire::Made(1),
            new: wire::New::File {},
            places: wire::List::new(vec![wire::Place::In {
                folder: Bytes(&lent),
                name: Bytes(b"f"),
            }])
            .ok_or(SERVERFAULT)?,
            handles: wire::List::new(Vec::new()).ok_or(SERVERFAULT)?,
        }])
        .ok_or(SERVERFAULT)?,
    })?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    let entered = Arc::new(seam::Gate::default());
    let release = Arc::new(seam::Gate::default());
    let found = thread::scope(|scope| -> Result<bool> {
        let _release = release.opens_on_drop();
        let held = scope.spawn(|| -> Result<bool> {
            let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
            let _armed = seam::arm_before_log(move || {
                entered.open();
                release.wait(Duration::from_secs(60));
            });
            let mut results = Output::default();
            let answer: Answer<wire::Found> =
                fixture.call(&mut client, procedure::FIND, &args, &mut results)?;
            let Answer::Done(answer) = answer else {
                return Err(SERVERFAULT);
            };
            Ok(answer.handles.iter().any(Option::is_some))
        });
        assert!(entered.wait(Duration::from_secs(30)), "never at its log");
        // As any end of the grant leaves the table.
        crate::sync::lock(&owners.table)?.server.grants.clear();
        release.open();
        held.join().map_err(|_| SERVERFAULT)?
    })?;
    assert!(!found, "looked in a folder no longer lent");
    Ok(())
}

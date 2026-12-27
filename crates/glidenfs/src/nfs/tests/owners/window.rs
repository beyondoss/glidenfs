//! How long the server keeps what an owner's id is, and what HELLO answers
//! after a restart.
use super::*;
use crate::status::STALE;
use glidenfs_kernels::ownership::window::WINDOW;

/// APPLY of `change` as the entry `seq`, run as sent.
fn apply(
    fixture: &Fixture,
    holder: &mut Client,
    grant: wire::GrantId,
    seq: u64,
    change: wire::Change<'_>,
) -> Result<Status> {
    let args = encoded(&wire::ApplyArgs {
        session: wire::SessionId(holder.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(seq),
        },
        time: glidenfs_wire::attr::Time::default(),
        change,
        redo: wire::Redo::Run {},
    })?;
    let mut results = Output::default();
    let answer: Answer<wire::Apply> =
        fixture.call(holder, procedure::APPLY, &args, &mut results)?;
    Ok(match answer {
        Answer::Done(wire::Apply::Taken(taken)) if taken.upto.seq.0 == seq => OK,
        Answer::Refused(status) | Answer::Failed { status, .. } => status,
        Answer::Done(_) => SERVERFAULT,
    })
}

fn create<'a>(
    parent: wire::Object<'a>,
    name: &'a [u8],
    id: u64,
    new: wire::New<'a>,
) -> wire::Change<'a> {
    wire::Change::Create {
        parent,
        name: Bytes(name),
        id: wire::Made(id),
        new,
        mode: 0o755,
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    }
}

/// The last entry that may name a create by its id finds it, and the one after
/// finds it gone: the server keeps an id a window of positions and no longer.
#[test]
fn an_id_is_kept_a_window_and_no_longer() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut holder = owner(&fixture, &Arc::new(Calls::default()))?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let lent = fixture.lent_handle()?;
    let lent = wire::Object::Held {
        handle: Bytes(&lent),
    };
    let folder = create(lent, b"d", 1, wire::New::Folder {});
    assert_eq!(apply(&fixture, &mut holder, grant, 1, folder)?, OK);
    for seq in 2..=WINDOW {
        let skipped = wire::Change::Skipped {};
        assert_eq!(apply(&fixture, &mut holder, grant, seq, skipped)?, OK);
    }
    let by_id = wire::Object::Created { id: wire::Made(1) };
    let last = create(by_id, b"in", 2, wire::New::File {});
    assert_eq!(apply(&fixture, &mut holder, grant, WINDOW + 1, last)?, OK);
    let past = create(by_id, b"out", 3, wire::New::File {});
    assert_eq!(
        apply(&fixture, &mut holder, grant, WINDOW + 2, past)?,
        STALE
    );
    assert!(fixture.root.join("lent/d/in").exists());
    assert!(!fixture.root.join("lent/d/out").exists());
    Ok(())
}

/// A holder that did not read the answer to a create sends it again, and is
/// told what it made: nothing runs twice.
#[test]
fn a_create_sent_again_is_answered_with_what_it_made() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut holder = owner(&fixture, &Arc::new(Calls::default()))?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let lent = fixture.lent_handle()?;
    let lent = wire::Object::Held {
        handle: Bytes(&lent),
    };
    let args = encoded(&wire::ApplyArgs {
        session: wire::SessionId(holder.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(1),
        },
        time: glidenfs_wire::attr::Time::default(),
        change: create(lent, b"f", 1, wire::New::File {}),
        redo: wire::Redo::Run {},
    })?;
    for _ in 0..2 {
        let mut results = Output::default();
        let answer: Answer<wire::Apply> =
            fixture.call(&mut holder, procedure::APPLY, &args, &mut results)?;
        let Answer::Done(wire::Apply::Taken(taken)) = answer else {
            return Err(SERVERFAULT);
        };
        let made: Vec<(u64, Vec<u8>)> = taken
            .made
            .iter()
            .map(|known| (known.id.0, known.handle.0.to_vec()))
            .collect();
        assert_eq!(made, [(1, fixture.handle_of("lent/f")?)]);
        assert_eq!(taken.upto.seq.0, 1);
    }
    Ok(())
}

/// The server's instance and its mark, from HELLO.
fn greeted(fixture: &Fixture, client: &mut Client) -> Result<(u64, Option<wire::Seq>)> {
    let answer = fixture.hello(client, OWNER, 1)?;
    let Answer::Done(wire::Hello::Welcome { instance, mark, .. }) = answer else {
        return Err(SERVERFAULT);
    };
    Ok((instance, mark))
}

/// After a restart HELLO answers the mark as it found it, the same however far
/// the changes since have moved it, and another instance after every start.
#[test]
fn hello_answers_one_mark_and_the_instance() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let mut holder = owner(&fixture, &Arc::new(Calls::default()))?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let lent = fixture.lent_handle()?;
    let lent = wire::Object::Held {
        handle: Bytes(&lent),
    };
    let (first, mark) = greeted(&fixture, &mut holder)?;
    assert_eq!(mark, None, "not restarted");
    let private = fixture.root.with_extension("private");
    fixture.export.owners = None;
    fixture.export.owners = Some(Box::new(owners(&private, &fixture.root)?));
    let mut again = fixture.client(1, b"holder")?;
    again.bindings.pusher = Some(Arc::new(Calls::default()));
    let (second, mark) = greeted(&fixture, &mut again)?;
    assert_ne!(first, second);
    assert_eq!(mark, Some(wire::Seq(0)));
    // A name used twice starts a batch, which moves the mark.
    let file = create(lent, b"f", 1, wire::New::File {});
    assert_eq!(apply(&fixture, &mut again, grant, 1, file)?, OK);
    let remove = wire::Change::Remove {
        parent: lent,
        name: Bytes(b"f"),
        directory: false,
        keep: None,
    };
    assert_eq!(apply(&fixture, &mut again, grant, 2, remove)?, OK);
    assert_eq!(greeted(&fixture, &mut again)?, (second, mark));
    fixture.export.owners = None;
    fixture.export.owners = Some(Box::new(owners(&private, &fixture.root)?));
    let mut last = fixture.client(1, b"holder")?;
    last.bindings.pusher = Some(Arc::new(Calls::default()));
    let (third, mark) = greeted(&fixture, &mut last)?;
    assert_ne!(second, third);
    assert_eq!(mark, Some(wire::Seq(1)), "read anew");
    Ok(())
}

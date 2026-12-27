//! FIND answers what a log made, looked for only inside the folders lent to
//! the caller, and by handles the caller had.
use super::*;
use crate::status::INVAL;

struct Holder {
    fixture: Fixture,
    client: Client,
}

impl Holder {
    /// The handles found, in order, or the status refused.
    fn find(&mut self, items: Vec<wire::Sought<'_>>) -> Result<Vec<Option<Vec<u8>>>> {
        let args = encoded(&wire::FindArgs {
            session: wire::SessionId(self.client.session),
            items: wire::List::new(items).ok_or(INVAL)?,
        })?;
        let mut results = Output::default();
        let answer: Answer<wire::Found> =
            self.fixture
                .call(&mut self.client, procedure::FIND, &args, &mut results)?;
        match answer {
            Answer::Done(found) => Ok(found
                .handles
                .iter()
                .map(|handle| handle.map(|handle| handle.0.to_vec()))
                .collect()),
            Answer::Refused(status) | Answer::Failed { status, .. } => Err(status),
        }
    }
}

fn sought<'a>(
    id: u64,
    new: wire::New<'a>,
    places: Vec<wire::Place<'a>>,
    handles: Vec<&'a [u8]>,
) -> Result<wire::Sought<'a>> {
    Ok(wire::Sought {
        id: wire::Made(id),
        new,
        places: wire::List::new(places).ok_or(INVAL)?,
        handles: wire::List::new(handles.into_iter().map(Bytes).collect()).ok_or(INVAL)?,
    })
}

fn within<'a>(folder: &'a [u8], name: &'a [u8]) -> wire::Place<'a> {
    wire::Place::In {
        folder: Bytes(folder),
        name: Bytes(name),
    }
}

/// A holder lent `lent` alone, having made `d` in it and `d/f`.
fn made() -> Result<(Holder, Vec<u8>)> {
    let fixture = Fixture::new()?;
    let mut client = owner(&fixture, &Arc::new(Calls::default()))?;
    let grant = fixture.grant(&mut client)?.ok_or(ACCESS)?.grant;
    let lent = fixture.lent_handle()?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    let chain = fixture
        .export
        .volume
        .folder_chain(&fixture.export.core, &lent)?;
    crate::sync::lock(&owners.table)?
        .server
        .grants
        .iter_mut()
        .for_each(|g| g.node = chain.clone());
    let changes = [
        (
            wire::Object::Held {
                handle: Bytes(&lent),
            },
            b"d".as_slice(),
            wire::New::Folder {},
        ),
        (
            wire::Object::Created { id: wire::Made(1) },
            b"f".as_slice(),
            wire::New::File {},
        ),
    ];
    for ((parent, name, new), seq) in changes.into_iter().zip(1..) {
        let args = encoded(&wire::ApplyArgs {
            session: wire::SessionId(client.session),
            grant,
            at: wire::Position {
                boot: wire::Boot(1),
                seq: wire::Seq(seq),
            },
            time: glidenfs_wire::attr::Time::default(),
            change: wire::Change::Create {
                parent,
                name: Bytes(name),
                id: wire::Made(seq),
                new,
                mode: 0o755,
                uid: rustix::process::geteuid().as_raw(),
                gid: rustix::process::getegid().as_raw(),
            },
            redo: wire::Redo::Run {},
        })?;
        let mut results = Output::default();
        let answer: Answer<wire::Apply> =
            fixture.call(&mut client, procedure::APPLY, &args, &mut results)?;
        assert!(
            matches!(answer, Answer::Done(wire::Apply::Taken(_))),
            "{answer:?}"
        );
    }
    Ok((Holder { fixture, client }, lent))
}

#[test]
fn what_a_log_made_is_found_where_it_is_or_by_a_handle_it_had() -> Result<()> {
    let (mut holder, lent) = made()?;
    let folder = holder.fixture.handle_of("lent/d")?;
    let file = holder.fixture.handle_of("lent/d/f")?;
    let found = holder.find(vec![
        sought(1, wire::New::Folder {}, vec![within(&lent, b"d")], vec![])?,
        sought(
            2,
            wire::New::File {},
            vec![wire::Place::Under {
                item: 0,
                name: Bytes(b"f"),
            }],
            vec![],
        )?,
    ])?;
    assert_eq!(found, [Some(folder.clone()), Some(file.clone())]);
    // Nowhere it has been: the handle it had says where it is. A handle of
    // something else does not.
    let found = holder.find(vec![
        sought(
            2,
            wire::New::File {},
            vec![within(&lent, b"gone")],
            vec![&file],
        )?,
        sought(2, wire::New::File {}, vec![], vec![&folder])?,
        sought(7, wire::New::File {}, vec![], vec![&file])?,
    ])?;
    assert_eq!(found, [Some(file), None, None]);
    // An item names only an earlier one.
    let own = wire::Place::Under {
        item: 0,
        name: Bytes(b"f"),
    };
    assert_eq!(
        holder.find(vec![sought(2, wire::New::File {}, vec![own], vec![])?]),
        Err(INVAL)
    );
    Ok(())
}

#[test]
fn find_looks_only_in_lent_folders() -> Result<()> {
    let (mut holder, lent) = made()?;
    let file = holder.fixture.handle_of("lent/d/f")?;
    fs::rename(
        holder.fixture.root.join("lent/d/f"),
        holder.fixture.root.join("out"),
    )?;
    let root = fs::File::open(&holder.fixture.root)?;
    let root = crate::volume::handle_for_test(&holder.fixture.export.volume, &root)?;
    let there = || sought(2, wire::New::File {}, vec![within(&root, b"out")], vec![]);
    assert_eq!(holder.find(vec![there()?])?, [None]);
    fs::rename(
        holder.fixture.root.join("out"),
        holder.fixture.root.join("lent/out"),
    )?;
    let here = sought(2, wire::New::File {}, vec![within(&lent, b"out")], vec![])?;
    assert_eq!(holder.find(vec![here])?, [Some(file)]);
    Ok(())
}

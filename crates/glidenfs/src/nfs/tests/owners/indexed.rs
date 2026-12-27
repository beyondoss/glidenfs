//! A file with no known folder, several names or one never looked up, takes
//! back only the grants whose folder's index may hold it.
use super::*;
use std::os::unix::fs::MetadataExt;

/// GETATTR by handle: no LOOKUP places the file first.
fn stat(fixture: &Fixture, client: &mut Client, handle: &[u8]) -> Result<Status> {
    client.slot_serial += 1;
    let mut call = Output::default();
    call.words(&[0, 1, 3, 53]);
    call.0.extend_from_slice(&client.session);
    call.words(&[client.slot_serial, 0, 0, 0, 22]);
    call.opaque(handle)?;
    call.words(&[9, 1, 2]);
    let mut reply = Output::default();
    let mut context = Compound::new(call.0.len() + 64, &mut client.bindings);
    compound(
        &mut Input(&call.0),
        &mut reply,
        &fixture.export,
        &mut context,
    )?;
    Ok(Status(Input(&reply.0).word()?))
}

fn handle(fixture: &Fixture, path: &str) -> Result<Vec<u8>> {
    let file = fs::File::open(fixture.root.join(path))?;
    Ok(crate::volume::handle_for_test(
        &fixture.export.volume,
        &file,
    )?)
}

struct Lent {
    fixture: Fixture,
    calls: Arc<Calls>,
    holder: Client,
    plain: Client,
}

/// `v000/lent` alone can be lent, and `a`, `b` are one file outside it.
fn outside(most: Option<usize>) -> Result<Lent> {
    outside_on(Fixture::new()?, most)
}

/// [`outside`] on a volume with room to lend one sandbox many folders: a
/// sandbox's grants keep at most half of what is free, which on the usual
/// volume is two or three.
fn outside_with_room(most: Option<usize>) -> Result<Lent> {
    let disk = crate::volume::ext4::Ext4::sized(96 << 30)?;
    let mut fixture = Fixture::within(&disk.export(), None)?;
    fixture._disk = Some(disk);
    outside_on(fixture, most)
}

fn outside_on(fixture: Fixture, most: Option<usize>) -> Result<Lent> {
    fs::write(fixture.root.join("a"), b"")?;
    fs::hard_link(fixture.root.join("a"), fixture.root.join("b"))?;
    let calls = Arc::new(Calls::default());
    let holder = owner(&fixture, &calls)?;
    let plain = fixture.client(2, b"plain")?;
    let owners = fixture.export.owners.as_deref().ok_or(SERVERFAULT)?;
    let root = fs::metadata(&fixture.root)?.ino();
    owners.keep_from_lending_for_test(vec![glidenfs_kernels::ownership::NodeId(root)]);
    if let Some(most) = most {
        crate::sync::lock(&owners.table)?.indexes.most = most;
    }
    Ok(Lent {
        fixture,
        calls,
        holder,
        plain,
    })
}

impl Lent {
    /// The first request on an unknown file, with nothing lent yet: from then
    /// on a grant is indexed.
    fn ask(&mut self, path: &str) -> Result<Status> {
        let handle = handle(&self.fixture, path)?;
        stat(&self.fixture, &mut self.plain, &handle)
    }

    fn grant(&mut self) -> Result<wire::GrantId> {
        let granted = self.fixture.grant(&mut self.holder)?.ok_or(ACCESS)?;
        assert_eq!(granted.node.len(), 2, "lent/ and not the root");
        Ok(granted.grant)
    }

    fn recalled(&self) -> bool {
        self.calls
            .0
            .lock()
            .is_ok_and(|calls| calls.iter().any(|c| matches!(c, Call::Recall(_))))
    }
}

#[test]
fn a_hard_linked_file_outside_recalls_nobody() -> Result<()> {
    let mut lent = outside(None)?;
    assert_eq!(lent.ask("a")?, OK);
    lent.grant()?;
    for _ in 0..3 {
        assert_eq!(lent.ask("a")?, OK);
    }
    assert!(!lent.recalled());
    Ok(())
}

#[test]
fn a_file_with_a_name_under_the_grant_recalls_it() -> Result<()> {
    let mut lent = outside(None)?;
    fs::hard_link(
        lent.fixture.root.join("a"),
        lent.fixture.root.join("lent/in"),
    )?;
    assert_eq!(lent.ask("a")?, OK);
    lent.grant()?;
    assert_eq!(lent.ask("b")?, DELAY);
    assert!(lent.recalled());
    Ok(())
}

/// One name, never looked up: its folder is not remembered.
#[test]
fn a_file_of_a_forgotten_folder_is_told_apart() -> Result<()> {
    let mut lent = outside(None)?;
    fs::write(lent.fixture.root.join("alone"), b"")?;
    fs::write(lent.fixture.root.join("lent/in"), b"")?;
    assert_eq!(lent.ask("alone")?, OK);
    lent.grant()?;
    assert_eq!(lent.ask("alone")?, OK);
    assert!(!lent.recalled());
    assert_eq!(lent.ask("lent/in")?, DELAY);
    Ok(())
}

/// No walk before the first unknown file: that one is as before.
#[test]
fn a_grant_not_indexed_is_taken_back() -> Result<()> {
    let mut lent = outside(None)?;
    lent.grant()?;
    assert_eq!(lent.ask("a")?, DELAY);
    assert!(lent.recalled());
    Ok(())
}

#[test]
fn a_folder_over_the_cap_is_taken_back() -> Result<()> {
    let mut lent = outside(Some(2))?;
    for name in ["x", "y", "z"] {
        fs::write(lent.fixture.root.join("lent").join(name), b"")?;
    }
    assert_eq!(lent.ask("a")?, OK);
    lent.grant()?;
    assert_eq!(lent.ask("a")?, DELAY);
    Ok(())
}

/// What the holder's log makes is in the index.
#[test]
fn a_file_the_log_made_recalls_its_grant() -> Result<()> {
    let mut lent = outside(None)?;
    assert_eq!(lent.ask("a")?, OK);
    let grant = lent.grant()?;
    let folder = lent.fixture.lent_handle()?;
    let args = wire::ApplyArgs {
        session: wire::SessionId(lent.holder.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(1),
        },
        time: glidenfs_wire::attr::Time::default(),
        change: wire::Change::Create {
            parent: wire::Object::Held {
                handle: Bytes(&folder),
            },
            name: Bytes(b"made"),
            id: wire::Made(1),
            new: wire::New::File {},
            mode: 0o644,
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        },
        redo: wire::Redo::Run {},
    };
    let mut results = Output::default();
    let answer: Answer<wire::Apply> = lent.fixture.call(
        &mut lent.holder,
        procedure::APPLY,
        &encoded(&args)?,
        &mut results,
    )?;
    assert!(matches!(answer, Answer::Done(wire::Apply::Taken(_))));
    fs::hard_link(
        lent.fixture.root.join("lent/made"),
        lent.fixture.root.join("out"),
    )?;
    assert_eq!(lent.ask("out")?, DELAY);
    Ok(())
}

/// Plain `mkdir made` in `v000/<folder>`.
fn make(fixture: &Fixture, client: &mut Client, folder: &[u8]) -> Result<Status> {
    client.slot_serial += 1;
    let mut call = Output::default();
    call.words(&[0, 1, 5, 53]);
    call.0.extend_from_slice(&client.session);
    call.words(&[client.slot_serial, 0, 0, 0, 24, 15]);
    call.opaque(b"v000")?;
    call.word(15);
    call.opaque(folder)?;
    // CREATE of a directory, with no attributes.
    call.words(&[6, 2]);
    call.opaque(b"made")?;
    call.words(&[0, 0]);
    let mut reply = Output::default();
    let mut context = Compound::new(call.0.len() + 64, &mut client.bindings);
    compound(
        &mut Input(&call.0),
        &mut reply,
        &fixture.export,
        &mut context,
    )?;
    Ok(Status(Input(&reply.0).word()?))
}

/// A holder's plain name costs it the index of the folder it lands in only.
#[test]
fn a_plain_name_outside_the_folder_keeps_the_index() -> Result<()> {
    let mut lent = outside(None)?;
    fs::create_dir(lent.fixture.root.join("shared"))?;
    assert_eq!(lent.ask("a")?, OK);
    lent.grant()?;
    assert_eq!(make(&lent.fixture, &mut lent.holder, b"shared")?, OK);
    assert_eq!(lent.ask("a")?, OK);
    assert!(!lent.recalled());
    assert_eq!(make(&lent.fixture, &mut lent.holder, b"lent")?, OK);
    assert_eq!(lent.ask("a")?, DELAY);
    assert!(lent.recalled());
    Ok(())
}

/// A grant to `client` of a new folder of `files` files.
fn grant_new(
    fixture: &Fixture,
    client: &mut Client,
    name: &str,
    files: usize,
) -> Result<wire::GrantId> {
    let folder = fixture.root.join(name);
    fs::create_dir(&folder)?;
    for file in 0..files {
        fs::write(folder.join(file.to_string()), b"")?;
    }
    let handle = handle(fixture, name)?;
    let granted = fixture.grant_handle(client, &handle)?;
    Ok(granted.ok_or(ACCESS)?.grant)
}

impl Lent {
    /// The holder of another sandbox, and what it is called with.
    fn second(&self) -> Result<(Client, Arc<Calls>)> {
        let calls = Arc::new(Calls::default());
        let mut client = self.fixture.client(3, b"second")?;
        client.bindings.pusher = Some(Arc::clone(&calls) as Arc<dyn Pusher>);
        self.fixture.hello(&mut client, 8 << 64, 1)?;
        Ok((client, calls))
    }
}

fn recalls(calls: &Calls) -> Vec<Call> {
    let Ok(calls) = calls.0.lock() else {
        return Vec::new();
    };
    let recall = |c: &&Call| matches!(c, Call::Recall(_));
    calls.iter().filter(recall).copied().collect()
}

/// Small folders do not use up the others' indexes by their number.
#[test]
fn many_small_folders_leave_another_sandbox_its_index() -> Result<()> {
    let mut lent = outside_with_room(None)?;
    assert_eq!(lent.ask("a")?, OK);
    for n in 0..8 {
        grant_new(&lent.fixture, &mut lent.holder, &format!("d{n}"), 0)?;
    }
    let (mut second, theirs) = lent.second()?;
    grant_new(&lent.fixture, &mut second, "theirs", 1)?;
    assert_eq!(lent.ask("a")?, OK);
    assert!(!lent.recalled());
    assert!(recalls(&theirs).is_empty());
    Ok(())
}

/// One sandbox has at most half of the budget: its grant past that is taken
/// back and counted, and another's is still told apart.
#[test]
fn one_sandbox_has_at_most_half_of_the_index_budget() -> Result<()> {
    // A budget of 16 inodes, 8 of them a sandbox's.
    let mut lent = outside_with_room(Some(2))?;
    assert_eq!(lent.ask("a")?, OK);
    let mut granted = Vec::new();
    for n in 0..5 {
        let name = format!("d{n}");
        granted.push(grant_new(&lent.fixture, &mut lent.holder, &name, 2)?);
    }
    let (mut second, theirs) = lent.second()?;
    grant_new(&lent.fixture, &mut second, "theirs", 2)?;
    assert_eq!(lent.ask("a")?, DELAY);
    let last = granted.last().ok_or(ACCESS)?.0;
    assert_eq!(recalls(&lent.calls), [Call::Recall(last)]);
    assert!(recalls(&theirs).is_empty());
    let owners = lent.fixture.export.owners.as_deref().ok_or(SERVERFAULT)?;
    assert_eq!(crate::sync::lock(&owners.table)?.indexes.refused.get(), 1);
    Ok(())
}

/// One change of the holder's log under `grant`.
fn apply(lent: &mut Lent, grant: wire::GrantId, seq: u64, change: wire::Change<'_>) -> Result<()> {
    let args = wire::ApplyArgs {
        session: wire::SessionId(lent.holder.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(seq),
        },
        time: glidenfs_wire::attr::Time::default(),
        change,
        redo: wire::Redo::Run {},
    };
    let mut results = Output::default();
    let answer: Answer<wire::Apply> = lent.fixture.call(
        &mut lent.holder,
        procedure::APPLY,
        &encoded(&args)?,
        &mut results,
    )?;
    assert!(
        matches!(answer, Answer::Done(wire::Apply::Taken(_))),
        "{answer:?}"
    );
    Ok(())
}

fn held(handle: &[u8]) -> wire::Object<'_> {
    wire::Object::Held {
        handle: Bytes(handle),
    }
}

fn inode(lent: &Lent, path: &str) -> Result<u64> {
    Ok(fs::symlink_metadata(lent.fixture.root.join(path))?.ino())
}

/// Every inode under `folder`, as it is on the disk.
fn under(folder: &std::path::Path, found: &mut Vec<u64>) -> Result<()> {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let metadata = entry.metadata()?;
        found.push(metadata.ino());
        if metadata.is_dir() {
            under(&entry.path(), found)?;
        }
    }
    Ok(())
}

fn listed(lent: &Lent, grant: wire::GrantId) -> Result<(bool, std::collections::HashSet<u64>)> {
    let owners = lent.fixture.export.owners.as_deref().ok_or(SERVERFAULT)?;
    let table = crate::sync::lock(&owners.table)?;
    table.indexes.listed(grant.0).ok_or(SERVERFAULT)
}

/// A grant of `lent`, walked one folder a step, of which the first is done: it
/// read `lent` itself and nothing below.
fn walking() -> Result<(Lent, wire::GrantId)> {
    let mut lent = outside(None)?;
    for n in 0..4 {
        let folder = lent.fixture.root.join(format!("lent/d{n}"));
        fs::create_dir(&folder)?;
        fs::write(folder.join("f"), b"")?;
    }
    fs::create_dir(lent.fixture.root.join("lent/d0/sub"))?;
    fs::write(lent.fixture.root.join("lent/d0/sub/deep"), b"")?;
    let owners = lent.fixture.export.owners.as_deref().ok_or(SERVERFAULT)?;
    crate::sync::lock(&owners.table)?.indexes.slice = 1;
    assert_eq!(lent.ask("a")?, OK);
    let grant = lent.grant()?;
    assert!(!listed(&lent, grant)?.0);
    Ok((lent, grant))
}

/// A step of the walk with `change` applied between its read and its end.
fn step_across(
    lent: &mut Lent,
    grant: wire::GrantId,
    seq: u64,
    change: wire::Change<'_>,
) -> Result<()> {
    let owners = lent.fixture.export.owners.as_deref().ok_or(SERVERFAULT)?;
    let only = Some(glidenfs_kernels::ownership::GrantId(grant.0));
    let mut step = owners.walk_begin(only)?.ok_or(SERVERFAULT)?;
    let walked = owners.walk_read(&lent.fixture.export, &mut step);
    apply(lent, grant, seq, change)?;
    let owners = lent.fixture.export.owners.as_deref().ok_or(SERVERFAULT)?;
    owners.walk_end(&step, walked)?;
    whole_means_all(lent, grant)
}

/// A complete index names every inode under the folder.
fn whole_means_all(lent: &Lent, grant: wire::GrantId) -> Result<()> {
    let (complete, inodes) = listed(lent, grant)?;
    if complete {
        let mut there = Vec::new();
        under(&lent.fixture.root.join("lent"), &mut there)?;
        for inode in there {
            assert!(inodes.contains(&inode), "inode {inode} is not listed");
        }
    }
    Ok(())
}

fn finish(lent: &Lent, grant: wire::GrantId) -> Result<()> {
    let owners = lent.fixture.export.owners.as_deref().ok_or(SERVERFAULT)?;
    let only = Some(glidenfs_kernels::ownership::GrantId(grant.0));
    for _ in 0..16 {
        owners.build_index(&lent.fixture.export, only);
        whole_means_all(lent, grant)?;
    }
    assert!(listed(lent, grant)?.0, "the walk did not end");
    Ok(())
}

/// The log changes names while the walk is under way, and after it.
#[test]
fn the_index_keeps_up_with_the_log() -> Result<()> {
    let (mut lent, grant) = walking()?;
    let folder = lent.fixture.lent_handle()?;
    let d0 = handle(&lent.fixture, "lent/d0")?;
    let d1 = handle(&lent.fixture, "lent/d1")?;
    let create = |name, id| wire::Change::Create {
        parent: held(&folder),
        name: Bytes(name),
        id: wire::Made(id),
        new: wire::New::File {},
        mode: 0o644,
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    };
    // Out of a folder not read into one that was: only the log can list it.
    let rename = wire::Change::Rename {
        from: held(&d0),
        old: Bytes(b"f"),
        to: held(&folder),
        new: Bytes(b"moved"),
        keep: None,
    };
    apply(&mut lent, grant, 1, rename)?;
    step_across(&mut lent, grant, 2, create(b"made", 1))?;
    step_across(&mut lent, grant, 3, create(b"twice", 3))?;
    let link = wire::Change::Link {
        object: wire::Object::Created { id: wire::Made(3) },
        parent: held(&folder),
        name: Bytes(b"linked"),
    };
    step_across(&mut lent, grant, 4, link)?;
    apply(&mut lent, grant, 5, create(b"gone", 2))?;
    finish(&lent, grant)?;

    // A last name taken leaves the index.
    let gone = inode(&lent, "lent/gone")?;
    let remove = |name, keep| wire::Change::Remove {
        parent: held(&folder),
        name: Bytes(name),
        directory: false,
        keep,
    };
    apply(&mut lent, grant, 6, remove(b"gone", None))?;
    assert!(
        !listed(&lent, grant)?.1.contains(&gone),
        "a removed file listed"
    );
    // A file kept for an open stays, until it is dropped.
    let kept = inode(&lent, "lent/made")?;
    apply(&mut lent, grant, 7, remove(b"made", Some(wire::Made(7))))?;
    assert!(
        listed(&lent, grant)?.1.contains(&kept),
        "a kept file unlisted"
    );
    apply(
        &mut lent,
        grant,
        8,
        wire::Change::Drop { id: wire::Made(7) },
    )?;
    assert!(
        !listed(&lent, grant)?.1.contains(&kept),
        "a dropped file listed"
    );
    // A rename over a file, and a folder moved after the walk.
    let rename = wire::Change::Rename {
        from: held(&folder),
        old: Bytes(b"moved"),
        to: held(&d1),
        new: Bytes(b"f"),
        keep: None,
    };
    apply(&mut lent, grant, 9, rename)?;
    let rename = wire::Change::Rename {
        from: held(&d0),
        old: Bytes(b"sub"),
        to: held(&folder),
        new: Bytes(b"sub"),
        keep: None,
    };
    apply(&mut lent, grant, 10, rename)?;
    whole_means_all(&lent, grant)
}

/// A folder moved under the walk may take files past it: the index is given up.
#[test]
fn a_folder_moved_under_the_walk_gives_the_index_up() -> Result<()> {
    let (mut lent, grant) = walking()?;
    let folder = lent.fixture.lent_handle()?;
    let d0 = handle(&lent.fixture, "lent/d0")?;
    let rename = wire::Change::Rename {
        from: held(&d0),
        old: Bytes(b"sub"),
        to: held(&folder),
        new: Bytes(b"sub"),
        keep: None,
    };
    step_across(&mut lent, grant, 1, rename)?;
    let owners = lent.fixture.export.owners.as_deref().ok_or(SERVERFAULT)?;
    let only = Some(glidenfs_kernels::ownership::GrantId(grant.0));
    for _ in 0..16 {
        owners.build_index(&lent.fixture.export, only);
    }
    assert!(!listed(&lent, grant)?.0);
    assert_eq!(lent.ask("a")?, DELAY);
    Ok(())
}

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
    let fixture = Fixture::new()?;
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

//! A scripted owner and a plain client over one export, through the program's
//! own encoding and the real COMPOUND path. Each test is something that would
//! break a promise: a plain client reading under a grant, another sandbox
//! speaking as an owner, a grant forgotten by a restart.
use super::{Ownership, Pusher, push::Call, rpc};
use crate::{
    export::Export,
    nfs::{Call as Compound, compound},
    random::random,
    session::Bindings,
    status::{ACCESS, DELAY, NOTSUPP, OK},
    volume::{DurableDirectory, Volume},
    xdr::{Input, Output, Result, Status},
};
use glidenfs_kernels::{admission::Principal, ownership::Millis};
use glidenfs_wire::{
    codec::{Bytes, Xdr},
    owner::{self as wire, Answer, procedure},
};
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};

/// What the server called the owner with.
#[derive(Default)]
pub(super) struct Calls(pub(super) Mutex<Vec<Call>>);

impl Pusher for Calls {
    fn push(&self, call: &Call) {
        if let Ok(mut calls) = self.0.lock() {
            calls.push(*call);
        }
    }
    fn close(&self) {}
}

pub(super) struct Fixture {
    pub(super) root: PathBuf,
    pub(super) export: Export,
    _disk: crate::volume::ext4::Ext4,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// One NFS client and its session.
pub(super) struct Client {
    pub(super) bindings: Bindings,
    pub(super) session: [u8; 16],
    pub(super) slot_serial: u32,
}

impl Fixture {
    pub(super) fn new() -> Result<Self> {
        let disk = crate::volume::ext4::Ext4::roomy()?;
        let root = disk
            .export()
            .join(format!("owners-{:x}", u64::from_be_bytes(random()?)));
        fs::create_dir(&root)?;
        fs::create_dir(root.join("lent"))?;
        let private = root.with_extension("private");
        fs::create_dir(&private)?;
        let mut export = crate::testing::export(Volume::new(&root)?)?;
        export.owners = Some(Box::new(owners(&private, &root)?));
        Ok(Self {
            root,
            export,
            _disk: disk,
        })
    }

    pub(super) fn client(&self, peer: u32, name: &[u8]) -> Result<Client> {
        let mut bindings = Bindings::default();
        bindings.principal = Some(Arc::new(Principal::Peer(peer)));
        let mut args = Output::default();
        args.quad(1);
        args.opaque(name)?;
        args.words(&[0, 0, 0]);
        let mut reply = Output::default();
        self.export.lone(&mut bindings, 42, &args.0, &mut reply)?;
        let client = Input(&reply.0).quad()?;
        let mut args = Output::default();
        args.quad(client);
        args.words(&[1, 0]);
        for _ in 0..2 {
            args.words(&[0, 8192, 8192, 512, 16, 1, 0]);
        }
        args.words(&[0, 0]);
        let mut reply = Output::default();
        self.export
            .create_session(&args.0, &mut reply, &mut bindings)?;
        let session = Input(&reply.0).fixed()?;
        self.export
            .reclaim_completed(crate::ids::ClientId(client))?;
        Ok(Client {
            bindings,
            session,
            slot_serial: 0,
        })
    }

    /// LOOKUP `v000`, `lent`: a plain client looking into the lent folder.
    pub(super) fn look_into_lent(&self, client: &mut Client) -> Result<Status> {
        client.slot_serial += 1;
        let mut call = Output::default();
        call.words(&[0, 1, 5, 53]);
        call.0.extend_from_slice(&client.session);
        call.words(&[client.slot_serial, 0, 0, 0, 24, 15]);
        call.opaque(b"v000")?;
        call.word(15);
        call.opaque(b"lent")?;
        // GETATTR of the type, inside the folder.
        call.words(&[9, 1, 2]);
        let mut reply = Output::default();
        let mut context = Compound::new(call.0.len() + 64, &mut client.bindings);
        compound(&mut Input(&call.0), &mut reply, &self.export, &mut context)?;
        Ok(Status(Input(&reply.0).word()?))
    }

    pub(super) fn call<'a, T: Xdr<'a>>(
        &self,
        client: &mut Client,
        number: u32,
        args: &Output,
        results: &'a mut Output,
    ) -> Result<Answer<T>> {
        rpc::call(
            &self.export,
            &mut client.bindings,
            None,
            number,
            &mut Input(&args.0),
            results,
        )
        .map_err(|_| crate::xdr::BAD_XDR)?;
        Answer::decode(&mut Input(&results.0)).map_err(|_| crate::xdr::BAD_XDR)
    }

    pub(super) fn hello(
        &self,
        client: &mut Client,
        owner: u128,
        boot: u64,
    ) -> Result<Answer<wire::Hello>> {
        let args = wire::HelloArgs {
            version: wire::VERSION,
            session: wire::SessionId(client.session),
            owner: wire::OwnerId(owner.to_be_bytes()),
            at: wire::Position {
                boot: wire::Boot(boot),
                seq: wire::Seq(0),
            },
        };
        self.call(
            client,
            procedure::HELLO,
            &encoded(&args)?,
            &mut Output::default(),
        )
    }

    /// The handle of `v000/lent`.
    pub(super) fn lent_handle(&self) -> Result<Vec<u8>> {
        let file = fs::File::open(self.root.join("lent"))?;
        Ok(crate::volume::handle_for_test(&self.export.volume, &file)?)
    }

    pub(super) fn grant(&self, client: &mut Client) -> Result<Option<wire::Granted>> {
        let handle = self.lent_handle()?;
        let args = wire::GrantArgs {
            session: wire::SessionId(client.session),
            handle: Bytes(&handle),
        };
        let mut results = Output::default();
        let answer: Answer<Option<wire::Granted>> =
            self.call(client, procedure::GRANT, &encoded(&args)?, &mut results)?;
        match answer {
            Answer::Done(granted) => Ok(granted),
            Answer::Refused(status) => Err(status),
            Answer::Failed { status, .. } => Err(status),
        }
    }
}

pub(super) const OWNER: u128 = 7 << 64 | 7;

pub(super) fn encoded<'a>(args: &impl Xdr<'a>) -> Result<Output> {
    let mut out = Output::default();
    args.encode(&mut out).map_err(|_| crate::xdr::BAD_XDR)?;
    Ok(out)
}

pub(super) fn owners(private: &std::path::Path, export: &std::path::Path) -> Result<Ownership> {
    let directory = DurableDirectory::of(&fs::File::open(private)?)?;
    let filesystem = fs::File::open(export)?;
    Ok(Ownership::load(directory, filesystem, Millis(90_000))?)
}

/// A client with a pusher, having said HELLO.
pub(super) fn owner(fixture: &Fixture, calls: &Arc<Calls>) -> Result<Client> {
    let mut client = fixture.client(1, b"holder")?;
    client.bindings.pusher = Some(Arc::clone(calls) as Arc<dyn Pusher>);
    let answer = fixture.hello(&mut client, OWNER, 1)?;
    assert!(matches!(answer, Answer::Done(wire::Hello::Unknown { .. })));
    Ok(client)
}

/// A plain client that touches a lent folder waits, the owner is asked for it,
/// and the access goes on after the release.
#[test]
fn a_plain_client_waits_for_the_folder_to_come_back() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let mut plain = fixture.client(2, b"plain")?;
    let granted = fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    assert_eq!(granted.node.len(), 1, "alone: the root is lent");

    assert_eq!(fixture.look_into_lent(&mut plain)?, DELAY);
    let asked = calls
        .0
        .lock()
        .map(|calls: std::sync::MutexGuard<'_, Vec<Call>>| calls.clone())
        .unwrap_or_default();
    assert_eq!(asked, [Call::Recall(granted.grant.0)]);

    let release = wire::ReleaseArgs {
        session: wire::SessionId(holder.session),
        grant: granted.grant,
    };
    let mut results = Output::default();
    let released: Answer<wire::Released> = fixture.call(
        &mut holder,
        procedure::RELEASE,
        &encoded(&release)?,
        &mut results,
    )?;
    assert!(matches!(released, Answer::Done(released) if released.changed.len() == 1));
    assert_eq!(fixture.look_into_lent(&mut plain)?, OK);
    Ok(())
}

/// Another sandbox cannot speak as an owner, nor use an owner's connection's
/// calls, and what a holder changed is never taken and dropped.
#[test]
fn another_sandbox_is_not_the_owner() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let mut other = fixture.client(2, b"other")?;
    other.bindings.pusher = Some(Arc::clone(&calls) as Arc<dyn Pusher>);
    assert_eq!(
        fixture.hello(&mut other, OWNER, 9)?,
        Answer::Refused(ACCESS)
    );
    // The holder's session on the other sandbox's connection.
    other.session = holder.session;
    assert_eq!(fixture.grant(&mut other).err(), Some(ACCESS));
    // APPLY is not served: refused, never taken.
    let session = encoded(&wire::SessionId(holder.session))?;
    let applied: Answer<()> = fixture.call(
        &mut holder,
        procedure::APPLY,
        &session,
        &mut Output::default(),
    )?;
    assert_eq!(applied, Answer::Refused(NOTSUPP));
    Ok(())
}

/// A grant survives a restart: the new server still keeps plain clients out.
#[test]
fn a_restart_keeps_what_is_lent() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    let private = fixture.root.with_extension("private");
    fixture.export.owners = Some(Box::new(owners(&private, &fixture.root)?));
    let mut plain = fixture.client(2, b"plain")?;
    assert_eq!(fixture.look_into_lent(&mut plain)?, DELAY);
    Ok(())
}

/// A sync is answered only after the owner's mark is on disk, and never for a
/// position the server has not applied.
#[test]
fn a_sync_moves_the_mark_first() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    let private = fixture.root.with_extension("private");
    let mark = private.join(format!("mark-{OWNER:032x}"));
    let mut sync = |seq| -> Result<Answer<wire::Position>> {
        let args = wire::SyncArgs {
            session: wire::SessionId(holder.session),
            upto: wire::Position {
                boot: wire::Boot(1),
                seq: wire::Seq(seq),
            },
            known: wire::Seq(0),
        };
        let mut results = Output::default();
        fixture.call(&mut holder, procedure::SYNC, &encoded(&args)?, &mut results)
    };
    assert!(matches!(sync(0)?, Answer::Done(at) if at.seq == wire::Seq(0)));
    let first = fs::read(&mark)?;
    assert_eq!(first.len(), 16);
    assert!(matches!(sync(0)?, Answer::Done(_)));
    assert_ne!(fs::read(&mark)?, first, "the mark never stands still");
    assert_eq!(sync(5)?, Answer::Refused(DELAY));
    Ok(())
}

/// A HELLO closes its owner's older connections.
#[test]
fn a_hello_closes_the_older_connection() -> Result<()> {
    #[derive(Default)]
    struct Closed(std::sync::atomic::AtomicBool);
    impl Pusher for Closed {
        fn push(&self, _: &Call) {}
        fn close(&self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let fixture = Fixture::new()?;
    let old = Arc::new(Closed::default());
    let mut client = fixture.client(1, b"holder")?;
    client.bindings.pusher = Some(Arc::clone(&old) as Arc<dyn Pusher>);
    fixture.hello(&mut client, OWNER, 1)?;
    let mut again = fixture.client(1, b"holder-again")?;
    again.bindings.pusher = Some(Arc::new(Calls::default()));
    fixture.hello(&mut again, OWNER, 1)?;
    assert!(old.0.load(std::sync::atomic::Ordering::SeqCst));
    Ok(())
}

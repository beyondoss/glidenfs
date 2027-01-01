//! A scripted owner and a plain client over one export, through the program's
//! own encoding and the real COMPOUND path. Each test is something that would
//! break a promise: a plain client reading under a grant, another sandbox
//! speaking as an owner, a grant forgotten by a restart.
use crate::{
    export::Export,
    nfs::{Call as Compound, compound},
    owner::{Ownership, Pusher, push::Call, rpc},
    random::random,
    session::Bindings,
    status::{ACCESS, DELAY, OK, SERVERFAULT},
    volume::{DurableDirectory, Volume},
    xdr::{Input, Output, Result, Status},
};
use glidenfs_kernels::{
    admission::Principal,
    identity::{Credentials, Policy},
    ownership::Millis,
};
use glidenfs_wire::{
    codec::{Bytes, Xdr},
    owner::{self as wire, Answer, procedure},
};
use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};

mod adopt;
mod changes;
mod crash;
mod find;
mod gone;
mod indexed;
mod limits;
mod moved;
mod overdue;
mod superseded;
mod unsaved;
mod window;

/// What the server called the owner with.
#[derive(Default)]
pub(super) struct Calls(pub(super) Mutex<Vec<Call>>);

impl Pusher for Calls {
    fn push(&self, call: &Call) -> bool {
        if let Ok(mut calls) = self.0.lock() {
            calls.push(*call);
        }
        true
    }
    fn close(&self) {}
}

pub(super) struct Fixture {
    pub(super) root: PathBuf,
    pub(super) export: Export,
    _disk: Option<crate::volume::ext4::Ext4>,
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
        Self::under(None)
    }

    /// With an export that acts under `policy`, owners and plain clients alike.
    pub(super) fn under(policy: Option<Policy>) -> Result<Self> {
        let disk = crate::volume::ext4::Ext4::roomy()?;
        let mut fixture = Self::within(&disk.export(), policy)?;
        fixture._disk = Some(disk);
        Ok(fixture)
    }

    /// An export of its own on a disk that is already there.
    fn within(disk: &std::path::Path, policy: Option<Policy>) -> Result<Self> {
        let root = disk.join(format!("owners-{:x}", u64::from_be_bytes(random()?)));
        fs::create_dir(&root)?;
        fs::create_dir(root.join("lent"))?;
        let private = root.with_extension("private");
        fs::create_dir(&private)?;
        let mut volume = Volume::new(&root)?;
        let lent_under = policy.clone().unwrap_or(TRANSPARENT);
        if let Some(policy) = policy {
            volume.act_under(policy);
        }
        let mut export = crate::testing::export(volume)?;
        export.owners = Some(Box::new(owners_under(
            &private,
            &root,
            &lent_under,
            std::sync::Arc::clone(export.volume.account()),
        )?));
        Ok(Self {
            root,
            export,
            _disk: None,
        })
    }

    pub(super) fn client(&self, peer: u32, name: &[u8]) -> Result<Client> {
        self.client_of_boot(peer, name, 1)
    }

    /// The NFS client `name` as the boot `verifier` of its machine.
    pub(super) fn client_of_boot(&self, peer: u32, name: &[u8], verifier: u64) -> Result<Client> {
        let mut bindings = Bindings::default();
        bindings.principal = Some(Arc::new(Principal::Peer(peer)));
        let mut args = Output::default();
        args.quad(verifier);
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
        self.look_into(client, "lent")
    }

    /// The same, of the root's folder `name`.
    pub(super) fn look_into(&self, client: &mut Client, name: &str) -> Result<Status> {
        client.slot_serial += 1;
        let mut call = Output::default();
        call.words(&[0, 1, 5, 53]);
        call.0.extend_from_slice(&client.session);
        call.words(&[client.slot_serial, 0, 0, 0, 24, 15]);
        call.opaque(b"v000")?;
        call.word(15);
        call.opaque(name.as_bytes())?;
        // GETATTR of the type, inside the folder.
        call.words(&[9, 1, 2]);
        let mut reply = Output::default();
        let mut context = Compound::new(call.0.len() + 64, &mut client.bindings);
        compound(&mut Input(&call.0), &mut reply, &self.export, &mut context)?;
        Ok(Status(Input(&reply.0).word()?))
    }

    /// GETATTR of the export's root, as a mount does.
    fn stat_root(&self, client: &mut Client) -> Result<Status> {
        client.slot_serial += 1;
        let mut call = Output::default();
        call.words(&[0, 1, 4, 53]);
        call.0.extend_from_slice(&client.session);
        call.words(&[client.slot_serial, 0, 0, 0, 24, 15]);
        call.opaque(b"v000")?;
        // GETATTR of the type.
        call.words(&[9, 1, 2]);
        let mut reply = Output::default();
        let mut context = Compound::new(call.0.len() + 64, &mut client.bindings);
        compound(&mut Input(&call.0), &mut reply, &self.export, &mut context)?;
        Ok(Status(Input(&reply.0).word()?))
    }

    /// LOOKUP of `name` in the lent folder, as plain NFS.
    fn look_up(&self, client: &mut Client, name: &[u8]) -> Result<Status> {
        client.slot_serial += 1;
        let names: Vec<&[u8]> = name.split(|b| *b == b'/').collect();
        let operations = 4 + u32::try_from(names.len()).map_err(|_| crate::status::INVAL)?;
        let mut call = Output::default();
        call.words(&[0, 1, operations, 53]);
        call.0.extend_from_slice(&client.session);
        call.words(&[client.slot_serial, 0, 0, 0, 24, 15]);
        call.opaque(b"v000")?;
        call.word(15);
        call.opaque(b"lent")?;
        for name in names {
            call.word(15);
            call.opaque(name)?;
        }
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
                // A log that reaches past anything: nothing of it was lost.
                seq: wire::Seq(u64::MAX),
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
        self.grant_handle(client, &self.lent_handle()?)
    }

    pub(super) fn grant_handle(
        &self,
        client: &mut Client,
        handle: &[u8],
    ) -> Result<Option<wire::Granted>> {
        let args = wire::GrantArgs {
            session: wire::SessionId(client.session),
            handle: Bytes(handle),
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

/// A policy that leaves every claimed id as it is.
pub(super) const TRANSPARENT: Policy = Policy {
    window: u32::MAX,
    root_squash: false,
    forced: None,
};

pub(super) fn owners(private: &std::path::Path, export: &std::path::Path) -> Result<Ownership> {
    owners_under(private, export, &TRANSPARENT, solo()?)
}

fn solo() -> Result<std::sync::Arc<crate::account::Account>> {
    let account = crate::account::Account::solo();
    Ok(account.ok_or_else(|| std::io::Error::other("no account"))?)
}

fn owners_under(
    private: &std::path::Path,
    export: &std::path::Path,
    policy: &Policy,
    account: std::sync::Arc<crate::account::Account>,
) -> Result<Ownership> {
    let directory = DurableDirectory::of(&fs::File::open(private)?)?;
    let filesystem = fs::File::open(export)?;
    let owners = Ownership::load(directory, filesystem, Millis(90_000), policy, account)?;
    Ok(owners)
}

/// A client with a pusher, having said HELLO.
pub(super) fn owner(fixture: &Fixture, calls: &Arc<Calls>) -> Result<Client> {
    let mut client = fixture.client(1, b"holder")?;
    client.bindings.pusher = Some(Arc::clone(calls) as Arc<dyn Pusher>);
    let answer = fixture.hello(&mut client, OWNER, 1)?;
    assert!(matches!(answer, Answer::Done(wire::Hello::Unknown)));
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

/// Another sandbox that looks at the export's root costs the holder of it one
/// take back: the folder beside is lent again at the holder's next ask, even
/// before the other has asked again.
#[test]
fn looking_at_the_root_leaves_the_folders_below_to_the_holder() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let mut plain = fixture.client(2, b"plain")?;
    let granted = fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    assert_eq!(granted.node.len(), 1, "alone: the root is lent");

    assert_eq!(fixture.stat_root(&mut plain)?, DELAY);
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
    assert!(matches!(released, Answer::Done(_)));
    let again = fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    assert_eq!(
        again.node.len(),
        2,
        "`lent` alone, below what was looked at"
    );
    assert_eq!(fixture.stat_root(&mut plain)?, OK);
    Ok(())
}

/// Another sandbox cannot speak as an owner, nor use an owner's connection's
/// calls, and what a holder changed is never taken and dropped.
#[test]
fn another_sandbox_is_not_the_owner() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let holder = owner(&fixture, &calls)?;
    let mut other = fixture.client(2, b"other")?;
    other.bindings.pusher = Some(Arc::clone(&calls) as Arc<dyn Pusher>);
    assert_eq!(
        fixture.hello(&mut other, OWNER, 9)?,
        Answer::Refused(ACCESS)
    );
    // The holder's session on the other sandbox's connection.
    other.session = holder.session;
    assert_eq!(fixture.grant(&mut other).err(), Some(ACCESS));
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
    let read_mark = |path: &std::path::Path| -> Result<Vec<u8>> {
        // The attribute at its full length: the mark, then its rooms.
        let mut value = [0; 4096];
        let file = fs::File::open(path)?;
        let n = rustix::fs::fgetxattr(&file, "user.glidenfs.mark", &mut value)?;
        Ok(value.get(..n).unwrap_or_default().to_vec())
    };
    let mut sync = |seq| -> Result<Answer<wire::Synced>> {
        let args = wire::SyncArgs {
            session: wire::SessionId(holder.session),
            upto: wire::Position {
                boot: wire::Boot(1),
                seq: wire::Seq(seq),
            },
        };
        let mut results = Output::default();
        fixture.call(&mut holder, procedure::SYNC, &encoded(&args)?, &mut results)
    };
    assert!(matches!(sync(0)?, Answer::Done(done) if done.at.seq == wire::Seq(0)));
    let first = read_mark(&mark)?;
    // The mark, the owner and a row for each grant one client may have.
    assert_eq!(first.len(), 40 + 64 * 14);
    assert!(matches!(sync(0)?, Answer::Done(_)));
    assert_ne!(
        read_mark(&mark)?.get(..24),
        first.get(..24),
        "the mark never stands still"
    );
    assert_eq!(sync(5)?, Answer::Refused(DELAY));
    Ok(())
}

/// A SYNC that cannot write the room into the mark fails, and still runs the
/// flushes it took from the table: no log is left waiting for one (audit 9
/// crash N1). The mark's file is gone, so no write of it succeeds.
#[test]
fn a_failed_room_write_drops_no_flush() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    let owned = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    let private = fixture.root.with_extension("private");
    fs::remove_file(private.join(format!("mark-{OWNER:032x}")))?;
    let id = glidenfs_kernels::ownership::OwnerId(OWNER);
    owned.leave_flush_for_test(id)?;
    assert!(owned.set_aside_for_test(&fixture.export, id).is_err());
    let args = wire::SyncArgs {
        session: wire::SessionId(holder.session),
        upto: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(0),
        },
    };
    let mut results = Output::default();
    let answer: Answer<wire::Synced> =
        fixture.call(&mut holder, procedure::SYNC, &encoded(&args)?, &mut results)?;
    // The flush ran and failed, which the holder is told; a dropped one would
    // be DELAY for good.
    assert_ne!(answer, Answer::Refused(DELAY));
    Ok(())
}

/// A HELLO closes its owner's older connections.
#[test]
fn a_hello_closes_the_older_connection() -> Result<()> {
    #[derive(Default)]
    struct Closed(std::sync::atomic::AtomicBool);
    impl Pusher for Closed {
        fn push(&self, _: &Call) -> bool {
            true
        }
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

/// A deleted file that is still open has a hidden name the server keeps, and
/// it keeps only so many for one owner: a GRANT says how many are free, and a
/// change that would keep one more is refused. What a log has created and not
/// yet synced takes none of them.
#[test]
fn a_grant_says_how_many_deleted_files_can_still_be_kept() -> Result<()> {
    let mut fixture = Fixture::new()?;
    fixture.export.owners.as_mut().ok_or(ACCESS)?.kept_most = 2;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let granted = fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    assert_eq!(granted.keeps, 2);
    let grant = granted.grant;
    let lent = fixture.lent_handle()?;
    let lent = wire::Object::Held {
        handle: Bytes(&lent),
    };
    let session = wire::SessionId(holder.session);
    let mut send = |seq, change| -> Result<bool> {
        let args = wire::ApplyArgs {
            session,
            grant,
            at: wire::Position {
                boot: wire::Boot(1),
                seq: wire::Seq(seq),
            },
            time: glidenfs_wire::attr::Time {
                seconds: 1_000 + seq,
                nanos: 0,
            },
            change,
            redo: wire::Redo::Run {},
        };
        let mut results = Output::default();
        let answer: Answer<wire::Apply> = fixture.call(
            &mut holder,
            procedure::APPLY,
            &encoded(&args)?,
            &mut results,
        )?;
        Ok(matches!(answer, Answer::Done(wire::Apply::Taken(applied)) if applied.upto.seq.0 == seq))
    };
    let names: [&[u8]; 3] = [b"a", b"b", b"c"];
    for (name, id) in names.into_iter().zip(1..) {
        let create = wire::Change::Create {
            parent: lent,
            name: Bytes(name),
            id: wire::Made(id),
            new: wire::New::File {},
            mode: 0o644,
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        };
        assert!(send(id, create)?, "create {id}");
    }
    for (name, id) in names.into_iter().zip(1..) {
        let remove = wire::Change::Remove {
            parent: lent,
            name: Bytes(name),
            directory: false,
            keep: Some(wire::Made(id)),
        };
        assert_eq!(send(3 + id, remove)?, id <= 2, "keep {id}");
    }
    assert!(fixture.root.join("lent/c").exists());
    Ok(())
}

/// A holder's changes come out as the same calls would on the folder, in
/// position order, and nothing outside what was lent can be named.
#[test]
fn a_log_is_applied_inside_the_lent_folder_only() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let lent = fixture.lent_handle()?;
    let lent = wire::Object::Held {
        handle: Bytes(&lent),
    };
    let made = |id| wire::Object::Created { id: wire::Made(id) };
    let create = |parent, name, id, new| wire::Change::Create {
        parent,
        name: Bytes(name),
        id: wire::Made(id),
        new,
        mode: 0o755,
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    };
    let session = wire::SessionId(holder.session);
    let mut send = |seq, change| -> Result<bool> {
        let args = wire::ApplyArgs {
            session,
            grant,
            at: wire::Position {
                boot: wire::Boot(1),
                seq: wire::Seq(seq),
            },
            time: glidenfs_wire::attr::Time {
                seconds: 1_000 + seq,
                nanos: 0,
            },
            change,
            redo: wire::Redo::Run {},
        };
        let mut results = Output::default();
        let answer: Answer<wire::Apply> = fixture.call(
            &mut holder,
            procedure::APPLY,
            &encoded(&args)?,
            &mut results,
        )?;
        if let Answer::Refused(s) | Answer::Failed { status: s, .. } = &answer {
            eprintln!("apply {seq}: {s:?}");
        }
        Ok(matches!(answer, Answer::Done(wire::Apply::Taken(applied)) if applied.upto.seq.0 == seq))
    };
    assert!(send(1, create(lent, b"d", 1, wire::New::Folder {}))?);
    assert!(send(2, create(made(1), b"f", 2, wire::New::File {}))?);
    let write = wire::Change::Write {
        file: made(2),
        offset: 0,
        data: Bytes(b"hello"),
    };
    assert!(send(3, write)?);
    let rename = wire::Change::Rename {
        from: made(1),
        old: Bytes(b"f"),
        to: lent,
        new: Bytes(b"g"),
        keep: None,
    };
    assert!(send(4, rename)?);
    let remove = wire::Change::Remove {
        parent: lent,
        name: Bytes(b"g"),
        directory: false,
        keep: Some(wire::Made(3)),
    };
    assert!(send(5, remove)?);
    // Still open in the guest: it takes writes with no name of its own.
    let write = wire::Change::Write {
        file: made(2),
        offset: 5,
        data: Bytes(b"!"),
    };
    assert!(send(6, write)?);
    let kept = fixture
        .root
        .join(".glidenfs-new-kept")
        .join(format!("{OWNER:032x}-{:016x}", 3));
    let kept = fs::read(kept)?;
    assert!(send(7, wire::Change::Drop { id: wire::Made(3) })?);
    assert!(fixture.root.join("lent/d").is_dir());
    assert!(!fixture.root.join("lent/g").exists());
    let folder = fs::metadata(fixture.root.join("lent"))?;
    assert!(folder.modified()?.elapsed().map_or(0, |d| d.as_secs()) > 1_000_000);
    assert_eq!(kept, b"hello!");
    // Had only the folder been lent, its parent could not be named.
    {
        let handle = fixture.lent_handle()?;
        let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
        let chain = fixture
            .export
            .volume
            .folder_chain(&fixture.export.core, &handle)?;
        let mut table = crate::sync::lock(&owners.table)?;
        table
            .server
            .grants
            .iter_mut()
            .for_each(|g| g.node = chain.clone());
    }
    let root = fs::File::open(&fixture.root)?;
    let root = crate::volume::handle_for_test(&fixture.export.volume, &root)?;
    let root = wire::Object::Held {
        handle: Bytes(&root),
    };
    assert!(!send(8, create(root, b"out", 4, wire::New::File {}))?);
    assert!(!fixture.root.join("out").exists());
    Ok(())
}

/// A planned restart keeps every change an owner was told of: the new server
/// expects the next one.
#[test]
fn a_planned_restart_forgets_no_change() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let lent = fixture.lent_handle()?;
    let args = wire::ApplyArgs {
        session: wire::SessionId(holder.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(1),
        },
        time: glidenfs_wire::attr::Time::default(),
        change: wire::Change::Create {
            parent: wire::Object::Held {
                handle: Bytes(&lent),
            },
            name: Bytes(b"f"),
            id: wire::Made(1),
            new: wire::New::File {},
            mode: 0o644,
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        },
        redo: wire::Redo::Run {},
    };
    let mut results = Output::default();
    let answer: Answer<wire::Apply> = fixture.call(
        &mut holder,
        procedure::APPLY,
        &encoded(&args)?,
        &mut results,
    )?;
    assert!(matches!(answer, Answer::Done(_)));
    fixture.export.drain()?;
    let private = fixture.root.with_extension("private");
    fixture.export.owners = Some(Box::new(owners(&private, &fixture.root)?));
    let mut again = fixture.client(1, b"holder")?;
    again.bindings.pusher = Some(Arc::new(Calls::default()));
    let answer = fixture.hello(&mut again, OWNER, 1)?;
    assert!(matches!(
        answer,
        Answer::Done(wire::Hello::Welcome { applied, mark: Some(_), .. })
            if applied.seq == wire::Seq(1)
    ));
    Ok(())
}

/// A sync moves the owner's mark and writes no table, and a restart still
/// answers what was saved and not what had only run.
#[test]
fn what_a_sync_saved_is_in_the_mark() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let lent = fixture.lent_handle()?;
    let session = wire::SessionId(holder.session);
    let at = |seq| wire::Position {
        boot: wire::Boot(1),
        seq: wire::Seq(seq),
    };
    let held = || wire::Object::Held {
        handle: Bytes(&lent),
    };
    let apply = |holder: &mut Client, fixture: &Fixture, seq, change| {
        let args = wire::ApplyArgs {
            session,
            grant,
            at: at(seq),
            time: glidenfs_wire::attr::Time::default(),
            change,
            redo: wire::Redo::Run {},
        };
        let mut results = Output::default();
        let answer: Answer<wire::Apply> =
            fixture.call(holder, procedure::APPLY, &encoded(&args)?, &mut results)?;
        assert!(matches!(answer, Answer::Done(_)), "apply {seq}: {answer:?}");
        Ok::<_, Status>(())
    };
    let create = |name: &'static [u8], made| wire::Change::Create {
        parent: held(),
        name: Bytes(name),
        id: wire::Made(made),
        new: wire::New::File {},
        mode: 0o644,
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    };
    let sync = |holder: &mut Client, fixture: &Fixture, seq| {
        let args = wire::SyncArgs {
            session,
            upto: at(seq),
        };
        let mut results = Output::default();
        let answer: Answer<wire::Synced> =
            fixture.call(holder, procedure::SYNC, &encoded(&args)?, &mut results)?;
        assert!(matches!(answer, Answer::Done(_)), "sync {seq}: {answer:?}");
        Ok::<_, Status>(())
    };
    let tables = |fixture: &Fixture| {
        fixture
            .export
            .owners
            .as_ref()
            .map(|owners| owners.table_written())
    };
    apply(&mut holder, &fixture, 1, create(b"a", 1))?;
    sync(&mut holder, &fixture, 1)?;
    let before = tables(&fixture);
    for seq in 2..=101 {
        let write = wire::Change::Write {
            file: wire::Object::Created { id: wire::Made(1) },
            offset: seq,
            data: Bytes(b"x"),
        };
        apply(&mut holder, &fixture, seq, write)?;
        sync(&mut holder, &fixture, seq)?;
    }
    assert_eq!(tables(&fixture), before, "a sync wrote the table");
    // A name used twice starts a batch, which moves the mark without a sync.
    apply(&mut holder, &fixture, 102, create(b"b", 2))?;
    let rename = wire::Change::Rename {
        from: held(),
        old: Bytes(b"b"),
        to: held(),
        new: Bytes(b"c"),
        keep: None,
    };
    apply(&mut holder, &fixture, 103, rename)?;
    let private = fixture.root.with_extension("private");
    fixture.export.owners = None;
    fixture.export.owners = Some(Box::new(owners(&private, &fixture.root)?));
    let mut again = fixture.client(1, b"holder")?;
    again.bindings.pusher = Some(Arc::new(Calls::default()));
    let answer = fixture.hello(&mut again, OWNER, 1)?;
    let Answer::Done(wire::Hello::Welcome {
        applied,
        mark: Some(_),
        ..
    }) = answer
    else {
        return Err(SERVERFAULT);
    };
    assert_eq!(applied.seq, wire::Seq(101));
    Ok(())
}

/// The room a change took before a crash stays taken once the change is saved,
/// by that alone: no SYNC is answered before the restart, whose set-aside would
/// list the room a second time. A restarted server does not take the table's
/// figure, which is the one at the grant.
#[test]
fn a_restart_keeps_the_room_a_sync_saved() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let granted = fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    let at = wire::Position {
        boot: wire::Boot(1),
        seq: wire::Seq(1),
    };
    let kept = |holder: &mut Client, fixture: &Fixture| {
        let args = wire::SyncArgs {
            session: wire::SessionId(holder.session),
            upto: at,
        };
        let mut results = Output::default();
        let answer: Answer<wire::Synced> =
            fixture.call(holder, procedure::SYNC, &encoded(&args)?, &mut results)?;
        let Answer::Done(synced) = answer else {
            return Err(SERVERFAULT);
        };
        let kept = synced.kept.iter();
        Ok(kept.map(|k| (k.blocks, k.inodes)).collect::<Vec<_>>())
    };
    let lent = fixture.lent_handle()?;
    let args = wire::ApplyArgs {
        session: wire::SessionId(holder.session),
        grant: granted.grant,
        at,
        time: glidenfs_wire::attr::Time::default(),
        change: wire::Change::Create {
            parent: wire::Object::Held {
                handle: Bytes(&lent),
            },
            name: Bytes(b"a"),
            id: wire::Made(1),
            new: wire::New::File {},
            mode: 0o644,
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        },
        redo: wire::Redo::Run {},
    };
    let mut results = Output::default();
    let answer: Answer<wire::Apply> = fixture.call(
        &mut holder,
        procedure::APPLY,
        &encoded(&args)?,
        &mut results,
    )?;
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    // As before a planned restart: saved, and nobody told.
    let owned = fixture.export.owners.as_ref().ok_or(ACCESS)?;
    owned.write_out(&fixture.export.core)?;
    let private = fixture.root.with_extension("private");
    fixture.export.owners = None;
    fixture.export.owners = Some(Box::new(owners(&private, &fixture.root)?));
    let mut again = fixture.client(1, b"holder")?;
    again.bindings.pusher = Some(Arc::new(Calls::default()));
    fixture.hello(&mut again, OWNER, 1)?;
    let after = kept(&mut again, &fixture)?;
    // A new file takes one inode, and nothing is half spent to be topped up.
    let inodes: Vec<u64> = after.iter().map(|&(_, inodes)| inodes).collect();
    assert_eq!(inodes, [granted.room.inodes - 1]);
    Ok(())
}

/// A restart forgets where every file is. Unsent writes to files known by
/// their handle only still arrive: the holder is told to look each one up, and
/// its owner is not ended. So too when few files can be remembered.
#[test]
fn a_file_of_unknown_place_is_looked_up_not_refused() -> Result<()> {
    const FILES: u64 = 1000;
    let mut fixture = Fixture::new()?;
    for n in 0..FILES {
        fs::write(fixture.root.join(format!("lent/{n}")), b"")?;
    }
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let handles = (0..FILES)
        .map(|n| {
            let file = fs::File::open(fixture.root.join(format!("lent/{n}")))?;
            Ok(crate::volume::handle_for_test(
                &fixture.export.volume,
                &file,
            )?)
        })
        .collect::<Result<Vec<_>>>()?;
    let private = fixture.root.with_extension("private");
    let mut restarted = owners(&private, &fixture.root)?;
    restarted.parents = crate::owner::parents::Parents::holding(16);
    fixture.export.owners = Some(Box::new(restarted));
    let mut holder = fixture.client(1, b"holder")?;
    holder.bindings.pusher = Some(Arc::new(Calls::default()));
    fixture.hello(&mut holder, OWNER, 1)?;
    let mut unplaced = 0;
    for (n, handle) in (0..FILES).zip(&handles) {
        let name = n.to_string();
        let args = wire::ApplyArgs {
            session: wire::SessionId(holder.session),
            grant,
            at: wire::Position {
                boot: wire::Boot(1),
                seq: wire::Seq(n + 1),
            },
            time: glidenfs_wire::attr::Time::default(),
            change: wire::Change::Write {
                file: wire::Object::Held {
                    handle: Bytes(handle),
                },
                offset: 0,
                data: Bytes(name.as_bytes()),
            },
            redo: wire::Redo::Run {},
        };
        loop {
            let mut results = Output::default();
            let answer: Answer<wire::Apply> = fixture.call(
                &mut holder,
                procedure::APPLY,
                &encoded(&args)?,
                &mut results,
            )?;
            match answer {
                Answer::Done(wire::Apply::Taken(_)) => break,
                Answer::Done(wire::Apply::Unplaced { .. }) => {
                    unplaced += 1;
                    assert_eq!(fixture.look_up(&mut holder, name.as_bytes())?, OK);
                }
                other => {
                    eprintln!("change {n}: {other:?}");
                    return Err(ACCESS);
                }
            }
        }
    }
    assert_eq!(unplaced, FILES, "none was remembered");
    for n in 0..FILES {
        assert_eq!(
            fs::read(fixture.root.join(format!("lent/{n}")))?,
            n.to_string().as_bytes()
        );
    }
    Ok(())
}

/// A file kept after its last name is still written after a restart: no look
/// up could find it.
#[test]
fn a_kept_file_is_known_after_a_restart() -> Result<()> {
    let mut fixture = Fixture::new()?;
    fs::write(fixture.root.join("lent/f"), b"")?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let lent = fixture.lent_handle()?;
    let file = fs::File::open(fixture.root.join("lent/f"))?;
    let file = crate::volume::handle_for_test(&fixture.export.volume, &file)?;
    let apply = |fixture: &Fixture, holder: &mut Client, seq, change| -> Result<bool> {
        let args = wire::ApplyArgs {
            session: wire::SessionId(holder.session),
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
        let answer: Answer<wire::Apply> =
            fixture.call(holder, procedure::APPLY, &encoded(&args)?, &mut results)?;
        Ok(matches!(answer, Answer::Done(wire::Apply::Taken(a)) if a.upto.seq.0 == seq))
    };
    let remove = wire::Change::Remove {
        parent: wire::Object::Held {
            handle: Bytes(&lent),
        },
        name: Bytes(b"f"),
        directory: false,
        keep: Some(wire::Made(9)),
    };
    assert!(apply(&fixture, &mut holder, 1, remove)?);
    fixture.export.drain()?;
    let private = fixture.root.with_extension("private");
    fixture.export.owners = Some(Box::new(owners(&private, &fixture.root)?));
    let mut holder = fixture.client(1, b"holder")?;
    holder.bindings.pusher = Some(Arc::new(Calls::default()));
    fixture.hello(&mut holder, OWNER, 1)?;
    let write = wire::Change::Write {
        file: wire::Object::Held {
            handle: Bytes(&file),
        },
        offset: 0,
        data: Bytes(b"still"),
    };
    assert!(apply(&fixture, &mut holder, 2, write)?);
    Ok(())
}

/// A file that went without the log saying so is the holder's to give up: the
/// write is answered as one the server cannot place, a change of nothing takes
/// its number, and what follows runs.
#[test]
fn a_write_to_a_gone_file_ends_nothing() -> Result<()> {
    let fixture = Fixture::new()?;
    fs::write(fixture.root.join("lent/gone"), b"")?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let file = fs::File::open(fixture.root.join("lent/gone"))?;
    let gone = crate::volume::handle_for_test(&fixture.export.volume, &file)?;
    drop(file);
    let lent = fixture.lent_handle()?;
    fs::remove_file(fixture.root.join("lent/gone"))?;
    // (unplaced, taken)
    let mut apply = |seq, change| -> Result<(bool, bool)> {
        let args = wire::ApplyArgs {
            session: wire::SessionId(holder.session),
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
        let args = encoded(&args)?;
        let answer: Answer<wire::Apply> =
            fixture.call(&mut holder, procedure::APPLY, &args, &mut results)?;
        Ok((
            matches!(answer, Answer::Done(wire::Apply::Unplaced { .. })),
            matches!(answer, Answer::Done(wire::Apply::Taken(_))),
        ))
    };
    let write = wire::Change::Write {
        file: wire::Object::Held {
            handle: Bytes(&gone),
        },
        offset: 0,
        data: Bytes(b"new"),
    };
    assert_eq!(apply(1, write)?, (true, false));
    let nothing = wire::Change::Drop {
        id: wire::Made(u64::MAX),
    };
    assert_eq!(apply(1, nothing)?, (false, true));
    let next = wire::Change::Create {
        parent: wire::Object::Held {
            handle: Bytes(&lent),
        },
        name: Bytes(b"next"),
        id: wire::Made(1),
        new: wire::New::File {},
        mode: 0o644,
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    };
    assert_eq!(apply(2, next)?, (false, true));
    assert!(fixture.root.join("lent/next").exists());
    Ok(())
}

/// What is kept of an object to spare a look up goes with its name, and with
/// the grant.
#[test]
fn what_is_kept_goes_with_the_name_and_the_grant() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let lent = fixture.lent_handle()?;
    let lent = wire::Object::Held {
        handle: Bytes(&lent),
    };
    let apply = |holder: &mut Client, grant, seq, change| -> Result<bool> {
        let args = wire::ApplyArgs {
            session: wire::SessionId(holder.session),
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
        let answer: Answer<wire::Apply> =
            fixture.call(holder, procedure::APPLY, &encoded(&args)?, &mut results)?;
        Ok(matches!(answer, Answer::Done(wire::Apply::Taken(a)) if a.upto.seq.0 == seq))
    };
    let create = |name, id| wire::Change::Create {
        parent: lent,
        name: Bytes(name),
        id: wire::Made(id),
        new: wire::New::File {},
        mode: 0o644,
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    };
    let write = |id| wire::Change::Write {
        file: wire::Object::Created { id: wire::Made(id) },
        offset: 0,
        data: Bytes(b"x"),
    };
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;

    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    assert!(apply(&mut holder, grant, 1, create(b"g", 1))?);
    assert!(apply(&mut holder, grant, 2, write(1))?);
    assert!(owners.kept_count()? > 0);
    let release = wire::ReleaseArgs {
        session: wire::SessionId(holder.session),
        grant,
    };
    let mut results = Output::default();
    let answer: Answer<wire::Released> = fixture.call(
        &mut holder,
        procedure::RELEASE,
        &encoded(&release)?,
        &mut results,
    )?;
    assert!(matches!(answer, Answer::Done(_)));
    assert_eq!(owners.kept_count()?, 0, "the grant has ended");

    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    assert!(apply(&mut holder, grant, 3, create(b"f", 2))?);
    assert!(apply(&mut holder, grant, 4, write(2))?);
    let remove = wire::Change::Remove {
        parent: lent,
        name: Bytes(b"f"),
        directory: false,
        keep: None,
    };
    assert!(apply(&mut holder, grant, 5, remove)?);
    assert_eq!(owners.kept_count()?, 0, "a name has gone");
    assert!(
        !apply(&mut holder, grant, 6, write(2))?,
        "the file has gone"
    );
    Ok(())
}

/// The policies under which the server could not stand in for the check it
/// gives up under a grant.
pub(super) fn untrusting() -> [Policy; 2] {
    let user = Credentials {
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
        groups: Vec::new(),
    };
    [
        Policy {
            root_squash: true,
            ..TRANSPARENT
        },
        Policy {
            forced: Some(user),
            ..TRANSPARENT
        },
    ]
}

/// A squashing or forced-identity export lends nothing: the owner carries on
/// as a plain client, nobody waits for it, and a file plain NFS would not open
/// for it is not opened under a grant it never had.
#[test]
fn an_export_that_changes_ids_lends_nothing() -> Result<()> {
    for policy in untrusting() {
        let fixture = Fixture::under(Some(policy))?;
        let calls = Arc::new(Calls::default());
        let mut holder = owner(&fixture, &calls)?;
        assert_eq!(fixture.grant(&mut holder)?, None);
        let mut plain = fixture.client(2, b"plain")?;
        assert_eq!(fixture.look_into_lent(&mut plain)?, OK);
        assert_eq!(fixture.look_into_lent(&mut holder)?, OK);
    }
    Ok(())
}

/// A grant on disk from a policy that trusted the client is asked back at the
/// restart under one that does not, and ends none: plain clients wait for it,
/// nothing new is lent, and after the release they go on.
#[test]
fn a_policy_change_asks_back_what_was_lent() -> Result<()> {
    for policy in untrusting() {
        let mut fixture = Fixture::new()?;
        let calls = Arc::new(Calls::default());
        let mut holder = owner(&fixture, &calls)?;
        let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
        let private = fixture.root.with_extension("private");
        let changed = owners_under(&private, &fixture.root, &policy, solo()?)?;
        fixture.export.owners = Some(Box::new(changed));
        let mut again = fixture.client(1, b"holder")?;
        again.bindings.pusher = Some(Arc::new(Calls::default()));
        fixture.hello(&mut again, OWNER, 1)?;
        let mut plain = fixture.client(2, b"plain")?;
        assert_eq!(fixture.look_into_lent(&mut plain)?, DELAY);
        let release = wire::ReleaseArgs {
            session: wire::SessionId(again.session),
            grant,
        };
        let mut results = Output::default();
        let released: Answer<wire::Released> = fixture.call(
            &mut again,
            procedure::RELEASE,
            &encoded(&release)?,
            &mut results,
        )?;
        assert!(matches!(released, Answer::Done(_)));
        assert_eq!(fixture.grant(&mut again)?, None);
        assert_eq!(fixture.look_into_lent(&mut plain)?, OK);
    }
    Ok(())
}

/// An owner that writes more files than are held still has its sync answered,
/// and the mark moved over all of them.
#[test]
fn a_sync_covers_more_files_than_are_held() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let lent = fixture.lent_handle()?;
    let session = wire::SessionId(holder.session);
    let at = |seq| wire::Position {
        boot: wire::Boot(1),
        seq: wire::Seq(seq),
    };
    let files = 2 * crate::owner::touched::HELD as u64 + 1;
    let mut seq = 0;
    for file in 1..=files {
        let name = format!("f{file}");
        let create = wire::Change::Create {
            parent: wire::Object::Held {
                handle: Bytes(&lent),
            },
            name: Bytes(name.as_bytes()),
            id: wire::Made(file),
            new: wire::New::File {},
            mode: 0o644,
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        };
        let write = wire::Change::Write {
            file: wire::Object::Created {
                id: wire::Made(file),
            },
            offset: 0,
            data: Bytes(b"x"),
        };
        for change in [create, write] {
            seq += 1;
            let args = wire::ApplyArgs {
                session,
                grant,
                at: at(seq),
                time: glidenfs_wire::attr::Time::default(),
                change,
                redo: wire::Redo::Run {},
            };
            let mut results = Output::default();
            let answer: Answer<wire::Apply> = fixture.call(
                &mut holder,
                procedure::APPLY,
                &encoded(&args)?,
                &mut results,
            )?;
            assert!(matches!(answer, Answer::Done(wire::Apply::Taken(_))));
        }
    }
    // A byte applied is unwritten until its file is closed to make room or
    // its owner syncs: it counts with the volume's plain writes
    // (onep/limits/bounds.md, dirty pages).
    let unwritten = fixture.export.volume.account().unwritten();
    let counted = unwritten.counts().0;
    assert!(counted > 0 && counted < files, "{counted} counted");
    let args = wire::SyncArgs {
        session,
        upto: at(seq),
    };
    let mut results = Output::default();
    let synced: Answer<wire::Synced> =
        fixture.call(&mut holder, procedure::SYNC, &encoded(&args)?, &mut results)?;
    assert!(
        matches!(&synced, Answer::Done(done) if done.at == at(seq)),
        "{synced:?}"
    );
    assert_eq!(unwritten.counts().0, 0);
    Ok(())
}

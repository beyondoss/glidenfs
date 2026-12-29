//! The holder's way out of a grant, over the wire: pages of ADOPT cut and
//! repeated, a holder that lies, an owner that does not come back, a volume
//! with no room but what is set aside, and META.
use super::{Calls, Client, Fixture, OWNER, encoded, owner, owners, untrusting};
use crate::{
    owner::{Pusher, push::Call},
    status::{ACCESS, BAD_STATE, DELAY, OK},
    volume,
    xdr::{Input, Output, Result, Status},
};
use glidenfs_kernels::ownership::{CAP_BYTES, Millis, OwnerId};
use glidenfs_wire::{
    codec::{Bytes, Xdr},
    owner::{self as wire, Answer, procedure},
};
use rustix::fs::{Mode, OFlags};
use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};

/// The opens and the locks of one page.
type Page<'a> = (&'a [(u64, &'a [u8])], &'a [(u64, u64)]);

const LOOKUP: u32 = 15;
const PUTROOTFH: u32 = 24;

impl Fixture {
    /// A COMPOUND of PUTROOTFH, the export, `path` and then `last`: its status
    /// and reply.
    fn walk(
        &self,
        client: &mut Client,
        path: &[&[u8]],
        last: &[(&[u32], &[&[u8]])],
    ) -> Result<(Status, Vec<u8>)> {
        client.slot_serial += 1;
        let ops = 3 + path.len() + last.len();
        let mut call = Output::default();
        call.words(&[0, 1, u32::try_from(ops).map_err(|_| BAD_STATE)?, 53]);
        call.0.extend_from_slice(&client.session);
        call.words(&[client.slot_serial, 0, 0, 0, PUTROOTFH, LOOKUP]);
        call.opaque(b"v000")?;
        for name in path {
            call.word(LOOKUP);
            call.opaque(name)?;
        }
        for (words, names) in last {
            call.words(words);
            for name in *names {
                call.opaque(name)?;
            }
        }
        let mut reply = Output::default();
        let mut context = crate::nfs::Call::new(call.0.len() + 64, &mut client.bindings);
        crate::nfs::compound(&mut Input(&call.0), &mut reply, &self.export, &mut context)?;
        Ok((Status(Input(&reply.0).word()?), reply.0))
    }

    pub(super) fn handle_of(&self, path: &str) -> Result<Vec<u8>> {
        let file = fs::File::open(self.root.join(path))?;
        Ok(volume::handle_for_test(&self.export.volume, &file)?)
    }

    fn ask<'a, 'b, T: Xdr<'a>>(
        &self,
        client: &mut Client,
        number: u32,
        args: &impl Xdr<'b>,
        results: &'a mut Output,
    ) -> Result<Answer<T>> {
        self.call(client, number, &encoded(args)?, results)
    }

    /// ADOPT of one page: an open of each of `files` for the open-owner of its
    /// place in `opens`, then `locks`. The stateids of the opens.
    pub(super) fn adopt(
        &self,
        client: &mut Client,
        grant: wire::GrantId,
        opens: &[(u64, &[u8])],
        locks: &[(u64, u64)],
    ) -> Result<Answer<Vec<[u8; 16]>>> {
        let args = wire::AdoptArgs {
            session: wire::SessionId(client.session),
            grant,
            opens: wire::List::new(
                opens
                    .iter()
                    .map(|&(id, handle)| wire::AdoptOpen {
                        id,
                        file: wire::Object::Held {
                            handle: Bytes(handle),
                        },
                        access: 3,
                    })
                    .collect(),
            )
            .ok_or(BAD_STATE)?,
            locks: wire::List::new(
                locks
                    .iter()
                    .map(|&(open, offset)| wire::AdoptLock {
                        open,
                        owner: 1,
                        offset,
                        length: 10,
                        write: true,
                    })
                    .collect(),
            )
            .ok_or(BAD_STATE)?,
        };
        let mut results = Output::default();
        let answer: Answer<wire::Adopted> =
            self.ask(client, procedure::ADOPT, &args, &mut results)?;
        Ok(match answer {
            Answer::Done(page) => Answer::Done(page.opens.iter().map(|o| o.stateid).collect()),
            Answer::Refused(status) => Answer::Refused(status),
            Answer::Failed { at, status } => Answer::Failed { at, status },
        })
    }

    pub(super) fn release(&self, client: &mut Client, grant: wire::GrantId) -> Result<usize> {
        let args = wire::ReleaseArgs {
            session: wire::SessionId(client.session),
            grant,
        };
        let mut results = Output::default();
        match self.ask::<wire::Released>(client, procedure::RELEASE, &args, &mut results)? {
            Answer::Done(released) => Ok(released.changed.len()),
            Answer::Refused(status) | Answer::Failed { status, .. } => Err(status),
        }
    }

    /// How many opens and locks another than `client` would see.
    fn held(&self) -> usize {
        let held = self.export.core.held_by_others(crate::ids::ClientId(0));
        held.map_or(usize::MAX, |held| held.len())
    }

    /// The same session over a new connection, after HELLO.
    fn reconnect(&self, client: &mut Client, calls: &Arc<Calls>) -> Result<()> {
        if let (Some(owners), Some(conn)) = (&self.export.owners, client.bindings.named()) {
            owners.closed(conn.0);
        }
        let principal = client.bindings.principal.take();
        client.bindings = crate::session::Bindings::default();
        client.bindings.principal = principal;
        client.bindings.pusher = Some(Arc::clone(calls) as Arc<dyn Pusher>);
        assert!(matches!(
            self.hello(client, OWNER, 1)?,
            Answer::Done(wire::Hello::Welcome { .. })
        ));
        Ok(())
    }

    /// A holder whose grant is the folder `other` only, beside `lent`, which
    /// plain clients go on using.
    fn holder_of_other(&self, calls: &Arc<Calls>) -> Result<(Client, wire::GrantId)> {
        fs::create_dir(self.root.join("other"))?;
        let mut holder = owner(self, calls)?;
        if let Some(owners) = &self.export.owners {
            let lent = self
                .export
                .volume
                .folder_chain(&self.export.core, &self.lent_handle()?)?;
            owners.contend_for_test(lent);
        }
        let handle = self.handle_of("other")?;
        let args = wire::GrantArgs {
            session: wire::SessionId(holder.session),
            handle: Bytes(&handle),
        };
        let mut results = Output::default();
        let answer: Answer<Option<wire::Granted>> =
            self.ask(&mut holder, procedure::GRANT, &args, &mut results)?;
        let Answer::Done(Some(granted)) = answer else {
            return Err(ACCESS);
        };
        assert_eq!(granted.node.len(), 2, "only `other` is lent");
        Ok((holder, granted.grant))
    }
}

/// Every page survives a cut connection and comes to the same when asked
/// again, and the grant can still be given back.
#[test]
fn a_page_cut_off_or_asked_twice_changes_nothing() -> Result<()> {
    let fixture = Fixture::new()?;
    fs::write(fixture.root.join("lent/a"), b"a")?;
    fs::write(fixture.root.join("lent/b"), b"b")?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let (a, b) = (fixture.handle_of("lent/a")?, fixture.handle_of("lent/b")?);
    let pages: [Page<'_>; 3] = [
        (&[(1, &a)], &[]),
        (&[(2, &b)], &[(1, 0)]),
        (&[], &[(2, 100), (1, 0)]),
    ];
    let mut first = Vec::new();
    for (opens, locks) in pages {
        let Answer::Done(stateids) = fixture.adopt(&mut holder, grant, opens, locks)? else {
            return Err(ACCESS);
        };
        first.extend(stateids);
        fixture.reconnect(&mut holder, &calls)?;
    }
    let held = fixture.held();
    assert_eq!(held, 4, "two opens and a lock state under each");
    for (opens, locks) in pages {
        let Answer::Done(again) = fixture.adopt(&mut holder, grant, opens, locks)? else {
            return Err(ACCESS);
        };
        // The same stateids: only the sequence number moves.
        assert!(
            again
                .iter()
                .all(|id| first.iter().any(|f| f[4..] == id[4..]))
        );
    }
    assert_eq!(fixture.held(), held);
    fixture.release(&mut holder, grant)?;
    Ok(())
}

/// A holder that names another's file, or a lock under no open, is told so and
/// given nothing; one that repeats itself for ever grows nothing.
#[test]
fn a_holder_that_lies_gets_nothing() -> Result<()> {
    let fixture = Fixture::new()?;
    fs::write(fixture.root.join("lent/theirs"), b"x")?;
    let calls = Arc::new(Calls::default());
    let mut plain = fixture.client(2, b"plain")?;
    let (mut holder, grant) = fixture.holder_of_other(&calls)?;
    // Looked up by name, so the server knows where it lies.
    assert_eq!(fixture.walk(&mut plain, &[b"lent", b"theirs"], &[])?.0, OK);
    fs::write(fixture.root.join("other/mine"), b"x")?;
    let theirs = fixture.handle_of("lent/theirs")?;
    let mine = fixture.handle_of("other/mine")?;
    assert_eq!(
        fixture.adopt(&mut holder, grant, &[(1, &theirs)], &[])?,
        Answer::Refused(ACCESS)
    );
    assert_eq!(
        fixture.adopt(&mut holder, grant, &[], &[(9, 0)])?,
        Answer::Refused(BAD_STATE)
    );
    assert_eq!(fixture.held(), 0);
    for _ in 0..10_000 {
        let page = fixture.adopt(&mut holder, grant, &[(1, &mine)], &[(1, 0)])?;
        assert!(matches!(page, Answer::Done(_)));
    }
    assert_eq!(fixture.held(), 2);
    Ok(())
}

/// An owner that does not come back after a restart does not make a rival wait,
/// and what it was told to give back is gone.
#[test]
fn an_owner_that_never_returns_is_ended() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    let private = fixture.root.with_extension("private");
    fixture.export.owners = Some(Box::new(owners(&private, &fixture.root)?));
    let mut plain = fixture.client(2, b"plain")?;
    assert_eq!(fixture.look_into_lent(&mut plain)?, DELAY);
    // Grace is one lease: the test's is run out.
    if let Some(owners) = &fixture.export.owners {
        owners.run_grace_out_for_test();
        owners.tick(&fixture.export);
    }
    assert_eq!(fixture.look_into_lent(&mut plain)?, OK);
    Ok(())
}

/// A sync that cannot be made durable ends the owner: the holder is told it
/// failed, and a rival does not wait.
#[test]
fn a_failed_sync_ends_the_owner() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    // The mark cannot be written where a folder lies.
    let private = fixture.root.with_extension("private");
    let mark = private.join(format!("mark-{OWNER:032x}"));
    fs::remove_file(&mark)?;
    fs::create_dir(&mark)?;
    let args = wire::SyncArgs {
        session: wire::SessionId(holder.session),
        upto: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(0),
        },
    };
    let mut results = Output::default();
    let from = crate::report::reported();
    let synced: Answer<wire::Synced> =
        fixture.ask(&mut holder, procedure::SYNC, &args, &mut results)?;
    assert!(matches!(synced, Answer::Failed { .. }));
    let said = crate::report::reports_since(from);
    let why = format!("owner {OWNER:032x} ended, its sync failed: folder ");
    assert!(said.iter().any(|line| line.contains(&why)), "{said:?}");
    let mut plain = fixture.client(2, b"plain")?;
    assert_eq!(fixture.look_into_lent(&mut plain)?, OK);
    Ok(())
}

/// Room set aside for a grant is not free to any plain request: another client
/// reads less space, nobody makes a file into it, and it comes back with the
/// grant.
#[test]
fn room_set_aside_is_not_a_plain_clients_to_take() -> Result<()> {
    const GETATTR: u32 = 9;
    const CREATE: u32 = 6;
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut plain = fixture.client(2, b"plain")?;
    let (mut holder, grant) = fixture.holder_of_other(&calls)?;
    // space_avail is attribute 42.
    let space = |client: &mut Client| -> Result<u64> {
        let (status, reply) =
            fixture.walk(client, &[b"lent"], &[(&[GETATTR, 2, 0, 1 << 10], &[])])?;
        assert_eq!(status, OK);
        let last = reply.len().checked_sub(8).ok_or(BAD_STATE)?;
        Ok(Input(reply.get(last..).ok_or(BAD_STATE)?).quad()?)
    };
    let (theirs, mine) = (space(&mut plain)?, space(&mut holder)?);
    assert!(mine.saturating_sub(theirs) >= CAP_BYTES / 2);
    // Fill until less than what is set aside is left.
    let filler = fs::File::create(fixture.root.join("filler"))?;
    rustix::fs::fallocate(
        &filler,
        rustix::fs::FallocateFlags::empty(),
        0,
        // What is left holds a cap of data, and not what it takes beside.
        theirs.saturating_add(CAP_BYTES / 5),
    )?;
    // NF4DIR, a name and no attributes.
    let make: (&[u32], &[&[u8]]) = (&[CREATE, 2], &[b"d"]);
    let attrs: (&[u32], &[&[u8]]) = (&[0, 0], &[]);
    let create = |client: &mut Client| -> Result<Status> {
        client.slot_serial += 1;
        let mut call = Output::default();
        call.words(&[0, 1, 5, 53]);
        call.0.extend_from_slice(&client.session);
        call.words(&[client.slot_serial, 0, 0, 0, PUTROOTFH, LOOKUP]);
        call.opaque(b"v000")?;
        call.word(LOOKUP);
        call.opaque(b"lent")?;
        call.words(make.0);
        call.opaque(b"d")?;
        call.words(attrs.0);
        let mut reply = Output::default();
        let mut context = crate::nfs::Call::new(call.0.len() + 64, &mut client.bindings);
        crate::nfs::compound(
            &mut Input(&call.0),
            &mut reply,
            &fixture.export,
            &mut context,
        )?;
        Ok(Status(Input(&reply.0).word()?))
    };
    // Only what is kept is in the way: it waits, and the grant is asked back.
    assert_eq!(create(&mut plain)?, DELAY);
    let asked = calls
        .0
        .lock()
        .is_ok_and(|calls| calls.iter().any(|call| matches!(call, Call::Recall(_))));
    assert!(asked, "the holder was not asked");
    // The holder's own plain requests are held to the same: what it takes this
    // way would leave its log no room.
    assert_eq!(create(&mut holder)?, DELAY);
    fixture.release(&mut holder, grant)?;
    assert_eq!(create(&mut plain)?, OK);
    Ok(())
}

/// A connection is one owner's: HELLO under a new id drops the earlier one.
#[test]
fn a_connection_says_hello_as_one_owner_at_a_time() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    for n in 1..=1_000 {
        fixture.hello(&mut holder, OWNER + n, 1)?;
    }
    let owners = fixture.export.owners.as_ref().ok_or(BAD_STATE)?;
    assert_eq!(owners.peers_for_test()?, 1);
    Ok(())
}

/// HELLO under new ids and a sleep of each, without end, leaves a sandbox its
/// bound of sleeps and no more, and its last is among them.
#[test]
fn a_sandbox_has_only_so_many_sleeps_remembered() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    for n in 1..=100 {
        fixture.hello(&mut holder, OWNER + n, 1)?;
        let session = wire::SessionId(holder.session);
        let mut results = Output::default();
        let slept: Answer<()> =
            fixture.ask(&mut holder, procedure::SLEEP, &session, &mut results)?;
        assert!(matches!(slept, Answer::Done(())));
    }
    let owners = fixture.export.owners.as_ref().ok_or(BAD_STATE)?;
    let sleeping = owners
        .table
        .lock()
        .map_err(|_| BAD_STATE)?
        .server
        .sleeping
        .clone();
    assert_eq!(sleeping.len(), 8);
    assert!(sleeping.iter().any(|s| s.owner == OwnerId(OWNER + 100)));
    Ok(())
}

/// META lists the whole lent tree, a folder before what is in it, and a page
/// asked again is the same page; RENEW says which grants are wanted back.
#[test]
fn meta_lists_the_tree_and_renew_names_what_is_wanted() -> Result<()> {
    let fixture = Fixture::new()?;
    fs::create_dir(fixture.root.join("lent/sub"))?;
    fs::write(fixture.root.join("lent/sub/f"), b"f")?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let args = wire::MetaArgs {
        session: wire::SessionId(holder.session),
        grant,
        cursor: wire::Cursor(0),
    };
    let mut listed = Vec::new();
    let mut pages = [Output::default(), Output::default()];
    for results in &mut pages {
        let page: Answer<wire::Page<'_>> =
            fixture.ask(&mut holder, procedure::META, &args, results)?;
        let Answer::Done(page) = page else {
            return Err(ACCESS);
        };
        let names: Vec<&[u8]> = page.nodes.iter().map(|node| node.name.0).collect();
        let at = |name: &[u8]| names.iter().position(|n| *n == name);
        assert!(at(b"lent") < at(b"sub") && at(b"sub") < at(b"f"));
        assert_eq!(page.next, None);
        listed.push(names.concat());
    }
    assert_eq!(listed.first(), listed.get(1));
    let mut plain = fixture.client(2, b"plain")?;
    assert_eq!(fixture.look_into_lent(&mut plain)?, DELAY);
    let args = wire::RenewArgs {
        session: wire::SessionId(holder.session),
        grants: wire::List::new(vec![grant, wire::GrantId(999)]).ok_or(BAD_STATE)?,
    };
    let mut results = Output::default();
    let renewed: Answer<wire::Renewed> =
        fixture.ask(&mut holder, procedure::RENEW, &args, &mut results)?;
    let Answer::Done(renewed) = renewed else {
        return Err(ACCESS);
    };
    assert_eq!(*renewed.recalled, [grant]);
    assert_eq!(*renewed.stale, [wire::GrantId(999)]);
    assert_eq!(
        *calls.0.lock().map_err(|_| BAD_STATE)?,
        [Call::Recall(grant.0)]
    );
    Ok(())
}

/// Outside the grant the holder's yes counts for nothing: a file the server
/// cannot place is opened only if its user may.
#[test]
fn outside_the_grant_the_users_permission_is_asked() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let (mut holder, grant) = fixture.holder_of_other(&calls)?;
    // Never looked up, so the server does not know where it lies.
    let closed = fixture.root.join("lent/closed");
    fs::write(&closed, b"x")?;
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000))?;
    let file = volume::handle_for_test(
        &fixture.export.volume,
        &rustix::fs::open(&closed, OFlags::PATH, Mode::empty())?.into(),
    )?;
    assert_eq!(
        fixture.adopt(&mut holder, grant, &[(1, &file)], &[])?,
        Answer::Refused(ACCESS)
    );
    assert_eq!(fixture.held(), 0);
    Ok(())
}

/// A lapsed owner keeps its folder only until a rival wants it.
#[test]
fn a_lapsed_owner_does_not_make_a_rival_wait() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    // Past the lease.
    fixture.export.core.advance_for_test(200);
    let mut rival = fixture.client(2, b"rival")?;
    assert_eq!(fixture.look_into_lent(&mut rival)?, OK);
    Ok(())
}

/// A file removed while open keeps a hidden name: adopted, it is an ordinary
/// open, and the name goes once the grant and the open have.
#[test]
fn a_kept_file_is_adopted_and_goes_with_its_last_open() -> Result<()> {
    let fixture = Fixture::new()?;
    fs::write(fixture.root.join("lent/gone"), b"x")?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let lent = fixture.lent_handle()?;
    let remove = wire::ApplyArgs {
        session: wire::SessionId(holder.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(1),
        },
        time: glidenfs_wire::attr::Time {
            seconds: 1,
            nanos: 0,
        },
        change: wire::Change::Remove {
            parent: wire::Object::Held {
                handle: Bytes(&lent),
            },
            name: Bytes(b"gone"),
            directory: false,
            keep: Some(wire::Made(7)),
        },
        redo: wire::Redo::Run {},
    };
    let mut results = Output::default();
    let applied: Answer<wire::Apply> =
        fixture.ask(&mut holder, procedure::APPLY, &remove, &mut results)?;
    assert!(matches!(applied, Answer::Done(wire::Apply::Taken(_))));
    let args = wire::AdoptArgs {
        session: wire::SessionId(holder.session),
        grant,
        opens: wire::List::new(vec![wire::AdoptOpen {
            id: 1,
            file: wire::Object::Created { id: wire::Made(7) },
            access: 1,
        }])
        .ok_or(BAD_STATE)?,
        locks: wire::List::new(Vec::new()).ok_or(BAD_STATE)?,
    };
    let mut results = Output::default();
    let adopted: Answer<wire::Adopted> =
        fixture.ask(&mut holder, procedure::ADOPT, &args, &mut results)?;
    assert!(matches!(adopted, Answer::Done(_)));
    fixture.release(&mut holder, grant)?;
    let kept = fixture
        .root
        .join(".glidenfs-new-kept")
        .join(format!("{OWNER:032x}-{:016x}", 7));
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    owners.tick(&fixture.export);
    assert!(kept.exists(), "still open");
    // The holder's client goes, and its open with it.
    let client = crate::sync::lock(&owners.table)?
        .clients
        .get(&OwnerId(OWNER))
        .copied()
        .ok_or(BAD_STATE)?;
    fixture.export.core.forget_for_test(client);
    owners.tick(&fixture.export);
    assert!(!kept.exists());
    Ok(())
}

/// Owners come and go, each leaving a file it removed and holds open: the
/// sweep looks at those files once their owners are gone, and nothing of an
/// owner stays in the server's memory.
#[test]
fn an_owner_that_has_gone_leaves_no_lock_behind() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    // One at a time: a folder is not lent while a removed file is open.
    for n in 0..8_u32 {
        let file = format!("f{n}");
        fs::write(fixture.root.join("lent").join(&file), b"x")?;
        let mut holder = fixture.client(n + 1, file.as_bytes())?;
        holder.bindings.pusher = Some(Arc::clone(&calls) as Arc<dyn Pusher>);
        assert!(matches!(
            fixture.hello(&mut holder, OWNER + u128::from(n), 1)?,
            Answer::Done(wire::Hello::Unknown)
        ));
        let grant = keep_open(&fixture, &mut holder, file.as_bytes())?;
        let args = wire::AdoptArgs {
            session: wire::SessionId(holder.session),
            grant,
            opens: wire::List::new(vec![wire::AdoptOpen {
                id: 1,
                file: wire::Object::Created { id: wire::Made(7) },
                access: 1,
            }])
            .ok_or(BAD_STATE)?,
            locks: wire::List::new(Vec::new()).ok_or(BAD_STATE)?,
        };
        let mut results = Output::default();
        let adopted: Answer<wire::Adopted> =
            fixture.ask(&mut holder, procedure::ADOPT, &args, &mut results)?;
        assert!(matches!(adopted, Answer::Done(_)));
        let client = crate::sync::lock(&owners.table)?
            .clients
            .get(&OwnerId(OWNER + u128::from(n)))
            .copied()
            .ok_or(BAD_STATE)?;
        // Silent, and its client's lease run out: ended with its grant. Its
        // open stays, and so its file, which the next sweep comes to with the
        // owner gone.
        fixture.export.core.advance_for_test(1_000);
        owners.pass_for_test(Millis(90_000_000));
        owners.tick(&fixture.export);
        assert!(crate::sync::lock(&owners.table)?.server.logs.is_empty());
        owners.tick(&fixture.export);
        assert_eq!(fixture.export.volume.kept_names()?.len(), 1);
        fixture.export.core.forget_for_test(client);
        owners.tick(&fixture.export);
        assert!(fixture.export.volume.kept_names()?.is_empty());
    }
    assert_eq!(crate::sync::lock(&owners.applying)?.len(), 0);
    Ok(())
}

/// An owner's holder removes `lent/{name}`, keeping it open as `Made(7)`.
fn keep_open(fixture: &Fixture, holder: &mut Client, name: &[u8]) -> Result<wire::GrantId> {
    let granted = fixture.grant(holder)?.ok_or(ACCESS)?;
    let grant = granted.grant;
    let lent = fixture.lent_handle()?;
    let remove = wire::ApplyArgs {
        session: wire::SessionId(holder.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(granted.applied.seq.0 + 1),
        },
        time: glidenfs_wire::attr::Time {
            seconds: 1,
            nanos: 0,
        },
        change: wire::Change::Remove {
            parent: wire::Object::Held {
                handle: Bytes(&lent),
            },
            name: Bytes(name),
            directory: false,
            keep: Some(wire::Made(7)),
        },
        redo: wire::Redo::Run {},
    };
    let mut results = Output::default();
    let applied: Answer<wire::Apply> =
        fixture.ask(holder, procedure::APPLY, &remove, &mut results)?;
    assert!(matches!(applied, Answer::Done(wire::Apply::Taken(_))));
    Ok(grant)
}

/// The sweep of kept files asks what is open only once nothing more of the
/// owner's can be handed over: a file adopted while it works on another
/// owner's keeps its name.
#[test]
fn a_kept_file_adopted_during_the_sweep_stays() -> Result<()> {
    let fixture = Fixture::new()?;
    fs::write(fixture.root.join("lent/one"), b"x")?;
    fs::write(fixture.root.join("lent/two"), b"x")?;
    let calls = Arc::new(Calls::default());
    let mut first = owner(&fixture, &calls)?;
    let grant = keep_open(&fixture, &mut first, b"one")?;
    fixture.release(&mut first, grant)?;
    let mut second = fixture.client(3, b"second")?;
    second.bindings.pusher = Some(Arc::clone(&calls) as Arc<dyn Pusher>);
    assert!(matches!(
        fixture.hello(&mut second, OWNER + 1, 1)?,
        Answer::Done(wire::Hello::Unknown)
    ));
    let mut grant = keep_open(&fixture, &mut second, b"two")?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    // While the sweep is at the first owner it comes to, the other one adopts.
    let names = fixture.export.volume.kept_names()?;
    let first_swept = names.first().ok_or(BAD_STATE)?.0;
    let mut adopter = second;
    if first_swept == OWNER + 1 {
        fixture.release(&mut adopter, grant)?;
        grant = fixture.grant(&mut first)?.ok_or(ACCESS)?.grant;
        adopter = first;
    }
    let args = wire::AdoptArgs {
        session: wire::SessionId(adopter.session),
        grant,
        opens: wire::List::new(vec![wire::AdoptOpen {
            id: 1,
            file: wire::Object::Created { id: wire::Made(7) },
            access: 1,
        }])
        .ok_or(BAD_STATE)?,
        locks: wire::List::new(Vec::new()).ok_or(BAD_STATE)?,
    };
    let mut met = false;
    owners.sweep_names(&fixture.export, |owner| {
        if owner == OwnerId(first_swept) {
            let mut results = Output::default();
            let adopted: Answer<wire::Adopted> =
                fixture.ask(&mut adopter, procedure::ADOPT, &args, &mut results)?;
            assert!(matches!(adopted, Answer::Done(_)));
            fixture.release(&mut adopter, grant)?;
            met = true;
        }
        Ok(())
    })?;
    assert!(met, "the sweep never came");
    let left = fixture.export.volume.kept_names()?;
    assert_eq!(left.len(), 1, "the file that is open keeps its name");
    assert_ne!(left.first().ok_or(BAD_STATE)?.0, first_swept);
    Ok(())
}

/// Under a grant an open is made without asking permission. Where no folder is
/// lent there is no grant to make it under: a file nobody may open stays shut.
#[test]
fn a_shut_file_is_not_adopted_where_nothing_is_lent() -> Result<()> {
    for policy in untrusting() {
        let fixture = Fixture::under(Some(policy))?;
        fs::write(fixture.root.join("lent/shut"), b"s")?;
        let handle = fixture.handle_of("lent/shut")?;
        let none = fs::Permissions::from_mode(0o0);
        fs::set_permissions(fixture.root.join("lent/shut"), none)?;
        let calls = Arc::new(Calls::default());
        let mut holder = owner(&fixture, &calls)?;
        assert_eq!(fixture.grant(&mut holder)?, None);
        // The number a first grant would have had.
        let made_up = wire::GrantId(1);
        let answer = fixture.adopt(&mut holder, made_up, &[(1, &handle)], &[])?;
        assert!(matches!(answer, Answer::Refused(_)), "{answer:?}");
        assert_eq!(fixture.held(), 0);
    }
    Ok(())
}

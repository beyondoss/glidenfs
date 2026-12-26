//! What one sandbox, or one slow change, may not do to the server or to
//! another: hold a lock every owner needs, grow a buffer past what it is
//! counted as, pile up calls it does not read, or write a log line a request.
use super::*;
use crate::{
    buffers::{Buffers, Share},
    limits::BUFFER,
    owner::{Pusher, push::Call},
    rpc::{ReplyFrame, owner_results},
};
use glidenfs_kernels::ownership::{OwnerId, server::CLIENT_GRANTS};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const OTHER: u128 = 8 << 64 | 8;
/// What a call that nothing holds up is answered within.
const SOON: Duration = Duration::from_secs(5);

fn another(fixture: &Fixture, pusher: Arc<dyn Pusher>) -> Result<Client> {
    let mut client = fixture.client(2, b"second")?;
    client.bindings.pusher = Some(pusher);
    fixture.hello(&mut client, OTHER, 1)?;
    Ok(client)
}

/// APPLY of `change`: whether it was taken at `seq`.
fn apply(
    fixture: &Fixture,
    client: &mut Client,
    grant: wire::GrantId,
    seq: u64,
    change: wire::Change<'_>,
) -> Result<bool> {
    let args = wire::ApplyArgs {
        session: wire::SessionId(client.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(seq),
        },
        time: glidenfs_wire::attr::Time::default(),
        change,
    };
    let mut results = Output::default();
    let answer: Answer<wire::Apply> =
        fixture.call(client, procedure::APPLY, &encoded(&args)?, &mut results)?;
    Ok(matches!(answer, Answer::Done(wire::Apply::Taken(a)) if a.upto.seq.0 == seq))
}

fn held(handle: &[u8]) -> wire::Object<'_> {
    wire::Object::Held {
        handle: Bytes(handle),
    }
}

fn until(what: impl Fn() -> bool) -> Result<()> {
    let began = Instant::now();
    while !what() {
        if began.elapsed() > SOON {
            return Err(SERVERFAULT);
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

/// A SYNC that waits for its owner's running change waits for that owner's log
/// alone: holding the map of all logs meanwhile is a deadlock with the change,
/// should it fail, and a stall of every owner if it does not.
#[test]
fn a_sync_waiting_for_one_owners_log_holds_up_no_other() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let mut other = another(&fixture, Arc::new(Calls::default()))?;
    let lent = fixture.lent_handle()?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    let log = owners.log_for_test(OwnerId(OWNER))?;
    let change = crate::sync::lock(&log)?;
    let (done, answered) = mpsc::channel();
    let answered = thread::scope(|scope| -> Result<bool> {
        scope.spawn(|| {
            let args = wire::SyncArgs {
                session: wire::SessionId(holder.session),
                upto: wire::Position {
                    boot: wire::Boot(1),
                    seq: wire::Seq(0),
                },
                known: wire::Seq(0),
            };
            let mut results = Output::default();
            let _: Result<Answer<wire::Synced>> =
                fixture.call(&mut holder, procedure::SYNC, &encoded(&args)?, &mut results);
            Ok::<_, Status>(())
        });
        until(|| owners.log_waited_for_for_test(&log))?;
        scope.spawn(|| {
            let remove = wire::Change::Remove {
                parent: held(&lent),
                name: Bytes(b"none"),
                directory: false,
                keep: None,
            };
            let _ = apply(&fixture, &mut other, wire::GrantId(999), 1, remove);
            let _ = done.send(());
        });
        let answered = answered.recv_timeout(SOON).is_ok();
        drop(change);
        Ok(answered)
    })?;
    assert!(
        answered,
        "another owner's APPLY waited for this owner's log"
    );
    Ok(())
}

/// The sweep of kept files runs on the thread that accepts connections and
/// says the server lives: it waits for no owner's log.
#[test]
fn the_sweep_leaves_a_busy_owner_for_later() -> Result<()> {
    let fixture = Fixture::new()?;
    fs::write(fixture.root.join("lent/f"), b"")?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let lent = fixture.lent_handle()?;
    let remove = wire::Change::Remove {
        parent: held(&lent),
        name: Bytes(b"f"),
        directory: false,
        keep: Some(wire::Made(9)),
    };
    assert!(apply(&fixture, &mut holder, grant, 1, remove)?);
    fixture.release(&mut holder, grant)?;
    let kept = || fixture.export.volume.kept_names().map(|names| names.len());
    assert_eq!(kept()?, 1);
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    let log = owners.log_for_test(OwnerId(OWNER))?;
    let change = crate::sync::lock(&log)?;
    let (done, swept) = mpsc::channel();
    let swept = thread::scope(|scope| {
        scope.spawn(|| {
            owners.tick(&fixture.export);
            let _ = done.send(());
        });
        let swept = swept.recv_timeout(SOON).is_ok();
        drop(change);
        swept
    });
    assert!(swept, "the sweep waited for an owner's log");
    owners.tick(&fixture.export);
    assert_eq!(kept()?, 0, "the next second's sweep takes it");
    Ok(())
}

/// A grant whose mark file cannot be made is refused. The release of it writes
/// the table, under the lock the failed call was made with.
#[test]
fn a_grant_with_no_mark_file_is_refused() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let private = fixture.root.with_extension("private");
    fs::create_dir(private.join(format!("mark-{OWNER:032x}")))?;
    let (done, answered) = mpsc::channel();
    // Its own thread, left behind if it never comes back.
    thread::spawn(move || {
        let granted = fixture.grant(&mut holder).map(|granted| granted.is_some());
        let _ = done.send(granted);
    });
    // An error here: GRANT never answered.
    let granted = answered.recv_timeout(SOON).map_err(|_| SERVERFAULT)?;
    assert!(!granted?, "granted with no mark file");
    Ok(())
}

/// A pusher whose connection has large buffers.
#[derive(Default)]
struct Lending(Arc<Share>);

impl Pusher for Lending {
    fn push(&self, _: &Call) -> bool {
        true
    }
    fn close(&self) {}
    fn share(&self) -> Option<&Arc<Share>> {
        Some(&self.0)
    }
}

/// An owner call answered into a buffer of the export's pool, as the server
/// answers one.
fn pooled(
    fixture: &Fixture,
    client: &mut Client,
    buffers: &Arc<Buffers>,
    number: u32,
    args: &Output,
) -> Result<ReplyFrame> {
    let mut reply = ReplyFrame::new(buffers.take());
    owner_results(
        &fixture.export,
        &mut client.bindings,
        None,
        number,
        &mut Input(&args.0),
        &mut reply,
    )
    .map_err(|_| crate::xdr::BAD_XDR)?;
    Ok(reply)
}

/// The nodes of every page of the grant, and how many pages there were. No
/// page grows its buffer.
fn walked(fixture: &Fixture, client: &mut Client, grant: wire::GrantId) -> Result<(usize, usize)> {
    let buffers = Arc::<Buffers>::default();
    let (mut nodes, mut pages, mut cursor) = (0, 0, Some(wire::Cursor(0)));
    while let Some(at) = cursor {
        let args = wire::MetaArgs {
            session: wire::SessionId(client.session),
            grant,
            cursor: at,
        };
        let reply = pooled(fixture, client, &buffers, procedure::META, &encoded(&args)?)?;
        let size = if reply.is_large() {
            crate::limits::LARGE_BUFFER
        } else {
            BUFFER
        };
        assert!(
            reply.0.capacity() <= size,
            "page {pages} grew its buffer to {}",
            reply.0.capacity()
        );
        let answer = Answer::<wire::Page<'_>>::decode(&mut Input(&reply.0))
            .map_err(|_| crate::xdr::BAD_XDR)?;
        let Answer::Done(page) = answer else {
            return Err(ACCESS);
        };
        nodes += page.nodes.len();
        pages += 1;
        cursor = page.next;
    }
    Ok((nodes, pages))
}

/// META and the last page of NAMES list far more than a small buffer holds,
/// and a buffer is counted at its first size.
#[test]
fn a_listing_stays_in_the_buffer_it_is_counted_as() -> Result<()> {
    let fixture = Fixture::new()?;
    let long = "n".repeat(200);
    for file in 0..1500 {
        fs::write(fixture.root.join(format!("lent/{long}{file}")), b"")?;
    }
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let (nodes, pages) = walked(&fixture, &mut holder, grant)?;
    // The export's root is what was lent: it, `lent` and the files.
    assert_eq!(nodes, 1502);
    assert!(pages > 1, "small pages: {pages}");
    holder.bindings.pusher = Some(Arc::new(Lending::default()));
    assert_eq!(walked(&fixture, &mut holder, grant)?, (1502, 1));
    Ok(())
}

/// A last page of NAMES whose results no buffer at hand holds is put off with
/// nothing taken, and taken once a large one is lent.
#[test]
fn names_waits_for_a_buffer_its_handles_fit() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    let lent = fixture.lent_handle()?;
    let private = fixture.root.with_extension("private");
    fixture.export.owners = Some(Box::new(owners(&private, &fixture.root)?));
    let mut holder = fixture.client(1, b"holder")?;
    holder.bindings.pusher = Some(Arc::new(Calls::default()));
    fixture.hello(&mut holder, OWNER, 1)?;
    let names: Vec<String> = (0..2000).map(|n| format!("f{n}")).collect();
    let page = |holder: &Client, from: usize, to: usize| -> Result<Output> {
        let named = names
            .iter()
            .enumerate()
            .take(to)
            .skip(from)
            .map(|(n, name)| wire::Named {
                at: wire::Seq(n as u64 + 1),
                change: wire::Change::Create {
                    parent: held(&lent),
                    name: Bytes(name.as_bytes()),
                    id: wire::Made(n as u64 + 1),
                    new: wire::New::File {},
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                },
            })
            .collect();
        encoded(&wire::NamesArgs {
            session: wire::SessionId(holder.session),
            before: u32::try_from(from).map_err(|_| SERVERFAULT)?,
            last: to == names.len(),
            names: wire::List::new(named).ok_or(SERVERFAULT)?,
        })
    };
    let buffers = Arc::<Buffers>::default();
    let send = |holder: &mut Client, args: &Output| -> Result<Option<Status>> {
        let reply = pooled(&fixture, holder, &buffers, procedure::NAMES, args)?;
        let answer = Answer::<wire::NamesMade<'_>>::decode(&mut Input(&reply.0))
            .map_err(|_| crate::xdr::BAD_XDR)?;
        Ok(match answer {
            Answer::Done(_) => None,
            Answer::Refused(status) | Answer::Failed { status, .. } => Some(status),
        })
    };
    let first = page(&holder, 0, 1000)?;
    let last = page(&holder, 1000, 2000)?;
    assert_eq!(send(&mut holder, &first)?, None);
    assert_eq!(send(&mut holder, &last)?, Some(DELAY));
    holder.bindings.pusher = Some(Arc::new(Lending::default()));
    assert_eq!(send(&mut holder, &last)?, None, "the same page again");
    Ok(())
}

/// A connection that takes no data while `full`.
#[derive(Default)]
struct Stalling {
    full: AtomicBool,
    calls: Calls,
}

impl Stalling {
    fn got(&self) -> Vec<Call> {
        self.calls
            .0
            .lock()
            .map(|c: std::sync::MutexGuard<'_, Vec<Call>>| c.clone())
            .unwrap_or_default()
    }
}

impl Pusher for Stalling {
    fn push(&self, call: &Call) -> bool {
        !self.full.load(Ordering::SeqCst) && self.calls.push(call)
    }
    fn close(&self) {}
}

/// What was not sent to a holder that took no data is sent once it takes
/// some: the recall of what another wants, and the PROCEED it waits for.
#[test]
fn a_holder_that_takes_no_data_gets_its_recall_and_proceed_later() -> Result<()> {
    let fixture = Fixture::new()?;
    let holding = Arc::new(Stalling::default());
    let mut holder = fixture.client(1, b"holder")?;
    holder.bindings.pusher = Some(Arc::clone(&holding) as Arc<dyn Pusher>);
    fixture.hello(&mut holder, OWNER, 1)?;
    let granted = fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    let waiting = Arc::new(Stalling::default());
    let mut waiter = another(&fixture, Arc::clone(&waiting) as Arc<dyn Pusher>)?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;

    holding.full.store(true, Ordering::SeqCst);
    waiting.full.store(true, Ordering::SeqCst);
    assert_eq!(fixture.look_into_lent(&mut waiter)?, DELAY);
    owners.tick(&fixture.export);
    assert_eq!(holding.got(), [], "sent to a full connection");
    holding.full.store(false, Ordering::SeqCst);
    owners.tick(&fixture.export);
    assert_eq!(holding.got(), [Call::Recall(granted.grant.0)]);

    fixture.release(&mut holder, granted.grant)?;
    assert_eq!(waiting.got(), [], "sent to a full connection");
    waiting.full.store(false, Ordering::SeqCst);
    owners.tick(&fixture.export);
    assert_eq!(waiting.got(), [Call::Proceed]);
    owners.tick(&fixture.export);
    assert_eq!(waiting.got(), [Call::Proceed], "once");
    Ok(())
}

/// A holder may send a change that cannot be placed as often as it likes: it
/// is counted, not logged each time.
#[test]
fn the_same_bad_change_is_not_logged_each_time() -> Result<()> {
    let fixture = Fixture::new()?;
    fs::write(fixture.root.join("lent/f"), b"")?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let file = fixture.handle_of("lent/f")?;
    fs::remove_file(fixture.root.join("lent/f"))?;
    let before = crate::report::reported();
    for _ in 0..64 {
        let write = wire::Change::Write {
            file: held(&file),
            offset: 0,
            data: Bytes(b"x"),
        };
        let _ = apply(&fixture, &mut holder, grant, 1, write);
    }
    let said = crate::report::reports_since(before);
    let unplaced = said
        .iter()
        .filter(|line| line.contains("no place and no removal"));
    // At most the powers of two up to 64.
    assert!(unplaced.count() <= 7, "{} lines: {said:?}", said.len());
    Ok(())
}

/// A volume under 512 MiB has blocks of 1 KiB, and an owner's mark is one
/// attribute, which must fit one: a folder is lent there, and the mark written
/// again with the grant's room in it.
#[test]
fn a_small_volume_lends_a_folder() -> Result<()> {
    let disk = crate::volume::ext4::Ext4::sized(400 << 20)?;
    let mut fixture = Fixture::within(&disk.export(), None)?;
    fixture._disk = Some(disk);
    assert_eq!(rustix::fs::statvfs(&fixture.root)?.f_frsize, 1024);
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    let args = wire::SyncArgs {
        session: wire::SessionId(holder.session),
        upto: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(0),
        },
        known: wire::Seq(0),
    };
    let mut results = Output::default();
    let answer: Answer<wire::Synced> =
        fixture.call(&mut holder, procedure::SYNC, &encoded(&args)?, &mut results)?;
    assert!(matches!(answer, Answer::Done(_)), "{answer:?}");
    Ok(())
}

/// One client asking under as many owner ids as it likes stops at its share,
/// and another sandbox is still lent a folder.
#[test]
fn one_client_under_many_owners_leaves_grants_for_the_others() -> Result<()> {
    // Room is kept for every grant, or that is what refuses first.
    let disk = crate::volume::ext4::Ext4::sized(96 << 30)?;
    let mut fixture = Fixture::within(&disk.export(), None)?;
    fixture._disk = Some(disk);
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    for n in 0..=CLIENT_GRANTS {
        fs::create_dir(fixture.root.join(format!("d{n}")))?;
    }
    // The export root stays unlent, so each folder is a grant of its own.
    let lent = fixture
        .export
        .volume
        .folder_chain(&fixture.export.core, &fixture.lent_handle()?)?;
    owners.contend_for_test(lent);

    let ask = |client: &mut Client, n: usize| -> Result<Option<wire::Granted>> {
        let handle = fixture.handle_of(&format!("d{n}"))?;
        let args = wire::GrantArgs {
            session: wire::SessionId(client.session),
            handle: Bytes(&handle),
        };
        let mut results = Output::default();
        let answer: Answer<Option<wire::Granted>> =
            fixture.call(client, procedure::GRANT, &encoded(&args)?, &mut results)?;
        match answer {
            Answer::Done(granted) => Ok(granted),
            Answer::Refused(status) | Answer::Failed { status, .. } => Err(status),
        }
    };
    let mut first = fixture.client(1, b"holder")?;
    first.bindings.pusher = Some(Arc::new(Calls::default()));
    let id = |n: usize| (9 << 64) | n as u128;
    let mut held = Vec::new();
    for n in 0..CLIENT_GRANTS {
        fixture.hello(&mut first, id(n), 1)?;
        held.push(ask(&mut first, n)?.ok_or(ACCESS)?.grant);
    }
    fixture.hello(&mut first, id(CLIENT_GRANTS), 1)?;
    assert!(
        ask(&mut first, CLIENT_GRANTS)?.is_none(),
        "one client was lent more than its share"
    );

    let mut second = another(&fixture, Arc::new(Calls::default()))?;
    assert!(
        ask(&mut second, CLIENT_GRANTS)?.is_some(),
        "refused another"
    );

    // What it gives back it may have again.
    fixture.hello(&mut first, id(0), 1)?;
    fixture.release(&mut first, *held.first().ok_or(ACCESS)?)?;
    fixture.hello(&mut first, id(CLIENT_GRANTS), 1)?;
    assert!(ask(&mut first, 0)?.is_some(), "under its share and refused");
    Ok(())
}

/// What APPLY answers `client` for change `seq` under `grant`.
fn answered(
    fixture: &Fixture,
    client: &mut Client,
    grant: wire::GrantId,
    seq: u64,
    change: wire::Change<'_>,
) -> Result<Option<Status>> {
    let args = wire::ApplyArgs {
        session: wire::SessionId(client.session),
        grant,
        at: wire::Position {
            boot: wire::Boot(1),
            seq: wire::Seq(seq),
        },
        time: glidenfs_wire::attr::Time::default(),
        change,
    };
    let mut results = Output::default();
    let answer: Answer<wire::Apply> =
        fixture.call(client, procedure::APPLY, &encoded(&args)?, &mut results)?;
    match answer {
        Answer::Done(wire::Apply::Taken(a)) if a.upto.seq.0 == seq => Ok(None),
        Answer::Failed { status, .. } => Ok(Some(status)),
        _ => Err(SERVERFAULT),
    }
}

/// Audit 11 L11-1: a holder is not trusted to keep to its room. A change past
/// what is left to its grant fails it with NOSPC, so what is kept for another
/// sandbox is still there for the change that one has answered its program.
#[test]
fn a_holder_past_its_room_takes_nothing_kept_for_another() -> Result<()> {
    const CHUNK: usize = 128 << 10;
    // Its blocks, and one of the extent tree.
    const CHUNK_TAKES: u64 = (CHUNK as u64 / 4096) + 1;
    // A small volume has too few shares for two grants.
    let disk = crate::volume::ext4::Ext4::sized(96 << 30)?;
    let mut fixture = Fixture::within(&disk.export(), None)?;
    fixture._disk = Some(disk);
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let mut neighbour = another(&fixture, Arc::new(Calls::default()))?;
    // The export root stays unlent, so each folder is a grant of its own.
    let volume = &fixture.export.volume;
    let root = volume.folder_chain(&fixture.export.core, &fixture.lent_handle()?)?;
    let owners = fixture.export.owners.as_deref().ok_or(ACCESS)?;
    owners.contend_for_test(root);
    let folder = |name: &str| -> Result<Vec<u8>> {
        let path = fixture.root.join(name);
        fs::create_dir(&path)?;
        let file = fs::File::open(&path)?;
        Ok(crate::volume::handle_for_test(volume, &file)?)
    };
    let (mine, other) = (folder("mine")?, folder("other")?);
    let granted = fixture.grant_handle(&mut holder, &mine)?.ok_or(ACCESS)?;
    let beside = fixture
        .grant_handle(&mut neighbour, &other)?
        .ok_or(ACCESS)?;
    let create = |parent| wire::Change::Create {
        parent,
        name: Bytes(b"f"),
        id: wire::Made(1),
        new: wire::New::File {},
        mode: 0o644,
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    };
    let data = vec![1; CHUNK];
    // Over itself each time: it takes room again, and the image stays small.
    let write = || wire::Change::Write {
        file: wire::Object::Created { id: wire::Made(1) },
        offset: 0,
        data: Bytes(&data),
    };
    let made = answered(&fixture, &mut holder, granted.grant, 1, create(held(&mine)))?;
    assert_eq!(made, None);
    // All that fits what the file's name, two blocks, left of the room.
    let fit = (granted.room.blocks - 2) / CHUNK_TAKES;
    for chunk in 0..fit {
        let ran = answered(&fixture, &mut holder, granted.grant, chunk + 2, write())?;
        assert_eq!(ran, None, "chunk {chunk} of {fit}");
    }
    let past = answered(&fixture, &mut holder, granted.grant, fit + 2, write())?;
    assert_eq!(past, Some(crate::status::NO_SPACE));
    for (seq, change) in [(1, create(held(&other))), (2, write())] {
        let ran = answered(&fixture, &mut neighbour, beside.grant, seq, change)?;
        assert_eq!(ran, None, "the neighbour's change {seq}");
    }
    assert_eq!(fs::read(fixture.root.join("other/f"))?, data);
    Ok(())
}

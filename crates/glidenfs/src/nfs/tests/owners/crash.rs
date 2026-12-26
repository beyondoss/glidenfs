//! A server crash after every entry of a log: the scripted owner sends its
//! names and then the log again, and the folder ends as a plain directory
//! where each entry ran once. The disk keeps what the server did before the
//! crash and the server keeps nothing else of its own.
#![allow(
    clippy::indexing_slicing,
    reason = "the test's own log and tables; a bad index fails the test"
)]
use super::*;
use crate::owner::parents::Parents;
use crate::status::{EXIST, GRACE, INVAL};
use std::{collections::HashMap, io::Write as _, os::unix::fs::FileExt as _, path::Path};

/// Names per page of NAMES: small, so that pages matter.
const PAGE: usize = 7;

/// An object of the log: the lent folder, one a CREATE made, or a file that
/// was there before.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Ref {
    Lent,
    Made(u64),
    /// A folder the log made, named by its handle if the holder had it when it
    /// logged the entry.
    Learned(u64),
    Old(u64),
}

#[derive(Clone, Debug)]
enum What {
    File,
    Folder,
    Symlink(&'static str),
}

#[derive(Clone, Debug)]
enum Op {
    Create(Ref, String, u64, What),
    Write(Ref, u64, &'static str),
    Truncate(Ref, u64),
    Rename(Ref, String, Ref, String, Option<u64>),
    Link(Ref, Ref, String),
    Remove(Ref, String, bool, Option<u64>),
    Drop(u64),
}

impl Op {
    fn names(&self) -> bool {
        !matches!(self, Op::Write(..) | Op::Truncate(..))
    }
}

/// Added to the id of `gone{g}` to name `pack{g}`.
const PACK: u64 = 1 << 32;

/// What is there before the log: `old{g}`, `gone{g}` and `pack{g}` of each
/// group.
fn old(group: u64) -> (u64, u64) {
    (group * 2, group * 2 + 1)
}

/// Creates, writes, renames over a file and onto a name just freed, links,
/// removes with and without the file kept, a folder moved, truncates.
fn log(groups: u64) -> Vec<Op> {
    use Op::{Create, Drop, Link, Remove, Rename, Truncate, Write};
    let mut ops = Vec::new();
    for g in 0..groups {
        let id = |n: u64| g * 100 + n;
        let (dir, a, b, a2, x, y, z, s, e, f) = (
            Ref::Made(id(1)),
            id(2),
            id(3),
            id(4),
            id(5),
            id(6),
            id(7),
            id(8),
            id(9),
            id(10),
        );
        let n = |name: &str| name.to_string();
        let (kept_old, gone) = old(g);
        let _ = gone;
        ops.extend([
            Create(Ref::Lent, format!("d{g}"), id(1), What::Folder),
            Create(dir, n("a"), a, What::File),
            Write(Ref::Made(a), 0, "one"),
            Create(dir, n("b"), b, What::File),
            Write(Ref::Made(b), 0, "two"),
            Rename(dir, n("a"), dir, n("b"), None),
            Write(Ref::Made(a), 3, "+"),
            Link(Ref::Made(a), Ref::Lent, format!("h{g}")),
            Create(dir, n("a"), a2, What::File),
            Write(Ref::Made(a2), 0, "again"),
            Rename(dir, n("b"), dir, n("c"), None),
            Rename(dir, n("a"), dir, n("b"), None),
            Truncate(Ref::Made(a), 1),
            Remove(dir, n("c"), false, None),
            Create(dir, n("x"), x, What::File),
            Remove(dir, n("x"), false, Some(id(51))),
            Write(Ref::Made(x), 0, "kept"),
            Drop(id(51)),
            Create(dir, n("y"), y, What::File),
            Create(dir, n("z"), z, What::File),
            Rename(dir, n("z"), dir, n("y"), Some(id(61))),
            Write(Ref::Made(y), 0, "over"),
            Drop(id(61)),
            Create(dir, n("s"), s, What::Symlink("somewhere")),
            Create(dir, n("e"), e, What::Folder),
            Rename(dir, n("e"), Ref::Lent, format!("e{g}"), None),
            Create(Ref::Made(e), n("f"), f, What::File),
            Remove(Ref::Made(e), n("f"), false, None),
            Remove(Ref::Lent, format!("e{g}"), true, None),
            Write(Ref::Old(kept_old), 0, "old"),
            Rename(Ref::Lent, format!("old{g}"), dir, n("old"), None),
            Write(Ref::Old(kept_old), 3, "er"),
            Remove(Ref::Lent, format!("gone{g}"), false, None),
            Link(Ref::Old(old(g).1 + PACK), dir, n("final")),
            Remove(Ref::Lent, format!("pack{g}"), false, None),
            Write(Ref::Old(old(g).1 + PACK), 0, "packed"),
        ]);
        if g > 0 {
            ops.extend([
                Create(Ref::Learned(1), format!("by-handle{g}"), id(11), What::File),
                Rename(
                    Ref::Learned(1),
                    format!("by-handle{g}"),
                    Ref::Made(1),
                    format!("moved{g}"),
                    None,
                ),
            ]);
        }
    }
    ops
}

fn setup(root: &Path, groups: u64) -> Result<()> {
    for g in 0..groups {
        fs::write(root.join(format!("old{g}")), b"")?;
        fs::write(root.join(format!("gone{g}")), b"")?;
        fs::write(root.join(format!("pack{g}")), b"")?;
    }
    Ok(())
}

/// The log run once on a plain directory, through descriptors so that what
/// was moved or removed is still reached.
fn plain(root: &Path, ops: &[Op], groups: u64) -> Result<()> {
    let mut held: HashMap<Ref, fs::File> = HashMap::new();
    held.insert(Ref::Lent, fs::File::open(root)?);
    for g in 0..groups {
        let (id, _) = old(g);
        let file = fs::OpenOptions::new()
            .write(true)
            .open(root.join(format!("old{g}")))?;
        held.insert(Ref::Old(id), file);
        let pack = fs::OpenOptions::new()
            .write(true)
            .open(root.join(format!("pack{g}")))?;
        held.insert(Ref::Old(old(g).1 + PACK), pack);
    }
    for op in ops {
        let canon = |r: Ref| match r {
            Ref::Learned(id) => Ref::Made(id),
            other => other,
        };
        let at = |held: &HashMap<Ref, fs::File>, r: Ref, name: &str| {
            use std::os::fd::AsRawFd;
            PathBuf::from(format!(
                "/proc/self/fd/{}/{name}",
                held[&canon(r)].as_raw_fd()
            ))
        };
        match op {
            Op::Create(dir, name, id, what) => {
                let path = at(&held, *dir, name);
                let made = match what {
                    What::File => fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)?,
                    What::Folder => {
                        fs::create_dir(&path)?;
                        fs::File::open(&path)?
                    }
                    What::Symlink(to) => {
                        std::os::unix::fs::symlink(to, &path)?;
                        continue;
                    }
                };
                held.insert(Ref::Made(*id), made);
            }
            Op::Write(file, offset, data) => {
                held[&canon(*file)].write_all_at(data.as_bytes(), *offset)?;
            }
            Op::Truncate(file, size) => held[&canon(*file)].set_len(*size)?,
            Op::Rename(from, old, to, new, _) => {
                fs::rename(at(&held, *from, old), at(&held, *to, new))?;
            }
            Op::Link(file, dir, name) => {
                use std::os::fd::AsRawFd;
                let from = format!("/proc/self/fd/{}", held[&canon(*file)].as_raw_fd());
                rustix::fs::linkat(
                    rustix::fs::CWD,
                    from,
                    rustix::fs::CWD,
                    at(&held, *dir, name),
                    rustix::fs::AtFlags::SYMLINK_FOLLOW,
                )?;
            }
            Op::Remove(dir, name, true, _) => fs::remove_dir(at(&held, *dir, name))?,
            Op::Remove(dir, name, false, _) => fs::remove_file(at(&held, *dir, name))?,
            Op::Drop(_) => {}
        }
    }
    Ok(())
}

/// Every name under `root`, what it is, what it holds and its link count.
fn tree(root: &Path) -> Result<Vec<(String, String, u64)>> {
    use std::os::unix::fs::MetadataExt;
    let mut found = Vec::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder)? {
            let path = entry?.path();
            let meta = fs::symlink_metadata(&path)?;
            let (holds, links) = if meta.is_dir() {
                folders.push(path.clone());
                ("folder".to_string(), 0)
            } else if meta.is_symlink() {
                (format!("-> {:?}", fs::read_link(&path)?), 1)
            } else {
                (format!("{:?}", fs::read(&path)?), meta.nlink())
            };
            let name = path.strip_prefix(root).map_err(|_| INVAL)?;
            found.push((name.display().to_string(), holds, links));
        }
    }
    found.sort();
    Ok(found)
}

/// The scripted owner of one run.
struct Holder<'a> {
    fixture: Fixture,
    client: Client,
    grant: wire::GrantId,
    ops: &'a [Op],
    /// The handles the server told of, by id.
    known: HashMap<u64, Vec<u8>>,
    /// Whether each entry names its folder by handle, decided when logged.
    by_handle: Vec<Option<bool>>,
    old: HashMap<u64, Vec<u8>>,
    lent: Vec<u8>,
    parents: usize,
}

impl<'a> Holder<'a> {
    fn new(disk: &Path, ops: &'a [Op], groups: u64, parents: usize) -> Result<Self> {
        let fixture = Fixture::within(disk, None)?;
        let lent_dir = fixture.root.join("lent");
        setup(&lent_dir, groups)?;
        let calls = Arc::new(Calls::default());
        let mut client = owner(&fixture, &calls)?;
        let grant = fixture.grant(&mut client)?.ok_or(ACCESS)?.grant;
        let lent = fixture.lent_handle()?;
        let mut old_handles = HashMap::new();
        for g in 0..groups {
            let (id, _) = old(g);
            let file = fs::File::open(lent_dir.join(format!("old{g}")))?;
            old_handles.insert(
                id,
                crate::volume::handle_for_test(&fixture.export.volume, &file)?,
            );
            let pack = fs::File::open(lent_dir.join(format!("pack{g}")))?;
            old_handles.insert(
                old(g).1 + PACK,
                crate::volume::handle_for_test(&fixture.export.volume, &pack)?,
            );
        }
        Ok(Self {
            fixture,
            client,
            grant,
            ops,
            known: HashMap::new(),
            by_handle: vec![None; ops.len()],
            old: old_handles,
            lent,
            parents,
        })
    }

    /// Entry `seq` as the wire has it.
    fn change(&mut self, seq: usize) -> wire::Change<'_> {
        let index = seq - 1;
        let learned = self.ops[index]
            .refs()
            .any(|r| matches!(r, Ref::Learned(id) if self.known.contains_key(&id)));
        let by_handle = *self.by_handle[index].get_or_insert(learned);
        let object = |r: Ref| match r {
            Ref::Lent => wire::Object::Held {
                handle: Bytes(&self.lent),
            },
            Ref::Learned(id) if by_handle => wire::Object::Held {
                handle: Bytes(&self.known[&id]),
            },
            Ref::Made(id) | Ref::Learned(id) => wire::Object::Created { id: wire::Made(id) },
            Ref::Old(id) => wire::Object::Held {
                handle: Bytes(&self.old[&id]),
            },
        };
        match &self.ops[index] {
            Op::Create(dir, name, id, what) => wire::Change::Create {
                parent: object(*dir),
                name: Bytes(name.as_bytes()),
                id: wire::Made(*id),
                new: match what {
                    What::File => wire::New::File {},
                    What::Folder => wire::New::Folder {},
                    What::Symlink(to) => wire::New::Symlink {
                        target: Bytes(to.as_bytes()),
                    },
                },
                mode: 0o755,
                uid: rustix::process::geteuid().as_raw(),
                gid: rustix::process::getegid().as_raw(),
            },
            Op::Write(file, offset, data) => wire::Change::Write {
                file: object(*file),
                offset: *offset,
                data: Bytes(data.as_bytes()),
            },
            Op::Truncate(file, size) => wire::Change::Setattr {
                object: object(*file),
                set: wire::SetAttr {
                    size: Some(*size),
                    ..wire::SetAttr::default()
                },
            },
            Op::Rename(from, old, to, new, keep) => wire::Change::Rename {
                from: object(*from),
                old: Bytes(old.as_bytes()),
                to: object(*to),
                new: Bytes(new.as_bytes()),
                keep: keep.map(wire::Made),
            },
            Op::Link(file, dir, name) => wire::Change::Link {
                object: object(*file),
                parent: object(*dir),
                name: Bytes(name.as_bytes()),
            },
            Op::Remove(dir, name, directory, keep) => wire::Change::Remove {
                parent: object(*dir),
                name: Bytes(name.as_bytes()),
                directory: *directory,
                keep: keep.map(wire::Made),
            },
            Op::Drop(id) => wire::Change::Drop {
                id: wire::Made(*id),
            },
        }
    }

    /// APPLY of entry `seq`, looking a file up when the server cannot place it.
    fn apply(&mut self, seq: usize) -> Result<Answer<()>> {
        let mut looked = false;
        loop {
            let (session, grant) = (wire::SessionId(self.client.session), self.grant);
            let args = encoded(&wire::ApplyArgs {
                session,
                grant,
                at: at(seq),
                time: glidenfs_wire::attr::Time {
                    seconds: 1_000 + seq as u64,
                    nanos: 0,
                },
                change: self.change(seq),
            })?;
            let mut results = Output::default();
            let answer: Answer<wire::Apply> =
                self.fixture
                    .call(&mut self.client, procedure::APPLY, &args, &mut results)?;
            match answer {
                Answer::Done(wire::Apply::Taken(taken)) => {
                    assert_eq!(taken.upto.seq.0, seq as u64);
                    for made in taken.made.iter() {
                        self.known.insert(made.id.0, made.handle.0.to_vec());
                    }
                    return Ok(Answer::Done(()));
                }
                Answer::Done(wire::Apply::Unplaced { .. }) => {
                    // Only a file that was there, not yet moved: by the name
                    // it still has.
                    let (Op::Write(Ref::Old(id), ..) | Op::Link(Ref::Old(id), ..)) =
                        self.ops[seq - 1]
                    else {
                        return Err(STALE);
                    };
                    if std::mem::replace(&mut looked, true) {
                        return Err(SERVERFAULT);
                    }
                    let name = if id > PACK {
                        format!("pack{}", (id - PACK) / 2)
                    } else {
                        format!("old{}", id / 2)
                    };
                    assert_eq!(self.fixture.look_up(&mut self.client, name.as_bytes())?, OK);
                }
                Answer::Refused(status) => return Ok(Answer::Refused(status)),
                Answer::Failed { at, status } => return Ok(Answer::Failed { at, status }),
            }
        }
    }

    fn send(&mut self, from: usize, to: usize, sync_every: usize) -> Result<()> {
        for seq in from..=to {
            let answer = self.apply(seq)?;
            assert_eq!(
                answer,
                Answer::Done(()),
                "entry {seq}: {:?}",
                self.ops[seq - 1]
            );
            if sync_every != 0 && seq % sync_every == 0 {
                self.sync(seq)?;
            }
        }
        Ok(())
    }

    fn sync(&mut self, seq: usize) -> Result<()> {
        let args = encoded(&wire::SyncArgs {
            session: wire::SessionId(self.client.session),
            upto: at(seq),
            known: wire::Seq(0),
        })?;
        let mut results = Output::default();
        let answer: Answer<wire::Synced> =
            self.fixture
                .call(&mut self.client, procedure::SYNC, &args, &mut results)?;
        assert!(matches!(answer, Answer::Done(_)), "sync {seq}: {answer:?}");
        Ok(())
    }

    /// The server goes down and comes back; the answer is where the log is
    /// resent from.
    fn crash(&mut self) -> Result<usize> {
        let private = self.fixture.root.with_extension("private");
        // The old instance is gone before the new one reads.
        self.fixture.export.owners = None;
        let mut restarted = owners(&private, &self.fixture.root)?;
        restarted.parents = Parents::holding(self.parents);
        self.fixture.export.owners = Some(Box::new(restarted));
        self.client = self.fixture.client(1, b"holder")?;
        self.client.bindings.pusher = Some(Arc::new(Calls::default()));
        let answer = self.fixture.hello(&mut self.client, OWNER, 1)?;
        let Answer::Done(wire::Hello::Restarted { applied, .. }) = answer else {
            return Err(SERVERFAULT);
        };
        self.send_names()?;
        Ok(usize::try_from(applied.seq.0).map_err(|_| INVAL)? + 1)
    }

    fn send_names(&mut self) -> Result<()> {
        let named: Vec<usize> = (1..=self.ops.len())
            .filter(|seq| self.ops[seq - 1].names())
            .collect();
        // With no names to send, one empty page says so.
        let mut pages: Vec<&[usize]> = named.chunks(PAGE).collect();
        if pages.is_empty() {
            pages.push(&[]);
        }
        for (page, seqs) in pages.into_iter().enumerate() {
            let mut names = Output::default();
            names.word(u32::try_from(seqs.len()).map_err(|_| INVAL)?);
            for seq in seqs {
                let entry = wire::Named {
                    at: wire::Seq(*seq as u64),
                    change: self.change(*seq),
                };
                entry.encode(&mut names).map_err(|_| INVAL)?;
            }
            let mut args = Output::default();
            wire::SessionId(self.client.session)
                .encode(&mut args)
                .map_err(|_| INVAL)?;
            args.word(u32::try_from(page * PAGE).map_err(|_| INVAL)?);
            args.word(u32::from((page + 1) * PAGE >= named.len()));
            args.0.extend_from_slice(&names.0);
            let mut results = Output::default();
            let answer: Answer<wire::NamesMade> =
                self.fixture
                    .call(&mut self.client, procedure::NAMES, &args, &mut results)?;
            let Answer::Done(made) = answer else {
                eprintln!("names page {page}: {answer:?}");
                return Err(SERVERFAULT);
            };
            for made in made.made.iter() {
                self.known.insert(made.id.0, made.handle.0.to_vec());
            }
        }
        Ok(())
    }
}

use crate::status::{SERVERFAULT, STALE};

impl Op {
    fn refs(&self) -> impl Iterator<Item = Ref> {
        let refs = match self {
            Op::Create(a, ..) | Op::Write(a, ..) | Op::Truncate(a, _) | Op::Remove(a, ..) => {
                [Some(*a), None]
            }
            Op::Rename(a, _, b, ..) | Op::Link(a, b, _) => [Some(*a), Some(*b)],
            Op::Drop(_) => [None, None],
        };
        refs.into_iter().flatten()
    }
}

fn at(seq: usize) -> wire::Position {
    wire::Position {
        boot: wire::Boot(1),
        seq: wire::Seq(seq as u64),
    }
}

/// Run the log with a crash after entry `first` and, if `second` is given,
/// another once the resend has reached it.
fn run(
    disk: &Path,
    ops: &[Op],
    want: &[(String, String, u64)],
    (groups, parents): (u64, usize),
    (first, second): (usize, Option<usize>),
    sync_every: usize,
) -> Result<()> {
    let mut holder = Holder::new(disk, ops, groups, parents)?;
    holder.send(1, first, sync_every)?;
    let mut from = holder.crash()?;
    if let Some(second) = second {
        holder.send(from, second, sync_every)?;
        from = holder.crash()?;
    }
    holder.send(from, ops.len(), sync_every)?;
    holder.sync(ops.len())?;
    let lent = holder.fixture.root.join("lent");
    assert_eq!(
        tree(&lent)?,
        want,
        "crash after {first} then {second:?}, sync every {sync_every}"
    );
    let hidden = holder.fixture.root.join(".glidenfs-new-kept");
    assert_eq!(fs::read_dir(hidden)?.count(), 0, "kept files left");
    let _ = fs::remove_dir_all(holder.fixture.root.with_extension("private"));
    Ok(())
}

/// The plain directory the whole log comes to.
fn wanted(disk: &Path, ops: &[Op], groups: u64) -> Result<Vec<(String, String, u64)>> {
    let root = disk.join("want");
    fs::create_dir(&root)?;
    setup(&root, groups)?;
    plain(&root, ops, groups)?;
    let want = tree(&root)?;
    fs::remove_dir_all(&root)?;
    Ok(want)
}

const EVERY: usize = 1 << 18;

/// Six groups: more than four batches of name changes.
#[test]
fn a_crash_after_any_entry_loses_and_repeats_nothing() -> Result<()> {
    const GROUPS: u64 = 6;
    let disk = crate::volume::ext4::Ext4::roomy()?;
    let ops = log(GROUPS);
    assert!(ops.iter().filter(|op| op.names()).count() > 2 * 32);
    let want = wanted(&disk.export(), &ops, GROUPS)?;
    for first in 0..=ops.len() {
        let sync_every = if first % 2 == 0 { 0 } else { 17 };
        run(
            &disk.export(),
            &ops,
            &want,
            (GROUPS, EVERY),
            (first, None),
            sync_every,
        )?;
    }
    Ok(())
}

#[test]
fn a_second_crash_during_the_resend_is_no_different() -> Result<()> {
    const GROUPS: u64 = 3;
    let disk = crate::volume::ext4::Ext4::roomy()?;
    let ops = log(GROUPS);
    let want = wanted(&disk.export(), &ops, GROUPS)?;
    for first in (0..=ops.len()).step_by(3) {
        for second in (0..=ops.len()).step_by(5) {
            run(
                &disk.export(),
                &ops,
                &want,
                (GROUPS, EVERY),
                (first, Some(second)),
                0,
            )?;
        }
    }
    Ok(())
}

/// With room to remember 16 files' folders, those the names show are found
/// again or looked up.
#[test]
fn a_crash_with_a_table_of_sixteen_parents() -> Result<()> {
    const GROUPS: u64 = 3;
    let disk = crate::volume::ext4::Ext4::roomy()?;
    let ops = log(GROUPS);
    let want = wanted(&disk.export(), &ops, GROUPS)?;
    for first in (0..=ops.len()).step_by(2) {
        run(&disk.export(), &ops, &want, (GROUPS, 16), (first, None), 0)?;
    }
    Ok(())
}

/// A folder the log made is named by id until the holder has its handle, and
/// by handle after: a file created under the one and renamed under the other is
/// found where the rename put it (audit 11 L11-3). The server finds what the
/// log names by handle before it follows the names.
#[test]
fn a_folder_named_by_id_and_then_by_handle_is_one_folder() -> Result<()> {
    use Op::{Create, Rename, Write};
    let disk = crate::volume::ext4::Ext4::roomy()?;
    let n = |name: &str| name.to_string();
    let ops = vec![
        Create(Ref::Lent, n("d"), 1, What::Folder),
        Create(Ref::Made(1), n("x"), 2, What::File),
        Rename(Ref::Learned(1), n("x"), Ref::Lent, n("y"), None),
        Write(Ref::Made(2), 0, "found"),
    ];
    let want = wanted(&disk.export(), &ops, 0)?;
    run(&disk.export(), &ops, &want, (0, EVERY), (3, None), 0)
}

/// Somebody else's file under the name a CREATE made is not that CREATE having
/// run: the owner fails, loudly, and the file stays. A rename over an open file
/// that crashed between the hidden link and the rename is finished.
#[test]
fn a_strangers_file_is_not_taken_for_ours() -> Result<()> {
    use Op::{Create, Rename, Write};
    let disk = crate::volume::ext4::Ext4::roomy()?;
    let n = |name: &str| name.to_string();
    let ops = vec![Create(Ref::Lent, n("f"), 1, What::File)];
    let mut holder = Holder::new(&disk.export(), &ops, 0, EVERY)?;
    holder.send(1, 1, 0)?;
    let file = holder.fixture.root.join("lent/f");
    fs::remove_file(&file)?;
    fs::File::create(&file)?.write_all(b"theirs")?;
    assert_eq!(holder.crash()?, 1);
    let from = crate::report::reported();
    assert_eq!(
        holder.apply(1)?,
        Answer::Failed {
            at: at(1),
            status: EXIST
        }
    );
    let said = crate::report::reports_since(from);
    let why = format!("change failed: create at position 1, errno {}", EXIST.0);
    assert!(said.iter().any(|line| line.contains(&why)), "{said:?}");
    assert_eq!(fs::read(&file)?, b"theirs");

    let ops = vec![
        Create(Ref::Lent, n("y"), 1, What::File),
        Write(Ref::Made(1), 0, "was"),
        Create(Ref::Lent, n("z"), 2, What::File),
        Rename(Ref::Lent, n("z"), Ref::Lent, n("y"), Some(9)),
    ];
    let mut holder = Holder::new(&disk.export(), &ops, 0, EVERY)?;
    holder.send(1, 3, 0)?;
    let root = holder.fixture.root.clone();
    let hidden = root.join(".glidenfs-new-kept");
    fs::create_dir_all(&hidden)?;
    fs::hard_link(
        root.join("lent/y"),
        hidden.join(format!("{OWNER:032x}-{:016x}", 9)),
    )?;
    let from = holder.crash()?;
    holder.send(from, 4, 0)?;
    assert_eq!(
        fs::read(hidden.join(format!("{OWNER:032x}-{:016x}", 9)))?,
        b"was"
    );
    assert!(!root.join("lent/z").exists());
    assert_eq!(fs::read(root.join("lent/y"))?, b"");
    Ok(())
}

/// What a hostile or broken holder sends is refused before anything is looked
/// at or changed.
#[test]
fn hostile_pages_of_names_are_refused() -> Result<()> {
    let disk = crate::volume::ext4::Ext4::roomy()?;
    let ops = vec![Op::Create(Ref::Lent, "f".into(), 1, What::File)];
    let mut holder = Holder::new(&disk.export(), &ops, 0, EVERY)?;
    let page =
        |holder: &mut Holder<'_>, before: u32, last: bool, changes: &[(u64, wire::Change<'_>)]| {
            let names = changes
                .iter()
                .map(|(at, change)| wire::Named {
                    at: wire::Seq(*at),
                    change: *change,
                })
                .collect();
            let args = encoded(&wire::NamesArgs {
                session: wire::SessionId(holder.client.session),
                before,
                last,
                names: wire::List::new(names).ok_or(INVAL)?,
            })?;
            let mut results = Output::default();
            let answer: Answer<wire::NamesMade> =
                holder
                    .fixture
                    .call(&mut holder.client, procedure::NAMES, &args, &mut results)?;
            Ok::<_, Status>(match answer {
                Answer::Done(_) => OK,
                Answer::Refused(status) | Answer::Failed { status, .. } => status,
            })
        };
    let drop = |id| wire::Change::Drop { id: wire::Made(id) };
    // Not restarted: nothing to say.
    assert_eq!(page(&mut holder, 0, true, &[])?, INVAL);
    let private = holder.fixture.root.with_extension("private");
    holder.fixture.export.owners = Some(Box::new(owners(&private, &holder.fixture.root)?));
    holder.client = holder.fixture.client(1, b"holder")?;
    holder.client.bindings.pusher = Some(Arc::new(Calls::default()));
    holder.fixture.hello(&mut holder.client, OWNER, 1)?;
    // Nothing is applied before the names are in.
    assert_eq!(holder.apply(1)?, Answer::Refused(GRACE));
    // A gap, places that do not rise, data, and more than a holder's cap.
    assert_eq!(page(&mut holder, 1, false, &[(2, drop(1))])?, INVAL);
    assert_eq!(
        page(&mut holder, 0, false, &[(2, drop(1)), (2, drop(2))])?,
        INVAL
    );
    let data = wire::Change::Write {
        file: wire::Object::Created { id: wire::Made(1) },
        offset: 0,
        data: Bytes(b"x"),
    };
    assert_eq!(page(&mut holder, 0, false, &[(1, data)])?, INVAL);
    let full: Vec<(u64, wire::Change<'_>)> =
        (0..wire::NAMES as u64).map(|n| (n, drop(n))).collect();
    let pages = wire::NAME_ENTRIES / wire::NAMES;
    for p in 0..=pages {
        let start = (p * wire::NAMES) as u64;
        let changes: Vec<_> = full.iter().map(|(n, c)| (start + n, *c)).collect();
        let before = u32::try_from(p * wire::NAMES).map_err(|_| INVAL)?;
        let expected = if p < pages { OK } else { INVAL };
        assert_eq!(
            page(&mut holder, before, false, &changes)?,
            expected,
            "page {p}"
        );
    }
    // A page that says it holds more than a page may is not read at all.
    let mut args = Output::default();
    wire::SessionId(holder.client.session)
        .encode(&mut args)
        .map_err(|_| INVAL)?;
    args.words(&[0, 1, u32::MAX]);
    let mut results = Output::default();
    let answer = holder.fixture.call::<wire::NamesMade>(
        &mut holder.client,
        procedure::NAMES,
        &args,
        &mut results,
    );
    assert!(answer.is_err());

    // A name outside what was lent is neither looked up nor changed.
    let handle = holder.fixture.lent_handle()?;
    let owners = holder.fixture.export.owners.as_deref().ok_or(ACCESS)?;
    let chain = holder
        .fixture
        .export
        .volume
        .folder_chain(&holder.fixture.export.core, &handle)?;
    crate::sync::lock(&owners.table)?
        .server
        .grants
        .iter_mut()
        .for_each(|g| g.node = chain.clone());
    fs::write(holder.fixture.root.join("out"), b"keep me")?;
    let root = fs::File::open(&holder.fixture.root)?;
    let root = crate::volume::handle_for_test(&holder.fixture.export.volume, &root)?;
    let outside = wire::Change::Remove {
        parent: wire::Object::Held {
            handle: Bytes(&root),
        },
        name: Bytes(b"out"),
        directory: false,
        keep: None,
    };
    assert_eq!(page(&mut holder, 0, true, &[(1, outside)])?, OK);
    let args = encoded(&wire::ApplyArgs {
        session: wire::SessionId(holder.client.session),
        grant: holder.grant,
        at: at(1),
        time: glidenfs_wire::attr::Time::default(),
        change: outside,
    })?;
    let mut results = Output::default();
    let answer: Answer<wire::Apply> =
        holder
            .fixture
            .call(&mut holder.client, procedure::APPLY, &args, &mut results)?;
    assert_eq!(
        answer,
        Answer::Failed {
            at: at(1),
            status: ACCESS
        }
    );
    assert_eq!(fs::read(holder.fixture.root.join("out"))?, b"keep me");
    Ok(())
}

/// A file with two names is in no one folder. One lost its name in a folder P
/// is lent and keeps one that P is not: P's write by handle is not placed
/// where the file was.
#[test]
fn a_name_left_elsewhere_does_not_place_the_file_where_it_was() -> Result<()> {
    let disk = crate::volume::ext4::Ext4::roomy()?;
    let n = |name: &str| name.to_string();
    let ops = vec![
        Op::Create(Ref::Lent, n("a"), 1, What::Folder),
        Op::Create(Ref::Lent, n("b"), 2, What::Folder),
        Op::Create(Ref::Made(1), n("x"), 3, What::File),
        Op::Link(Ref::Made(3), Ref::Made(2), n("y")),
        Op::Remove(Ref::Made(1), n("x"), false, None),
        Op::Write(Ref::Made(3), 0, "two owners"),
    ];
    let mut holder = Holder::new(&disk.export(), &ops, 0, EVERY)?;
    holder.send(1, 5, 0)?;
    // From here P is lent `a` only, as if `b` were Q's.
    let a = fs::File::open(holder.fixture.root.join("lent/a"))?;
    let a = crate::volume::handle_for_test(&holder.fixture.export.volume, &a)?;
    let chain = holder
        .fixture
        .export
        .volume
        .folder_chain(&holder.fixture.export.core, &a)?;
    let owners = holder.fixture.export.owners.as_deref().ok_or(ACCESS)?;
    crate::sync::lock(&owners.table)?
        .server
        .grants
        .iter_mut()
        .for_each(|g| g.node = chain.clone());
    let (session, grant) = (wire::SessionId(holder.client.session), holder.grant);
    let args = encoded(&wire::ApplyArgs {
        session,
        grant,
        at: at(6),
        time: glidenfs_wire::attr::Time::default(),
        change: holder.change(6),
    })?;
    let mut results = Output::default();
    let answer: Answer<wire::Apply> =
        holder
            .fixture
            .call(&mut holder.client, procedure::APPLY, &args, &mut results)?;
    assert_eq!(answer, Answer::Done(wire::Apply::Unplaced { at: at(6) }));
    assert_eq!(fs::read(holder.fixture.root.join("lent/b/y"))?, b"");
    Ok(())
}

/// After a restart a file with two names, both lent, is looked up once and
/// then written: the holder is not sent round for ever.
#[test]
fn a_file_with_two_names_is_written_after_a_restart() -> Result<()> {
    let disk = crate::volume::ext4::Ext4::roomy()?;
    let ops = vec![Op::Write(Ref::Old(0), 0, "both")];
    let mut holder = Holder::new(&disk.export(), &ops, 1, 16)?;
    let lent = holder.fixture.root.join("lent");
    fs::hard_link(lent.join("old0"), lent.join("other"))?;
    assert_eq!(holder.crash()?, 1);
    // `Holder::apply` looks `old0` up when told, and fails if told twice.
    holder.send(1, 1, 0)?;
    assert_eq!(fs::read(lent.join("other"))?, b"both");
    Ok(())
}

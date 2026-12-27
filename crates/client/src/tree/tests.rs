//! What a worker shows after its predecessor died: the records with the ring
//! over them are what was shown before. A unit test: the record's base and the
//! laid position have no other observer.
use super::*;
use crate::kept::{Geometry, Medium};
use glidenfs_wire::{
    codec::Bytes,
    owner::{Made, New, SetAttr},
};
use std::{fs::File, sync::Arc};

const GEOMETRY: Geometry = Geometry {
    slots: 1,
    opens: 1,
    locks: 1,
    nodes: 16,
};

fn memory() -> io::Result<Arc<dyn Medium>> {
    let fd = rustix::fs::memfd_create("tree", rustix::fs::MemfdFlags::CLOEXEC)?;
    rustix::fs::ftruncate(&fd, Kept::length(GEOMETRY))?;
    Ok(Arc::new(File::from(fd)))
}

fn at(seconds: u64) -> Time {
    Time { seconds, nanos: 0 }
}

/// Create, write, rename over an open file, truncate: the successor that lays
/// the same entries over the records shows the same, also when some entries
/// had already left the ring.
#[test]
fn records_and_ring_make_what_was_shown() -> io::Result<()> {
    let memory = memory()?;
    let file = Kept::create(Arc::clone(&memory), GEOMETRY)?;
    let mut tree = Tree::open(&file)?;
    let root = Attr {
        kind: FileType::Directory,
        links: 2,
        ..Attr::default()
    };
    tree.root(Handle([1; 16]), root)?;
    tree.filled(ROOT, GrantId(1))?;
    let old = tree.learn(
        ROOT,
        b"old",
        Handle([2; 16]),
        Attr {
            links: 1,
            size: 9,
            ..Attr::default()
        },
    )?;
    tree.opened(old, 1)?;
    assert!(tree.keeps(old));

    let new = made(0, Position(1));
    let folder = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    let object = Object::Created { id: Made(new.0) };
    let changes = [
        Change::Create {
            parent: folder,
            name: Bytes(b"new"),
            id: Made(new.0),
            new: New::File {},
            mode: 0o644,
            uid: 1,
            gid: 1,
        },
        Change::Write {
            file: object,
            offset: 100,
            data: Bytes(b"abc"),
        },
        Change::Rename {
            from: folder,
            old: Bytes(b"new"),
            to: folder,
            new: Bytes(b"old"),
            keep: Some(Made(old.0)),
        },
        Change::Setattr {
            object,
            set: SetAttr {
                size: Some(2),
                ..SetAttr::default()
            },
        },
    ];
    for (i, change) in changes.iter().enumerate() {
        tree.apply(Position(i as u64 + 1), new, at(i as u64 + 1), change)?;
    }
    assert_eq!(tree.find(ROOT, b"new"), Find::Absent);
    assert_eq!(tree.find(ROOT, b"old"), Find::Node(new));
    assert_eq!(tree.attr(old).map(|a| a.links), Some(0));
    assert_eq!(tree.chains(new), [vec![ROOT, new]]);
    let shown = [tree.attr(ROOT), tree.attr(new)];
    assert_eq!(shown[1].map(|a| (a.size, a.modified)), Some((2, at(4))));
    assert!(tree.closed(old, 1)?);

    // Two entries leave, the second laid twice by a death between the record
    // and the unlink.
    for (i, change) in changes.iter().enumerate().take(2) {
        let position = Position(i as u64 + 1);
        // The write as the ring's index gives it: where it is.
        for _ in 0..2 {
            match change {
                Change::Write { offset, data, .. } => {
                    let end = offset + data.0.len() as u64;
                    tree.lay_write(position, new, at(position.0), *offset, end)?;
                }
                other => tree.lay(position, new, at(position.0), other)?,
            }
        }
    }
    let record = tree.nodes.get(&new).map(|known| known.record.base);
    assert_eq!(record.map(|a| (a.size, a.modified)), Some((103, at(2))));
    let mut next = Tree::open(&Kept::open(memory, GEOMETRY)?)?;
    // The whole ring over the records: what left is not counted twice.
    for (i, change) in changes.iter().enumerate() {
        next.apply(Position(i as u64 + 1), new, at(i as u64 + 1), change)?;
    }
    assert_eq!([next.attr(ROOT), next.attr(new)], shown);
    Ok(())
}

/// The atime shown after a server read is never past what the server's
/// `relatime` is sure to have reached: a unit test, case by case.
#[test]
fn a_server_read_shows_no_later_atime_than_the_last_change() {
    let attr = |accessed, modified, changed| Attr {
        accessed: at(accessed),
        modified: at(modified),
        changed: at(changed),
        ..Attr::default()
    };
    assert_eq!(effect::atime_after_read(&attr(1, 5, 3)), at(5));
    assert_eq!(effect::atime_after_read(&attr(1, 3, 7)), at(7));
    assert_eq!(effect::atime_after_read(&attr(9, 5, 7)), at(9));
}

/// A hole takes no storage: not the one a write past the end leaves, nor the
/// one a longer length makes. A unit test: between a write and the server's
/// answer no mount can tell the two apart from written blocks but by `du`.
#[test]
fn a_hole_takes_no_blocks() {
    let file = effect::made(2, New::File {}, 0o644, 0, 0, at(1));
    let write = |attr, offset, end| effect::written(attr, offset, end, at(2));
    let far = write(file, 1 << 30, (1 << 30) + 1);
    assert_eq!((far.size, far.used), ((1 << 30) + 1, 4096));
    // Into the hole, and across the old end.
    assert_eq!(write(far, 0, 8192).used, 3 * 4096);
    let past = (1 << 30) + 4096;
    assert_eq!(write(far, past, past + 1).used, 2 * 4096);
    // Sequential writes of a dense file, then over it again: exact.
    let dense = write(write(file, 0, 100), 100, 10_000);
    assert_eq!(dense.used, 3 * 4096);
    assert_eq!(write(dense, 0, 10_000).used, 3 * 4096);
    let longer = Change::Setattr {
        object: Object::Created { id: Made(2) },
        set: SetAttr {
            size: Some(1 << 30),
            ..SetAttr::default()
        },
    };
    let longer = effect::after(dense, Role::Object, &longer, at(3));
    assert_eq!((longer.size, longer.used), (1 << 30, 3 * 4096));
}

/// A node the program has open, or that unsent changes are about, is never the
/// one dropped, and a full table says so to the program that asked: a unit
/// test, because filling the mount's million records is not a test.
#[test]
fn a_full_table_drops_only_what_nothing_uses() -> io::Result<()> {
    let file = Kept::create(memory()?, GEOMETRY)?;
    let mut tree = Tree::open(&file)?;
    let folder = Attr {
        kind: FileType::Directory,
        links: 2,
        ..Attr::default()
    };
    tree.root(Handle([1; 16]), folder)?;
    let learnt = |tree: &mut Tree, n: u8| tree.learn(ROOT, &[n], Handle([n; 16]), Attr::default());
    let open = learnt(&mut tree, 2)?;
    tree.opened(open, 2)?;
    let changed = learnt(&mut tree, 3)?;
    let set = SetAttr {
        size: Some(7),
        ..SetAttr::default()
    };
    let object = Object::Held {
        handle: Bytes(&[3; 16]),
    };
    tree.apply(
        Position(1),
        changed,
        at(1),
        &Change::Setattr { object, set },
    )?;
    let idle = learnt(&mut tree, 4)?;
    // Sixteen records: the root, these three, and twelve the kernel knows.
    for n in 5..17 {
        let node = learnt(&mut tree, n)?;
        tree.looked_up(node)?;
    }
    learnt(&mut tree, 17)?;
    assert!(tree.attr(idle).is_none(), "the unused one went");
    assert!(tree.attr(open).is_some() && tree.attr(changed).is_some());
    let next = learnt(&mut tree, 18)?;
    tree.looked_up(next)?;
    let full = learnt(&mut tree, 19);
    assert!(matches!(full, Err(Error::Full)), "{full:?}");
    Ok(())
}

/// A file with two names in one folder is held twice, and the folder stays its
/// parent until both are gone. A unit test: the count of names has no other
/// observer short of two sandboxes.
#[test]
fn two_names_in_one_folder_are_counted_until_both_are_gone() -> io::Result<()> {
    let file = Kept::create(memory()?, GEOMETRY)?;
    let mut tree = Tree::open(&file)?;
    let folder = Attr {
        kind: FileType::Directory,
        links: 2,
        ..Attr::default()
    };
    tree.root(Handle([1; 16]), folder)?;
    let two = Attr {
        links: 2,
        ..Attr::default()
    };
    let node = tree.learn(ROOT, b"a", Handle([2; 16]), two)?;
    assert_eq!(tree.learn(ROOT, b"b", Handle([2; 16]), two)?, node);
    // The folder was never listed, and the file is still looked for in it.
    assert!(tree.names(ROOT).is_none());
    let (names, folders) = tree.seen_at(node);
    for name in [b"a", b"b"] {
        assert!(
            names.contains(&(Handle([1; 16]), name.to_vec())),
            "{names:?}"
        );
    }
    assert!(folders.contains(&Handle([1; 16])), "{folders:?}");
    let chain = vec![ROOT, node];
    assert_eq!(tree.named_chains(node), [chain.clone(), chain.clone()]);
    let remove = |name| Change::Remove {
        parent: Object::Held {
            handle: Bytes(&[1; 16]),
        },
        name: Bytes(name),
        directory: false,
        keep: None,
    };
    tree.apply(Position(1), node, at(1), &remove(b"a"))?;
    assert_eq!(tree.find(ROOT, b"b"), Find::Node(node));
    assert_eq!(tree.named_chains(node), [chain]);
    tree.apply(Position(2), node, at(2), &remove(b"b"))?;
    assert_eq!(tree.parent(node), None);
    Ok(())
}

/// An answer asked before a file was written, arriving after the file left the
/// tree, is one for its folder to ask again.
#[test]
fn an_evicted_nodes_last_change_stays_with_its_folder() -> io::Result<()> {
    let memory = memory()?;
    let file = Kept::create(Arc::clone(&memory), GEOMETRY)?;
    let mut tree = Tree::open(&file)?;
    let root = Attr {
        kind: FileType::Directory,
        links: 2,
        ..Attr::default()
    };
    tree.root(Handle([1; 16]), root)?;
    let attr = Attr {
        links: 1,
        ..Attr::default()
    };
    let child = tree.learn(ROOT, b"child", Handle([2; 16]), attr)?;
    let asked = tree.mark(Position(0));
    let write = Change::Write {
        file: Object::Held {
            handle: Bytes(&[2; 16]),
        },
        offset: 0,
        data: Bytes(b"abc"),
    };
    tree.apply(Position(1), child, at(1), &write)?;
    tree.lay(Position(1), child, at(1), &write)?;
    assert!(!tree.changed_since(ROOT, asked));
    assert!(tree.evict(child)?);
    assert!(tree.changed_since(ROOT, asked));
    Ok(())
}

/// A file system gives a new folder the number of an object that is gone, while
/// the kernel still knows that object. What is lent is found by what was asked
/// for, never by the number alone.
#[test]
fn a_number_used_again_lends_the_folder_asked_for() -> io::Result<()> {
    let file = Kept::create(memory()?, GEOMETRY)?;
    let mut tree = Tree::open(&file)?;
    let folder = |fileid| Attr {
        kind: FileType::Directory,
        fileid,
        links: 2,
        ..Attr::default()
    };
    tree.root(Handle([1; 16]), folder(1))?;
    let gone = tree.learn(ROOT, b"gone", Handle([2; 16]), folder(7))?;
    tree.looked_up(gone)?;
    tree.removed(ROOT, b"gone")?;
    let new = tree.learn(ROOT, b"new", Handle([3; 16]), folder(7))?;
    assert_eq!(tree.lent(Handle([3; 16]), &[1, 7]), Some(vec![ROOT, new]));
    assert_eq!(tree.lent(Handle([2; 16]), &[1, 7]), None);
    // A folder above the one asked for, and one above the mount's root.
    let below = tree.learn(new, b"below", Handle([4; 16]), folder(8))?;
    let asked = Handle([4; 16]);
    assert_eq!(tree.lent(asked, &[1, 7, 8]), Some(vec![ROOT, new, below]));
    assert_eq!(tree.lent(asked, &[1, 7]), Some(vec![ROOT, new]));
    assert_eq!(tree.lent(asked, &[9]), Some(vec![ROOT]));
    // Not where the server says it is.
    assert_eq!(tree.lent(asked, &[1, 9, 8]), None);
    assert_eq!(tree.lent(asked, &[1, 7, 8, 10]), None);
    Ok(())
}

/// Five nodes beside the root: a folder under a grant keeps what the kernel
/// forgot until the grant ends, and a full table takes it first. A unit test:
/// no mount can be made with so small a table.
#[test]
fn a_forgotten_name_stays_while_its_folder_is_lent_and_listed() -> io::Result<()> {
    const SMALL: Geometry = Geometry {
        nodes: 6,
        ..GEOMETRY
    };
    let fd = rustix::fs::memfd_create("tree", rustix::fs::MemfdFlags::CLOEXEC)?;
    rustix::fs::ftruncate(&fd, Kept::length(SMALL))?;
    let file = Kept::create(Arc::new(File::from(fd)), SMALL)?;
    let mut tree = Tree::open(&file)?;
    let folder = Attr {
        kind: FileType::Directory,
        links: 2,
        ..Attr::default()
    };
    let plain = Attr {
        links: 1,
        ..Attr::default()
    };
    tree.root(Handle([1; 16]), folder)?;
    let dir = tree.learn(ROOT, b"dir", Handle([2; 16]), folder)?;
    let mut files = Vec::new();
    for (name, n) in [(b"a", 3), (b"b", 4), (b"c", 5)] {
        files.push(tree.learn(dir, name, Handle([n; 16]), plain)?);
    }
    tree.filled(dir, GrantId(1))?;
    let &[a, b, c] = files.as_slice() else {
        return Err(io::Error::other("three files"));
    };
    let lent = |_| Some(GrantId(1));
    let gone = |_| None;
    // The file, and the listed folder itself.
    assert!(tree.wanted(a, lent) && tree.wanted(dir, lent));
    assert!(!tree.wanted(a, gone));
    assert!(!tree.wanted(a, |_| Some(GrantId(2))));
    // A folder with names here is not dropped from under them.
    assert!(tree.wanted(dir, gone));
    assert_eq!(tree.find(dir, b"a"), Find::Node(a));
    assert_eq!(tree.find(dir, b"z"), Find::Absent);

    // A rename and a remove of kept names leave the folder listed.
    let held = Object::Held {
        handle: Bytes(&[2; 16]),
    };
    let rename = Change::Rename {
        from: held,
        old: Bytes(b"a"),
        to: held,
        new: Bytes(b"d"),
        keep: None,
    };
    tree.apply(Position(1), a, at(1), &rename)?;
    let remove = Change::Remove {
        parent: held,
        name: Bytes(b"b"),
        directory: false,
        keep: None,
    };
    tree.apply(Position(2), b, at(2), &remove)?;
    assert_eq!(tree.find(dir, b"d"), Find::Node(a));
    assert_eq!(tree.find(dir, b"a"), Find::Absent);
    assert_eq!(tree.find(dir, b"b"), Find::Absent);
    assert!(tree.wanted(a, lent) && !tree.wanted(b, lent));
    tree.lay(Position(1), a, at(1), &rename)?;
    tree.lay(Position(2), b, at(2), &remove)?;

    // The table is full: what was forgotten goes, but not a name of the folder
    // being learnt, and another folder it was in is then not listed.
    let other = tree.learn(ROOT, b"other", Handle([7; 16]), folder)?;
    assert_eq!(tree.find(dir, b"d"), Find::Node(a));
    tree.learn_listed(other, b"new", Handle([8; 16]), plain)?;
    assert_eq!(tree.find(dir, b"z"), Find::Unknown);
    assert_eq!(tree.attr(a), None);
    assert!(tree.attr(c).is_none() && tree.attr(dir).is_some());

    // Its names gone and its grant over, the folder is unused.
    assert!(!tree.wanted(dir, gone));
    assert!(tree.unused_nodes().contains(&dir));
    // Learnt into a full table, a folder keeps what was learnt of it before.
    let x = tree.learn_listed(dir, b"x", Handle([9; 16]), plain)?;
    tree.learn_listed(dir, b"y", Handle([10; 16]), plain)?;
    tree.learn_listed(dir, b"w", Handle([11; 16]), plain)?;
    assert_eq!(tree.find(dir, b"x"), Find::Node(x));
    assert_eq!(tree.find(other, b"new"), Find::Unknown);
    println!(
        "a kept name: {} bytes of record, {} of node, and its name twice",
        crate::kept::NODE_CAPACITY,
        std::mem::size_of::<Known>()
    );
    Ok(())
}

/// A folder renamed over another, which a program may hold open (xfstests
/// generic/035): the one replaced has no link, and each folder counts the
/// folders in it, from the same folder and from another.
#[test]
fn a_folder_renamed_over_one_leaves_it_with_no_link() -> io::Result<()> {
    let file = Kept::create(memory()?, GEOMETRY)?;
    let mut tree = Tree::open(&file)?;
    let folder = |links| Attr {
        kind: FileType::Directory,
        links,
        ..Attr::default()
    };
    tree.root(Handle([1; 16]), folder(5))?;
    let a = tree.learn(ROOT, b"a", Handle([2; 16]), folder(2))?;
    let b = tree.learn(ROOT, b"b", Handle([3; 16]), folder(2))?;
    let other = tree.learn(ROOT, b"other", Handle([4; 16]), folder(3))?;
    let c = tree.learn(other, b"c", Handle([5; 16]), folder(2))?;
    let held = |handle: &'static [u8; 16]| Object::Held {
        handle: Bytes(handle),
    };
    let links = |tree: &Tree, node| tree.attr(node).map(|a| a.links);
    let rename = |from, old, to, new| Change::Rename {
        from,
        old: Bytes(old),
        to,
        new: Bytes(new),
        keep: None,
    };
    let root = held(&[1; 16]);
    let within = rename(root, b"a", root, b"b");
    tree.apply(Position(1), a, at(1), &within)?;
    assert_eq!(links(&tree, b), Some(0));
    assert_eq!(links(&tree, ROOT), Some(4));
    let across = rename(root, b"b", held(&[4; 16]), b"c");
    tree.apply(Position(2), a, at(2), &across)?;
    assert_eq!(links(&tree, c), Some(0));
    assert_eq!(links(&tree, ROOT), Some(3));
    assert_eq!(links(&tree, other), Some(3));
    // Moved within its folder with nothing replaced: nothing is counted.
    let plain = rename(held(&[4; 16]), b"c", held(&[4; 16]), b"d");
    tree.apply(Position(3), a, at(3), &plain)?;
    tree.lay(Position(3), a, at(3), &plain)?;
    assert_eq!(links(&tree, other), Some(3));
    Ok(())
}

/// A file renamed over, which has another name left, shows the time of the
/// rename (pjdfstest rename/23): under a grant the server is not asked again.
#[test]
fn a_file_renamed_over_is_changed() -> io::Result<()> {
    let file = Kept::create(memory()?, GEOMETRY)?;
    let mut tree = Tree::open(&file)?;
    let folder = Attr {
        kind: FileType::Directory,
        links: 2,
        ..Attr::default()
    };
    tree.root(Handle([1; 16]), folder)?;
    let linked = Attr {
        links: 2,
        change: 5,
        changed: at(1),
        ..Attr::default()
    };
    let over = tree.learn(ROOT, b"dst", Handle([2; 16]), linked)?;
    tree.learn(ROOT, b"other", Handle([2; 16]), linked)?;
    let moved = tree.learn(ROOT, b"src", Handle([3; 16]), Attr::default())?;
    let root = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    let rename = Change::Rename {
        from: root,
        old: Bytes(b"src"),
        to: root,
        new: Bytes(b"dst"),
        keep: None,
    };
    tree.apply(Position(1), moved, at(7), &rename)?;
    let shown = tree.attr(over).map(|a| (a.links, a.changed, a.change));
    assert_eq!(shown, Some((1, at(7), 6)));
    Ok(())
}

/// A file handle asks for a node the guest kernel forgot: it is still here,
/// for this worker and the next, unless it has no name left.
#[test]
fn a_forgotten_node_is_kept_for_its_handles() -> io::Result<()> {
    let memory = memory()?;
    let file = Kept::create(Arc::clone(&memory), GEOMETRY)?;
    let mut tree = Tree::open(&file)?;
    let folder = Attr {
        kind: FileType::Directory,
        links: 2,
        ..Attr::default()
    };
    tree.root(Handle([1; 16]), folder)?;
    let named = Attr {
        links: 1,
        ..Attr::default()
    };
    let kept = tree.learn(ROOT, b"kept", Handle([2; 16]), named)?;
    let gone = tree.learn(ROOT, b"gone", Handle([3; 16]), Attr::default())?;
    for node in [kept, gone] {
        tree.looked_up(node)?;
        tree.forget(node, 1)?;
        tree.keep_forgotten(node)?;
    }
    assert!(tree.kept.contains(&kept) && tree.attr(kept).is_some());
    assert_eq!(tree.attr(gone), None);
    let successor = Tree::open(&file)?;
    assert!(successor.kept.contains(&kept) && successor.was_told(kept));
    // Learnt and never told: it may be dropped when its grant goes.
    let listed = tree.learn(ROOT, b"listed", Handle([4; 16]), named)?;
    assert!(!tree.was_told(listed) && tree.was_told(kept));
    Ok(())
}

/// Names kept after FORGET have their own limit, far below the table's. A unit
/// test: a mount would need more than that many files.
#[test]
fn names_kept_after_forget_stop_at_their_limit() -> io::Result<()> {
    const ROOMY: Geometry = Geometry {
        nodes: 1 << 17,
        ..GEOMETRY
    };
    let fd = rustix::fs::memfd_create("tree", rustix::fs::MemfdFlags::CLOEXEC)?;
    rustix::fs::ftruncate(&fd, Kept::length(ROOMY))?;
    let file = Kept::create(Arc::new(File::from(fd)), ROOMY)?;
    let mut tree = Tree::open(&file)?;
    let folder = Attr {
        kind: FileType::Directory,
        links: 2,
        ..Attr::default()
    };
    tree.root(Handle([0; 16]), folder)?;
    tree.filled(ROOT, GrantId(1))?;
    let learnt = |tree: &mut Tree, n: usize| {
        let handle = Handle((n as u128 + 1).to_le_bytes());
        let named = Attr {
            links: 1,
            ..Attr::default()
        };
        tree.learn(ROOT, &n.to_le_bytes(), handle, named)
    };
    // One the kernel asked for again is not counted while it knows it.
    let back = learnt(&mut tree, 0)?;
    tree.keep_forgotten(back)?;
    tree.looked_up(back)?;
    let mut first = back;
    for n in 1..=KEPT_MOST {
        let node = learnt(&mut tree, n)?;
        tree.keep_forgotten(node)?;
        if n == 1 {
            first = node;
        }
    }
    assert!(tree.attr(first).is_some(), "as many as the limit stay");
    assert_eq!(tree.find(ROOT, b"never"), Find::Absent);
    let over = learnt(&mut tree, KEPT_MOST + 1)?;
    tree.keep_forgotten(over)?;
    assert!(tree.attr(first).is_none() && tree.attr(over).is_none());
    assert!(tree.attr(back).is_some(), "the kernel knows it");
    // The folder is listed again before a name is said to be absent.
    assert_eq!(tree.find(ROOT, &1_usize.to_le_bytes()), Find::Unknown);
    Ok(())
}

/// The guest kernel drops a file whose lost change nobody has heard of, and
/// looks it up again.
#[test]
fn a_loss_nobody_heard_outlives_the_kernels_forget() -> io::Result<()> {
    let memory = memory()?;
    let file = Kept::create(Arc::clone(&memory), GEOMETRY)?;
    let mut tree = Tree::open(&file)?;
    let root = Attr {
        kind: FileType::Directory,
        links: 2,
        ..Attr::default()
    };
    tree.root(Handle([1; 16]), root)?;
    let attr = Attr {
        links: 1,
        ..Attr::default()
    };
    let child = tree.learn(ROOT, b"child", Handle([2; 16]), attr)?;
    tree.looked_up(child)?;
    tree.lose(child)?;
    tree.forget(child, 1)?;
    tree.keep_forgotten(child)?;
    assert!(!tree.evict(child)?, "an unheard loss was dropped");
    assert_eq!(tree.learn(ROOT, b"child", Handle([2; 16]), attr)?, child);
    assert!(tree.told(child, 7, false)?);
    assert!(tree.evict(child)?, "a told loss keeps its record");
    Ok(())
}

/// Every sandbox shows the server's number. One made here keeps its own only
/// while it is open here.
#[test]
fn an_object_made_here_takes_the_servers_number_once_closed() -> io::Result<()> {
    let file = Kept::create(memory()?, GEOMETRY)?;
    let mut tree = Tree::open(&file)?;
    let root = Attr {
        kind: FileType::Directory,
        links: 2,
        ..Attr::default()
    };
    tree.root(Handle([1; 16]), root)?;
    let node = made(0, Position(1));
    let folder = Object::Held {
        handle: Bytes(&[1; 16]),
    };
    let change = Change::Create {
        parent: folder,
        name: Bytes(b"f"),
        id: Made(node.0),
        new: New::File {},
        mode: 0o644,
        uid: 0,
        gid: 0,
    };
    tree.apply(Position(1), node, at(1), &change)?;
    let mine = tree.number(node);
    tree.opened(node, 1)?;
    let server = Attr {
        links: 1,
        fileid: 7,
        change: 2,
        ..Attr::default()
    };
    let shown = |tree: &mut Tree, served: bool| -> io::Result<u64> {
        let mark = tree.mark(Position(1));
        Ok(tree
            .refresh(node, server, mark, None, || served)?
            .shown()
            .fileid)
    };
    assert_eq!(shown(&mut tree, false)?, mine, "held open in a lent folder");
    tree.closed(node, 1)?;
    assert_eq!(shown(&mut tree, true)?, mine, "held open at the server");
    assert_eq!(shown(&mut tree, false)?, 7);
    assert_eq!(tree.number(node), 7);
    Ok(())
}

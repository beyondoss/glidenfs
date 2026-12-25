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
        // The write as the ring's index gives it: where it ends.
        for _ in 0..2 {
            match change {
                Change::Write { offset, data, .. } => {
                    let end = offset + data.0.len() as u64;
                    tree.lay_write(position, new, at(position.0), end)?;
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

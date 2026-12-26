//! Each message survives the wire, and no prefix of it decodes. The journal
//! keeps changes in this form, so a torn one must never read as another.
use super::*;
use crate::{
    attr::{Attr, FileType, Time},
    codec::Bytes,
    status::{DELAY, IO},
};
use std::fmt::Debug;

fn encoded<'a>(value: &impl Xdr<'a>) -> Coded<Vec<u8>> {
    let mut out = Output::default();
    value.encode(&mut out)?;
    Ok(out.0)
}

fn check<'a, T: Xdr<'a> + PartialEq + Debug>(value: &T, bytes: &'a [u8]) -> Coded<()> {
    for end in 0..bytes.len() {
        let mut x = Input(bytes.get(..end).unwrap_or_default());
        assert_eq!(
            T::decode(&mut x).err(),
            Some(Malformed),
            "prefix {end} of {value:?}"
        );
    }
    let mut x = Input(bytes);
    assert_eq!(&T::decode(&mut x)?, value);
    x.end()
}

/// `check` on the value's own encoding.
macro_rules! survives {
    ($value:expr) => {{
        let value = $value;
        let bytes = encoded(&value)?;
        check(&value, &bytes)?;
    }};
}

fn listed<T, const MAX: usize>(values: Vec<T>) -> Coded<List<T, MAX>> {
    List::new(values).ok_or(Malformed)
}

const SESSION: SessionId = SessionId([2; 16]);
const AT: Position = Position {
    boot: Boot(3),
    seq: Seq(4),
};

fn changes() -> [Change<'static>; 9] {
    let held = |handle| Object::Held {
        handle: Bytes(handle),
    };
    let (folder, file) = (held(b"folder"), held(b"file"));
    let made = Object::Created { id: Made(7) };
    let time = SetTime::Client {
        time: Time {
            seconds: u64::MAX,
            nanos: 999_999_999,
        },
    };
    [
        Change::Write {
            file: made,
            offset: u64::MAX - 3,
            data: Bytes(b"abc"),
        },
        Change::Setattr {
            object: file,
            set: SetAttr {
                mode: Some(0),
                uid: Some(1),
                gid: None,
                size: Some(1 << 40),
                accessed: Some(SetTime::Server {}),
                modified: Some(time),
            },
        },
        Change::Rename {
            from: folder,
            old: Bytes(b"a"),
            to: made,
            new: Bytes(b"b"),
            keep: Some(Made(3)),
        },
        Change::Link {
            object: file,
            parent: folder,
            name: Bytes(b"l"),
        },
        Change::Remove {
            parent: folder,
            name: Bytes(b"gone"),
            directory: true,
            keep: None,
        },
        Change::Remove {
            parent: folder,
            name: Bytes(b""),
            directory: false,
            keep: Some(Made(u64::MAX)),
        },
        Change::Create {
            parent: folder,
            name: Bytes(b"s"),
            id: Made(8),
            new: New::Symlink {
                target: Bytes(b"to"),
            },
            mode: 0o777,
            uid: 1,
            gid: 2,
        },
        Change::Create {
            parent: made,
            name: Bytes(b"f"),
            id: Made(9),
            new: New::File {},
            mode: 0o600,
            uid: 0,
            gid: 0,
        },
        Change::Drop { id: Made(3) },
    ]
}

#[test]
fn every_change_survives_and_no_torn_one_reads() -> Coded<()> {
    for change in changes() {
        survives!(ApplyArgs {
            session: SESSION,
            grant: GrantId(1),
            at: AT,
            time: Time {
                seconds: 1,
                nanos: 2
            },
            change,
            redo: Redo::Run {},
        });
    }
    Ok(())
}

#[test]
fn every_call_and_result_survives() -> Coded<()> {
    for redo in [
        Redo::Run {},
        Redo::Skip {},
        Redo::Check {
            from: Some(Expected {
                id: Made(1),
                new: New::Folder {},
            }),
            to: None,
        },
        Redo::IfThere { gone: true },
    ] {
        survives!(ApplyArgs {
            session: SESSION,
            grant: GrantId(1),
            at: AT,
            time: Time {
                seconds: 1,
                nanos: 2
            },
            change: Change::Skipped {},
            redo,
        });
    }
    survives!(HelloArgs {
        version: VERSION,
        session: SESSION,
        owner: OwnerId([7; 16]),
        at: AT,
    });
    survives!(Hello::Welcome {
        applied: AT,
        held: listed(vec![GrantId(1), GrantId(2)])?,
        instance: 9,
        mark: None,
    });
    survives!(Hello::Welcome {
        applied: AT,
        held: listed(vec![GrantId(1)])?,
        instance: u64::MAX,
        mark: Some(Seq(7)),
    });
    survives!(Hello::Unknown);
    survives!(Hello::Version(2));
    survives!(FindArgs {
        session: SESSION,
        items: listed(vec![Sought {
            id: Made(2),
            new: New::Symlink {
                target: Bytes(b"to"),
            },
            places: listed(vec![
                Place::In {
                    folder: Bytes(b"fh"),
                    name: Bytes(b"n"),
                },
                Place::Under {
                    item: 0,
                    name: Bytes(b"m"),
                },
                Place::Kept { keep: Made(3) },
            ])?,
            handles: listed(vec![Bytes(b"h")])?,
        }])?,
    });
    survives!(Found {
        handles: listed(vec![Some(Bytes(b"h")), None])?,
    });
    survives!(GrantArgs {
        session: SESSION,
        handle: Bytes(b"h"),
    });
    survives!(Some(Granted {
        grant: GrantId(1),
        applied: AT,
        node: listed(vec![2, 11])?,
        room: Room {
            opens: 1,
            locks: 2,
            blocks: 3,
            inodes: 4,
        },
        ids: 65_536,
        oldest: u64::MAX,
        newest: 15_032_385_535,
        keeps: 40_000,
    }));
    survives!(MetaArgs {
        session: SESSION,
        grant: GrantId(1),
        cursor: Cursor(4),
    });
    survives!(Page {
        nodes: listed(vec![Node {
            parent: 2,
            name: Bytes(b"n"),
            handle: Bytes(b"fh"),
            attr: Attr {
                kind: FileType::Symlink,
                size: 3,
                ..Attr::default()
            },
            target: Bytes(b"abc"),
        }])?,
        next: Some(Cursor(8)),
    });
    survives!(Applied {
        upto: AT,
        made: listed(vec![Known {
            id: Made(7),
            handle: Bytes(b"fh"),
        }])?,
    });
    survives!(Apply::Unplaced { at: AT });
    survives!(SyncArgs {
        session: SESSION,
        upto: AT,
    });
    survives!(AdoptArgs {
        session: SESSION,
        grant: GrantId(1),
        opens: listed(vec![AdoptOpen {
            id: 5,
            file: Object::Created { id: Made(7) },
            access: 3,
        }])?,
        locks: listed(vec![AdoptLock {
            open: 5,
            owner: 6,
            offset: 0,
            length: u64::MAX,
            write: true,
        }])?,
    });
    survives!(Adopted {
        opens: listed(vec![AdoptedOpen {
            id: 5,
            stateid: [3; 16],
            change: 9,
        }])?,
        locks: listed(vec![AdoptedLock {
            open: 5,
            owner: 6,
            stateid: [4; 16],
        }])?,
    });
    survives!(RenewArgs {
        session: SESSION,
        grants: listed(vec![GrantId(1)])?,
    });
    survives!(Renewed {
        recalled: listed(vec![GrantId(1)])?,
        stale: listed(vec![GrantId(2)])?,
    });
    survives!(Synced {
        at: AT,
        applied: AT.seq,
        kept: listed(vec![Kept {
            grant: GrantId(1),
            blocks: 2,
            inodes: 3,
        }])?,
    });
    survives!(ReleaseArgs {
        session: SESSION,
        grant: GrantId(9),
    });
    survives!(Recall { grant: GrantId(9) });
    survives!(Proceed {
        handle: Bytes(b"h")
    });
    for answer in [
        Answer::Done(AT),
        Answer::Refused(DELAY),
        Answer::Failed { at: AT, status: IO },
    ] {
        survives!(answer);
    }
    Ok(())
}

// A count past the limit is refused before anything is read for it.
#[test]
fn a_list_longer_than_its_type_is_neither_built_nor_read() {
    assert!(List::<u64, 2>::new(vec![1, 2, 3]).is_none());
    let mut out = Output::default();
    out.words(&[3, 0, 1, 0, 2, 0, 3]);
    assert_eq!(
        List::<u64, 2>::decode(&mut Input(&out.0)).err(),
        Some(Malformed)
    );
}

// A refusal that read back as success or as a lost log would be silent.
#[test]
fn no_refusal_is_written_as_another_answer() {
    for status in [OK, Status(u32::MAX)] {
        assert_eq!(encoded(&Answer::<()>::Refused(status)), Err(Malformed));
    }
}

// The one count of what a change takes, which the holder and the server both use.
#[test]
fn every_kind_of_change_takes_what_it_makes() {
    use glidenfs_kernels::ownership::room::Takes;
    let folder = Object::Created { id: Made(1) };
    let name = Bytes(b"n".as_slice());
    let create = |new| Change::Create {
        parent: folder,
        name,
        id: Made(2),
        new,
        mode: 0,
        uid: 0,
        gid: 0,
    };
    let remove = |keep| Change::Remove {
        parent: folder,
        name,
        directory: false,
        keep,
    };
    for (change, takes) in [
        (
            Change::Write {
                file: folder,
                offset: 7,
                data: Bytes(b"abc".as_slice()),
            },
            Takes::Write { offset: 7, len: 3 },
        ),
        (create(New::File {}), Takes::File),
        (create(New::Fifo {}), Takes::File),
        (create(New::Socket {}), Takes::File),
        (create(New::Folder {}), Takes::Folder),
        (
            create(New::Symlink {
                target: Bytes(b"t".as_slice()),
            }),
            Takes::Symlink,
        ),
        (
            Change::Rename {
                from: folder,
                old: name,
                to: folder,
                new: name,
                keep: None,
            },
            Takes::Name,
        ),
        (
            Change::Link {
                object: folder,
                parent: folder,
                name,
            },
            Takes::Name,
        ),
        (remove(Some(Made(3))), Takes::Name),
        (remove(None), Takes::Nothing),
        (
            Change::Setattr {
                object: folder,
                set: SetAttr::default(),
            },
            Takes::Nothing,
        ),
        (Change::Drop { id: Made(3) }, Takes::Nothing),
        (Change::Skipped {}, Takes::Nothing),
    ] {
        assert_eq!(change.takes(), takes, "{change:?}");
    }
}

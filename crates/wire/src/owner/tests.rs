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

const SESSION: SessionId = SessionId([2; 16]);
const AT: Position = Position {
    boot: Boot(3),
    seq: Seq(4),
};

fn changes() -> [Change<'static>; 6] {
    let (folder, file) = (Bytes(b"folder"), Bytes(b"file"));
    let time = SetTime::Client {
        time: Time {
            seconds: u64::MAX,
            nanos: 999_999_999,
        },
    };
    [
        Change::Write {
            file,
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
            to: folder,
            new: Bytes(b"b"),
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
        },
        Change::Remove {
            parent: folder,
            name: Bytes(b""),
            directory: false,
        },
    ]
}

#[test]
fn every_change_survives_and_no_torn_one_reads() -> Coded<()> {
    for change in changes() {
        survives!(ApplyArgs {
            session: SESSION,
            grant: GrantId(1),
            at: AT,
            change,
        });
    }
    Ok(())
}

#[test]
fn every_call_and_result_survives() -> Coded<()> {
    survives!(HelloArgs {
        version: VERSION,
        session: SESSION,
        owner: OwnerId([7; 16]),
        at: AT,
    });
    survives!(Hello::Welcome {
        applied: AT,
        held: vec![GrantId(1), GrantId(2)],
    });
    survives!(Hello::Version(2));
    survives!(GrantArgs {
        session: SESSION,
        handle: Bytes(b"h"),
    });
    survives!(Some(Granted {
        grant: GrantId(1),
        applied: AT,
        node: vec![2, 11],
        room: Room {
            opens: 1,
            locks: 2,
            blocks: 3,
            inodes: 4,
        },
    }));
    survives!(MetaArgs {
        session: SESSION,
        grant: GrantId(1),
        cursor: Cursor(4),
    });
    survives!(Page {
        nodes: vec![Node {
            parent: 2,
            name: Bytes(b"n"),
            handle: Bytes(b"fh"),
            attr: Attr {
                kind: FileType::Symlink,
                size: 3,
                ..Attr::default()
            },
            target: Bytes(b"abc"),
        }],
        next: Some(Cursor(8)),
    });
    survives!(Applied { upto: AT });
    survives!(SyncArgs {
        session: SESSION,
        upto: AT,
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

// A refusal that read back as success or as a lost log would be silent.
#[test]
fn no_refusal_is_written_as_another_answer() {
    for status in [OK, Status(u32::MAX)] {
        assert_eq!(encoded(&Answer::<()>::Refused(status)), Err(Malformed));
    }
}

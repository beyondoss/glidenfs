//! Each message survives the wire, and no prefix of it decodes (design §2).
//! The journal keeps entries in this form, so a torn entry must never read as
//! another.
use super::*;
use crate::{
    attr::{FileType, Time},
    status::{BAD_XDR, DELAY},
};
use std::fmt::Debug;

fn encoded<'a>(value: &impl Xdr<'a>) -> Result<Vec<u8>> {
    let mut out = Output::default();
    value.encode(&mut out)?;
    Ok(out.0)
}

fn check<'a, T: Xdr<'a> + PartialEq + Debug>(value: &T, bytes: &'a [u8]) -> Result<()> {
    for end in 0..bytes.len() {
        let mut x = Input(bytes.get(..end).unwrap_or_default());
        assert_eq!(
            T::decode(&mut x).err(),
            Some(BAD_XDR),
            "prefix {end} of {value:?}"
        );
    }
    let mut x = Input(bytes);
    assert_eq!(&T::decode(&mut x)?, value);
    x.end()
}

fn changes() -> Vec<Change<'static>> {
    let folder = Object::Handle(b"folder-handle");
    let file = Object::Created(7);
    let create = |new| Change::Create {
        parent: folder,
        name: b"name",
        new,
        mode: 0o4755,
    };
    let time = SetTime::Client(Time {
        seconds: -1,
        nanos: 999_999_999,
    });
    vec![
        create(New::File),
        create(New::Directory),
        create(New::Symlink(b"../target")),
        create(New::Fifo),
        create(New::Socket),
        create(New::Block(8, 1)),
        create(New::Character(1, 3)),
        Change::Write {
            file,
            offset: u64::MAX - 3,
            data: b"abc",
        },
        Change::Setattr {
            object: file,
            set: SetAttr {
                mode: Some(0),
                uid: Some(1),
                gid: None,
                size: Some(1 << 40),
                accessed: Some(SetTime::Server),
                modified: Some(time),
            },
        },
        Change::Rename {
            from: folder,
            old: b"a",
            to: file,
            new: b"b",
        },
        Change::Link {
            object: file,
            parent: folder,
            name: b"l",
        },
        Change::Remove {
            parent: folder,
            name: b"gone",
            directory: true,
        },
    ]
}

#[test]
fn every_entry_survives_and_no_torn_one_reads() -> Result<()> {
    for change in changes() {
        let args = ApplyArgs {
            grant: GrantRef {
                session: [9; 16],
                number: 3,
            },
            seq: 11,
            entry: Entry {
                caller: Caller {
                    uid: 1,
                    gid: 2,
                    groups: vec![3, 4],
                },
                change,
            },
        };
        let bytes = encoded(&args)?;
        check(&args, &bytes)?;
    }
    Ok(())
}

#[test]
fn every_call_and_result_survives() -> Result<()> {
    let grant = GrantRef {
        session: [1; 16],
        number: 5,
    };
    let call = GrantArgs {
        session: [2; 16],
        handle: b"h",
    };
    check(&call, &encoded(&call)?)?;
    let granted = Some(Granted {
        number: 1,
        position: 2,
    });
    check(&granted, &encoded(&granted)?)?;
    let meta = MetaArgs { grant, cursor: 4 };
    check(&meta, &encoded(&meta)?)?;
    let page = Page {
        nodes: vec![Node {
            parent: 2,
            name: b"n",
            handle: b"fh",
            attr: Attr {
                kind: FileType::Symlink,
                size: 3,
                ..Attr::default()
            },
            target: b"abc",
        }],
        next: Some(8),
    };
    check(&page, &encoded(&page)?)?;
    let applied = Applied {
        position: 6,
        created: Some(b"fh"),
    };
    check(&applied, &encoded(&applied)?)?;
    let holdings = Holdings {
        recalled: vec![1],
        held: vec![1, 2],
    };
    check(&holdings, &encoded(&holdings)?)
}

#[test]
fn a_refusal_carries_no_value() -> Result<()> {
    for said in [Ok(7_u64), Err(DELAY)] {
        let mut out = Output::default();
        reply(&mut out, &said)?;
        assert_eq!(read_reply::<u64>(&mut Input(&out.0))?, said);
    }
    Ok(())
}

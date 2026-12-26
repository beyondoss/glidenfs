//! A plain client keeps what it read of a file until its change value moves, so
//! each change of an owner's log must move it, as a plain request would.
use super::*;

fn held(handle: &[u8]) -> wire::Object<'_> {
    wire::Object::Held {
        handle: Bytes(handle),
    }
}

#[test]
fn what_an_owner_changes_has_another_change_value() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let session = wire::SessionId(holder.session);
    let lent = fixture.lent_handle()?;
    let value = |handle: &[u8]| -> Result<u64> {
        let object = crate::volume::object_for_test(handle)?;
        Ok(fixture.export.core.change_of(object))
    };
    let mut seq = 0;
    let mut made = std::collections::BTreeMap::new();
    // Each of `moved` has another value once the change is applied.
    let mut apply = |change,
                     moved: &[&[u8]],
                     made: &mut std::collections::BTreeMap<u64, Vec<u8>>|
     -> Result<()> {
        seq += 1;
        let before = moved.iter().map(|h| value(h)).collect::<Result<Vec<_>>>()?;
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
        let Answer::Done(wire::Apply::Taken(applied)) = answer else {
            eprintln!("change {seq}: {answer:?}");
            return Err(ACCESS);
        };
        assert_eq!(applied.upto.seq.0, seq);
        for known in applied.made.iter() {
            made.insert(known.id.0, known.handle.0.to_vec());
        }
        for (at, (handle, before)) in moved.iter().zip(before).enumerate() {
            assert_ne!(value(handle)?, before, "change {seq}, object {at}");
        }
        Ok(())
    };
    let create = |parent, name, id, new| wire::Change::Create {
        parent,
        name: Bytes(name),
        id: wire::Made(id),
        new,
        mode: 0o755,
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    };
    let folder = wire::New::Folder {};
    apply(create(held(&lent), b"from", 1, folder), &[&lent], &mut made)?;
    let folder = wire::New::Folder {};
    apply(create(held(&lent), b"to", 2, folder), &[&lent], &mut made)?;
    let (from, to) = (
        made.get(&1).cloned().ok_or(ACCESS)?,
        made.get(&2).cloned().ok_or(ACCESS)?,
    );
    let file = wire::New::File {};
    apply(create(held(&from), b"file", 3, file), &[&from], &mut made)?;
    let file = wire::New::File {};
    apply(create(held(&to), b"over", 4, file), &[&to], &mut made)?;
    let (file, over) = (
        made.get(&3).cloned().ok_or(ACCESS)?,
        made.get(&4).cloned().ok_or(ACCESS)?,
    );
    let write = |data| wire::Change::Write {
        file: held(&file),
        offset: 0,
        data: Bytes(data),
    };
    apply(write(b"before"), &[&file], &mut made)?;
    // The same size: only the change value says that the bytes are others.
    apply(write(b"behind"), &[&file], &mut made)?;
    apply(
        wire::Change::Link {
            object: held(&file),
            parent: held(&to),
            name: Bytes(b"second"),
        },
        &[&file, &to],
        &mut made,
    )?;
    apply(
        wire::Change::Rename {
            from: held(&from),
            old: Bytes(b"file"),
            to: held(&to),
            new: Bytes(b"over"),
            keep: None,
        },
        &[&from, &to, &file, &over],
        &mut made,
    )?;
    apply(
        wire::Change::Remove {
            parent: held(&to),
            name: Bytes(b"over"),
            directory: false,
            keep: None,
        },
        &[&to, &file],
        &mut made,
    )
}

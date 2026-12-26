//! A plain request noted where its file was while a rename takes it elsewhere,
//! and a folder that is asked for while a rename runs.
use super::{Calls, Client, Fixture, owner};
use crate::{
    nfs::{Call as Compound, compound},
    status::{OK, SERVERFAULT},
    xdr::{Input, Output, Result, Status},
};
use std::{cell::RefCell, fs, os::unix::fs::PermissionsExt, rc::Rc, sync::Arc};

/// SEQUENCE, then `ops` operations already encoded in `rest`.
fn send(fixture: &Fixture, client: &mut Client, ops: u32, rest: &Output) -> Result<Status> {
    client.slot_serial += 1;
    let mut call = Output::default();
    call.words(&[0, 1, ops + 1, 53]);
    call.0.extend_from_slice(&client.session);
    call.words(&[client.slot_serial, 0, 0, 0]);
    call.0.extend_from_slice(&rest.0);
    let mut reply = Output::default();
    let mut context = Compound::new(call.0.len() + 64, &mut client.bindings);
    compound(
        &mut Input(&call.0),
        &mut reply,
        &fixture.export,
        &mut context,
    )?;
    Ok(Status(Input(&reply.0).word()?))
}

/// PUTROOTFH and a LOOKUP of each of `path`.
fn walk(out: &mut Output, path: &[&[u8]]) -> Result<()> {
    out.word(24);
    for name in path {
        out.word(15);
        out.opaque(name)?;
    }
    Ok(())
}

/// WRITE `v000/<path>` with the anonymous stateid: no open says who has it.
fn write(fixture: &Fixture, client: &mut Client, path: &[&[u8]]) -> Result<Status> {
    let mut ops = Output::default();
    let mut full: Vec<&[u8]> = vec![b"v000"];
    full.extend_from_slice(path);
    walk(&mut ops, &full)?;
    ops.word(38);
    ops.words(&[0, 0, 0, 0]);
    ops.quad(0);
    ops.word(2);
    ops.opaque(b"plain")?;
    // PUTROOTFH, a LOOKUP of each name and the WRITE.
    let count = u32::try_from(full.len() + 2).map_err(|_| crate::xdr::BAD_XDR)?;
    send(fixture, client, count, &ops)
}

/// RENAME `old` in `v000/a` to `new` in `v000/<into>`.
fn rename(
    fixture: &Fixture,
    client: &mut Client,
    old: &[u8],
    into: &[u8],
    new: &[u8],
) -> Result<Status> {
    let mut ops = Output::default();
    walk(&mut ops, &[b"v000", b"a"])?;
    ops.word(32);
    walk(&mut ops, &[b"v000", into])?;
    ops.word(29);
    ops.opaque(old)?;
    ops.opaque(new)?;
    send(fixture, client, 8, &ops)
}

/// The write was admitted on `a/f`. Before it runs, the file is moved into
/// `lent`: `lent` must not be lent until the write has ended.
#[test]
fn a_folder_is_not_lent_while_a_request_noted_elsewhere_still_runs() -> Result<()> {
    let fixture = Rc::new(Fixture::new()?);
    fs::create_dir(fixture.root.join("a"))?;
    fs::write(fixture.root.join("a/f"), b"")?;
    fs::set_permissions(fixture.root.join("a/f"), fs::Permissions::from_mode(0o666))?;
    let calls = Arc::new(Calls::default());
    let holder = owner(&fixture, &calls)?;
    let mut writer = fixture.client(2, b"writer")?;
    let mut mover = fixture.client(3, b"mover")?;
    let holder = Rc::new(RefCell::new(holder));
    let during = Rc::new(RefCell::new(None));
    let (seen, asked, shared) = (during.clone(), holder.clone(), fixture.clone());
    crate::testing::on_next_write(move || {
        let moved = rename(&shared, &mut mover, b"f", b"lent", b"f");
        let granted = shared.grant(&mut asked.borrow_mut());
        *seen.borrow_mut() = Some((moved, granted));
    });
    assert_eq!(write(&fixture, &mut writer, &[b"a", b"f"])?, OK);
    let (moved, granted) = during.borrow_mut().take().ok_or(SERVERFAULT)?;
    assert_eq!(moved?, OK);
    assert_eq!(granted?, None, "lent with a write on its way into it");
    assert!(fixture.grant(&mut holder.borrow_mut())?.is_some());
    assert_eq!(fs::read(fixture.root.join("lent/f"))?, b"plain");
    Ok(())
}

/// A rename of a file moves no folder, so it bars only the folders it is in:
/// `lent` beside it is lent while it runs.
#[test]
fn a_file_rename_running_beside_leaves_an_unrelated_folder_to_be_lent() -> Result<()> {
    let fixture = Rc::new(Fixture::new()?);
    fs::create_dir(fixture.root.join("a"))?;
    fs::write(fixture.root.join("a/f"), b"")?;
    let calls = Arc::new(Calls::default());
    let mut holder = owner(&fixture, &calls)?;
    let mut mover = fixture.client(3, b"mover")?;
    let during = Rc::new(RefCell::new(None));
    let (seen, shared) = (during.clone(), fixture.clone());
    let armed = crate::seam::arm_during_rename(move || {
        *seen.borrow_mut() = Some(shared.grant(&mut holder));
    });
    assert_eq!(rename(&fixture, &mut mover, b"f", b"a", b"g")?, OK);
    drop(armed);
    let granted = during.borrow_mut().take().ok_or(SERVERFAULT)??;
    assert!(
        granted.is_some(),
        "an unrelated folder refused for a file rename"
    );
    Ok(())
}

/// The write was admitted on `a/d/f`. Before it runs, the folder `d` is moved
/// into `lent`: `lent` must not be lent until the write has ended.
#[test]
fn a_folder_is_not_lent_while_a_noted_request_is_carried_into_it() -> Result<()> {
    let fixture = Rc::new(Fixture::new()?);
    fs::create_dir_all(fixture.root.join("a/d"))?;
    fs::write(fixture.root.join("a/d/f"), b"")?;
    fs::set_permissions(
        fixture.root.join("a/d/f"),
        fs::Permissions::from_mode(0o666),
    )?;
    let calls = Arc::new(Calls::default());
    let holder = Rc::new(RefCell::new(owner(&fixture, &calls)?));
    let mut writer = fixture.client(2, b"writer")?;
    let mut mover = fixture.client(3, b"mover")?;
    let during = Rc::new(RefCell::new(None));
    let (seen, asked, shared) = (during.clone(), holder.clone(), fixture.clone());
    crate::testing::on_next_write(move || {
        let moved = rename(&shared, &mut mover, b"d", b"lent", b"d");
        let granted = shared.grant(&mut asked.borrow_mut());
        *seen.borrow_mut() = Some((moved, granted));
    });
    assert_eq!(write(&fixture, &mut writer, &[b"a", b"d", b"f"])?, OK);
    let (moved, granted) = during.borrow_mut().take().ok_or(SERVERFAULT)?;
    assert_eq!(moved?, OK);
    assert_eq!(granted?, None, "lent with a write carried into it");
    assert!(fixture.grant(&mut holder.borrow_mut())?.is_some());
    assert_eq!(fs::read(fixture.root.join("lent/d/f"))?, b"plain");
    Ok(())
}

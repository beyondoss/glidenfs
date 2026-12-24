//! A plain request noted where its file was, while a rename moves the file into
//! a folder that is then asked for.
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

/// WRITE `v000/a/f` with the anonymous stateid: no open says who has it.
fn write(fixture: &Fixture, client: &mut Client) -> Result<Status> {
    let mut ops = Output::default();
    walk(&mut ops, &[b"v000", b"a", b"f"])?;
    ops.word(38);
    ops.words(&[0, 0, 0, 0]);
    ops.quad(0);
    ops.word(2);
    ops.opaque(b"plain")?;
    send(fixture, client, 5, &ops)
}

/// RENAME `v000/a/f` to `v000/lent/f`.
fn move_in(fixture: &Fixture, client: &mut Client) -> Result<Status> {
    let mut ops = Output::default();
    walk(&mut ops, &[b"v000", b"a"])?;
    ops.word(32);
    walk(&mut ops, &[b"v000", b"lent"])?;
    ops.word(29);
    ops.opaque(b"f")?;
    ops.opaque(b"f")?;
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
        let moved = move_in(&shared, &mut mover);
        let granted = shared.grant(&mut asked.borrow_mut());
        *seen.borrow_mut() = Some((moved, granted));
    });
    assert_eq!(write(&fixture, &mut writer)?, OK);
    let (moved, granted) = during.borrow_mut().take().ok_or(SERVERFAULT)?;
    assert_eq!(moved?, OK);
    assert_eq!(granted?, None, "lent with a write on its way into it");
    assert!(fixture.grant(&mut holder.borrow_mut())?.is_some());
    assert_eq!(fs::read(fixture.root.join("lent/f"))?, b"plain");
    Ok(())
}

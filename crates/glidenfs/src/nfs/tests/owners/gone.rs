//! A holder that goes away without giving back: its grant ends with its NFS
//! client's lease and no later. A restarted server's absent owner is in
//! `adopt`.
use super::{Calls, Client, Fixture, OWNER, encoded, owner};
use crate::{
    nfs::{Call as Compound, compound},
    status::{ACCESS, BAD_STATE, DELAY, OK, SERVERFAULT},
    xdr::{Input, Output, Result, Status},
};
use glidenfs_kernels::ownership::LEASE;
use glidenfs_wire::owner::{self as wire, Answer, List, procedure};
use std::{cell::RefCell, rc::Rc, sync::Arc};

/// A holder of the lent folder whose connection then closed.
fn holder_gone(fixture: &Fixture, calls: &Arc<Calls>) -> Result<(Client, wire::GrantId)> {
    let mut holder = owner(fixture, calls)?;
    let grant = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    let conn = holder.bindings.named().ok_or(BAD_STATE)?;
    fixture.export.core.closed(conn);
    if let Some(owners) = &fixture.export.owners {
        owners.closed(conn.0);
    }
    Ok((holder, grant))
}

#[test]
fn a_holder_that_closed_and_stayed_silent_is_ended_with_its_lease() -> Result<()> {
    let fixture = Fixture::new()?;
    holder_gone(&fixture, &Arc::default())?;
    let mut rival = fixture.client(2, b"rival")?;
    assert_eq!(fixture.look_into_lent(&mut rival)?, DELAY);
    // Past the lease.
    fixture.export.core.advance_for_test(200);
    let mut rival = fixture.client(3, b"later")?;
    assert_eq!(fixture.look_into_lent(&mut rival)?, OK);
    Ok(())
}

#[test]
fn a_holder_back_before_its_lease_ends_keeps_its_grant() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let (mut holder, grant) = holder_gone(&fixture, &calls)?;
    let mut rival = fixture.client(2, b"rival")?;
    assert_eq!(fixture.look_into_lent(&mut rival)?, DELAY);
    fixture.export.core.advance_for_test(30);
    // The same session over a new connection.
    let principal = holder.bindings.principal.take();
    holder.bindings = crate::session::Bindings::default();
    holder.bindings.principal = principal;
    holder.bindings.pusher = Some(calls);
    let Answer::Done(wire::Hello::Welcome { held, .. }) = fixture.hello(&mut holder, OWNER, 1)?
    else {
        return Err(BAD_STATE);
    };
    assert!(held.iter().eq([&grant]), "it keeps what it was lent");
    assert_eq!(fixture.look_into_lent(&mut rival)?, DELAY);
    fixture.release(&mut holder, grant)?;
    assert_eq!(fixture.look_into_lent(&mut rival)?, OK);
    Ok(())
}

/// A request of the holder's own may arrive before its HELLO does: it is not
/// a stranger's, and takes nothing back.
#[test]
fn a_holder_between_two_connections_is_not_in_its_own_way() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let (mut holder, grant) = holder_gone(&fixture, &calls)?;
    assert_eq!(fixture.look_into_lent(&mut holder)?, OK);
    holder.bindings.pusher = Some(Arc::clone(&calls) as _);
    let Answer::Done(wire::Hello::Welcome { held, .. }) = fixture.hello(&mut holder, OWNER, 1)?
    else {
        return Err(BAD_STATE);
    };
    assert!(held.iter().eq([&grant]), "it keeps what it was lent");
    Ok(())
}

/// The holder's machine came back as another boot. What its disk kept is still
/// to come, so a rival waits until the holder is back or its lease is over.
#[test]
fn a_holder_whose_client_rebooted_has_its_lease_to_come_back() -> Result<()> {
    let fixture = Fixture::new()?;
    let calls = Arc::new(Calls::default());
    let (_, grant) = holder_gone(&fixture, &calls)?;
    let mut again = fixture.client_of_boot(1, b"holder", 2)?;
    again.bindings.pusher = Some(calls);
    let mut rival = fixture.client(2, b"rival")?;
    assert_eq!(
        fixture.look_into_lent(&mut rival)?,
        DELAY,
        "before its HELLO"
    );
    let Answer::Done(wire::Hello::Welcome { held, .. }) = fixture.hello(&mut again, OWNER, 2)?
    else {
        return Err(BAD_STATE);
    };
    assert!(held.iter().eq([&grant]), "what its log is under");
    Ok(())
}

/// A second boot that never says HELLO keeps nothing for good.
#[test]
fn a_holder_whose_client_rebooted_and_never_came_back_is_ended_with_its_lease() -> Result<()> {
    let fixture = Fixture::new()?;
    holder_gone(&fixture, &Arc::default())?;
    fixture.client_of_boot(1, b"holder", 2)?;
    fixture.client_of_boot(1, b"holder", 3)?;
    if let Some(owners) = &fixture.export.owners {
        owners.pass_for_test(LEASE);
    }
    let mut rival = fixture.client(2, b"rival")?;
    assert_eq!(fixture.look_into_lent(&mut rival)?, OK);
    Ok(())
}

/// A lent folder that is no longer where it was lent is still given back. An
/// answer of STALE would be taken for a grant already gone: the holder forgets
/// it, the server keeps it, and whoever waits for it waits until the holder is
/// ended.
#[test]
fn a_grant_whose_folder_is_gone_is_given_back() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut holder = owner(&fixture, &Arc::default())?;
    let mut plain = fixture.client(2, b"plain")?;
    // Somebody looks at the root: from then on `lent` alone is lent.
    let root = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    assert_eq!(fixture.stat_root(&mut plain)?, DELAY);
    fixture.release(&mut holder, root)?;
    let granted = fixture.grant(&mut holder)?.ok_or(ACCESS)?;
    assert_eq!(granted.node.len(), 2);

    std::fs::remove_dir(fixture.root.join("lent")).map_err(|_| BAD_STATE)?;

    assert_eq!(fixture.release(&mut holder, granted.grant)?, 0);
    let renew = wire::RenewArgs {
        session: wire::SessionId(holder.session),
        grants: List::new(vec![granted.grant]).ok_or(BAD_STATE)?,
    };
    let mut results = Output::default();
    let renewed: Answer<wire::Renewed> = fixture.call(
        &mut holder,
        procedure::RENEW,
        &encoded(&renew)?,
        &mut results,
    )?;
    assert!(
        matches!(renewed, Answer::Done(renewed) if renewed.stale.iter().eq([&granted.grant])),
        "the server no longer has it"
    );
    Ok(())
}

/// A folder removed while something on the server still has it open is still
/// named by its handle, and `..` still leads to where it was. Lending it would
/// give a grant over nothing, which its holder could not give back.
#[test]
fn a_removed_folder_is_not_lent() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut holder = owner(&fixture, &Arc::default())?;
    let handle = fixture.lent_handle()?;
    let open = std::fs::File::open(fixture.root.join("lent")).map_err(|_| BAD_STATE)?;
    std::fs::remove_dir(fixture.root.join("lent")).map_err(|_| BAD_STATE)?;

    assert!(fixture.grant_handle(&mut holder, &handle)?.is_none());
    drop(open);

    // The one made in its place is lent.
    std::fs::create_dir(fixture.root.join("lent")).map_err(|_| BAD_STATE)?;
    assert!(fixture.grant(&mut holder)?.is_some());
    Ok(())
}

/// REMOVE `v000/<name>`.
fn remove(fixture: &Fixture, client: &mut Client, name: &[u8]) -> Result<Status> {
    client.slot_serial += 1;
    let mut call = Output::default();
    call.words(&[0, 1, 4, 53]);
    call.0.extend_from_slice(&client.session);
    call.words(&[client.slot_serial, 0, 0, 0, 24, 15]);
    call.opaque(b"v000")?;
    call.word(28);
    call.opaque(name)?;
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

/// A REMOVE reads that its name shows nothing. Before it claims, a folder is
/// made there and lent: the REMOVE must not take it from its holder.
#[test]
fn a_folder_made_and_lent_under_a_name_being_removed_stays() -> Result<()> {
    let fixture = Rc::new(Fixture::new()?);
    let mut holder = owner(&fixture, &Arc::default())?;
    let mut plain = fixture.client(2, b"plain")?;
    // Somebody looks at the root: from then on a folder in it alone is lent.
    let root = fixture.grant(&mut holder)?.ok_or(ACCESS)?.grant;
    assert_eq!(fixture.stat_root(&mut plain)?, DELAY);
    fixture.release(&mut holder, root)?;

    let holder = Rc::new(RefCell::new(holder));
    let lent = Rc::new(RefCell::new(None));
    let (seen, asked, shared) = (lent.clone(), holder.clone(), fixture.clone());
    let armed = crate::seam::arm_before_claim(move || {
        let made = shared.root.join("new");
        let grant = std::fs::create_dir(&made)
            .and_then(|()| std::fs::File::open(&made))
            .map_err(|_| BAD_STATE)
            .and_then(|folder| {
                let handle = crate::volume::handle_for_test(&shared.export.volume, &folder)?;
                shared.grant_handle(&mut asked.borrow_mut(), &handle)
            });
        *seen.borrow_mut() = Some(grant);
    });
    let removed = remove(&fixture, &mut plain, b"new")?;
    drop(armed);
    let granted = lent.borrow_mut().take().ok_or(SERVERFAULT)??;
    assert_eq!(granted.ok_or(ACCESS)?.node.len(), 2, "the folder alone");
    assert_eq!(removed, DELAY);
    assert!(fixture.root.join("new").is_dir(), "taken from its holder");
    Ok(())
}

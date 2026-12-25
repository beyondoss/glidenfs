//! A holder that goes away without giving back: its grant ends with its NFS
//! client's lease and no later. A restarted server's absent owner is in
//! `adopt`.
use super::{Calls, Client, Fixture, OWNER, owner};
use crate::{
    status::{ACCESS, BAD_STATE, DELAY, OK},
    xdr::Result,
};
use glidenfs_kernels::ownership::LEASE;
use glidenfs_wire::owner::{self as wire, Answer};
use std::sync::Arc;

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

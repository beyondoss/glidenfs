//! RPCSEC_GSS callbacks driven from outside the session module (RFC 8881
//! §2.10.8.2, §18.36.3; RFC 2203 §5.3). The client side is libgssapi's.
//! Run under the disposable realm:
//! `bash verify/kerberos.sh cargo test -p glidenfs --features fixture,krb5i gss_callbacks`.
use super::*;
use crate::session::callback_client::restage;
use crate::session::callback_gss::{
    Fixture, answer, create, create_sized, fixture, flush, gss, gss_back, receive_for,
};
use crate::status::INVAL;
use crate::testing::AsSession;
use libgssapi::context::SecurityContext;

// RFC 2203 §5.2.3.3: a context that was destroyed or has expired cannot sign
// anything, and RFC 8881 §2.10.8.2 allows only a credential the client
// offered and the server can use. A back connection bound after the export
// revoked its contexts gets no CB_NULL, and nothing fails: there is no
// credential to send it with.
#[test]
fn a_back_connection_bound_after_the_context_ended_gets_no_probe() -> Result<()> {
    let f = fixture()?;
    let mut bindings = Bindings::default();
    create(&f, &mut bindings, &[gss(2, &f.handle)?])?;
    f.export.integrity.as_ref().ok_or(INVAL)?.clear()?;
    assert!(flush(&mut bindings)?.is_empty());
    Ok(())
}

/// A session whose back channel accepts calls of `request` bytes, its CB_NULL
/// answered: the CB_COMPOUND the server writes when it wants slots back, or
/// None when it writes nothing.
fn recall_on_the_wire(f: &mut Fixture, request: u32, back: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut bindings = Bindings::default();
    let alts = [gss_back(2, &f.handle, back)?];
    let (id, _) = create_sized(f, &mut bindings, &alts, request)?;
    let wire = flush(&mut bindings)?;
    if wire.is_empty() {
        let client = f.export.client_of(id)?;
        f.export.destroy_session(AsSession::id(id), &mut bindings)?;
        f.export.lone(
            &mut bindings,
            57,
            &client.0.to_be_bytes(),
            &mut Output::default(),
        )?;
        return Ok(None);
    }
    let probe = receive_for(f, &wire, 0, back)?;
    let reply = answer(f, &probe, b"")?;
    bindings.back.reply(probe.xid, &reply, &f.export)?;
    restage(&f.export, id)?;
    let wire = flush(&mut bindings)?;
    // A principal holds a bounded number of clients, and this makes hundreds.
    let client = f.export.client_of(id)?;
    f.export.destroy_session(AsSession::id(id), &mut bindings)?;
    f.export.lone(
        &mut bindings,
        57,
        &client.0.to_be_bytes(),
        &mut Output::default(),
    )?;
    Ok((!wire.is_empty()).then_some(wire))
}

// RFC 8881 §18.36.3: "ca_maxrequestsize: the maximum size of a COMPOUND or
// CB_COMPOUND request that will be sent" on the channel, so a call that is
// written never exceeds it. The server cannot know the size of a MIC token
// before it signs, so it writes only when the call fits with room to spare
// for the longest MIC token a Kerberos mechanism makes (RFC 4121 §4.2.6.1: a
// 16 byte header and the checksum, up to 24 bytes for the SHA-384 types of
// RFC 8009 §5), for each of the two MICs of a call. The room it keeps does
// not depend on the length of the handle, so each handle byte moves the
// smallest ca_maxrequestsize that gets a call by exactly the byte it adds.
#[test]
fn a_gss_callback_is_written_when_it_fits_with_room_for_its_mics() -> Result<()> {
    const LONGEST_CHECKSUM: usize = 24;
    const HEADER: usize = 16;
    let mut f = fixture()?;
    let token = f.client.get_mic(b"measure").map_err(|_| INVAL)?.len();
    let reserve = 2 * (HEADER + LONGEST_CHECKSUM).saturating_sub(token);
    let mut slack = None;
    for handle in [4usize, 8, 12, 24] {
        let back = vec![b'b'; handle];
        let roomy = recall_on_the_wire(&mut f, 8192, &back)?.ok_or(INVAL)?;
        let size = roomy.len() - 4;
        let mut smallest = None;
        for limit in size - 4..size + 160 {
            let asked = u32::try_from(limit).map_err(|_| INVAL)?;
            match recall_on_the_wire(&mut f, asked, &back)? {
                Some(wire) => {
                    assert!(wire.len() - 4 <= limit, "handle {handle}: {limit}");
                    smallest.get_or_insert(limit);
                }
                None => assert!(smallest.is_none(), "handle {handle}: {limit} after a send"),
            }
        }
        let smallest = smallest.ok_or(INVAL)?;
        assert!(
            smallest >= size + reserve,
            "handle {handle}: {smallest} for {size}"
        );
        assert_eq!(
            *slack.get_or_insert(smallest - size),
            smallest - size,
            "handle {handle}"
        );
    }
    Ok(())
}

//! Two clients on one export: one uses the other's stateid (RFC 8881 §8.2 "The stateid is always
//! interpreted with respect to the client ID associated with the current session"), and one client uses
//! its stateid on a second session (§8.2). Rows are in verify/evidence/state.toml.
use super::evidence::{create_session, exchange_id};
use super::*;

/// EXCHANGE_ID, CREATE_SESSION and RECLAIM_COMPLETE for a second client on the same connection.
pub(super) fn second_client(rec: &mut Recorder<'_>, nonce: u64) -> Result<Client> {
    let sent = rec.call(
        "xc-exchange-id-b",
        &[],
        1,
        &exchange_id(nonce ^ SECOND_CLIENT_SALT)?,
    )?;
    let mut res = compound_results(&sent.reply)?;
    res.op(42)?;
    let (id, first) = (res.quad()?, res.word()?);
    let session = open_session(rec, id, first, &[])?;
    let mut client = Client {
        id,
        session,
        seq: 0,
    };
    send(
        rec,
        &mut client,
        "xc-reclaim-b",
        &[],
        1,
        &reclaim_complete(false),
    )?;
    Ok(client)
}

fn open_file(client: &Client, owner: &str, access: u32) -> Result<Call> {
    open(&Open {
        seqid: 0,
        access,
        deny: DENY_NONE,
        clientid: client.id,
        owner,
        claim: Claim::Fh,
    })
}

/// Opens as both clients, then B tries A's stateid on every operation that takes one and A shows its state
/// is untouched. Returns A's open stateid, still open: the lock steps use it and close it.
pub(super) fn run(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    first: u32,
    handles: &Handles<'_>,
) -> Result<Stateid> {
    let call = at_file(handles, &open_file(a, "xa", ACCESS_BOTH)?)?;
    let reply = send(rec, a, "xc-open-a", &[S24, H16], 2, &call)?;
    let open_a = open_stateid(&reply, &[22])?;
    let call = at_file(handles, &open_file(b, "xb", ACCESS_READ)?)?;
    let reply = send(rec, b, "xc-open-b", &[], 2, &call)?;
    let open_b = open_stateid(&reply, &[22])?;

    // B names A's stateid: BAD_STATEID everywhere, and B's own stateid is fine in the same request.
    let call = test_stateids(&[open_a, open_b])?;
    send(rec, b, "xc-test", &[T08, S01], 1, &call)?;
    let call = at_file(handles, &close(0, &open_a))?;
    send(rec, b, "xc-close", &[S01], 2, &call)?;
    let call = at_file(handles, &downgrade(&open_a, 0, ACCESS_READ, DENY_NONE))?;
    send(rec, b, "xc-downgrade", &[S01], 2, &call)?;
    send(rec, b, "xc-free", &[S01], 1, &free(&open_a))?;
    let call = at_file(handles, &read(&open_a))?;
    send(rec, b, "xc-read", &[S01], 2, &call)?;
    // A's stateid is still A's: valid, and usable for I/O (any valid stateid is accepted, §8.2.5).
    send(rec, a, "xc-own-test", &[S01], 1, &test_stateids(&[open_a])?)?;
    let call = at_file(handles, &read(&open_a))?;
    send(rec, a, "xc-read-a", &[S28], 2, &call)?;

    // A second session of A: the stateid obtained on the first works there (§8.2).
    let reply = rec.call(
        "xc-create-session-a2",
        &[],
        1,
        &create_session(a.id, first + 1),
    )?;
    let mut res = compound_results(&reply.reply)?;
    res.op(43)?;
    let mut second = Client {
        id: a.id,
        session: res.fixed()?,
        seq: 0,
    };
    let call = test_stateids(&[open_a])?;
    send(rec, &mut second, "xc-test-a2", &[S02], 1, &call)?;
    let call = at_file(handles, &read(&open_a))?;
    send(rec, &mut second, "xc-read-a2", &[S02], 2, &call)?;

    let open_a = same_owner_and_order(rec, (a, b), handles, &open_a)?;
    open_replay(rec, a, handles)?;
    let call = at_file(handles, &close(0, &open_b))?;
    send(rec, b, "xc-close-b", &[], 2, &call)?;
    Ok(open_a)
}

/// Another client's open-owner with the same bytes is another owner (RFC 8881 §9.1.1), and the checks of a
/// stateid run in the order of §8.2.4: filehandle, client, type, then seqid. Reopening moves A's stateid on,
/// so the one A first got is older than A's current one; every step names it. Returns A's current stateid.
fn same_owner_and_order(
    rec: &mut Recorder<'_>,
    (a, b): (&mut Client, &mut Client),
    handles: &Handles<'_>,
    first: &Stateid,
) -> Result<Stateid> {
    let call = at_file(handles, &open_file(b, "xa", ACCESS_READ)?)?;
    let reply = send(rec, b, "h16-b-open-same-owner-bytes", &[H16], 2, &call)?;
    let open_b_same = open_stateid(&reply, &[22])?;
    send(rec, a, "h16-a-test", &[H16], 1, &test_stateids(&[*first])?)?;
    let call = at_file(handles, &close(0, &open_b_same))?;
    send(rec, b, "h16-b-close", &[], 2, &call)?;

    let call = at_file(handles, &open_file(a, "xa", ACCESS_BOTH)?)?;
    let reply = send(rec, a, "s24-reopen", &[S24], 2, &call)?;
    let current = open_stateid(&reply, &[22])?;
    // Alone, the old seqid is OLD_STATEID: the seqid check is live. Behind another failing check it never shows.
    let call = at_file(handles, &close(0, first))?;
    send(rec, a, "s24-old-seqid-alone", &[S24], 2, &call)?;
    let call = at_file(handles, &close(0, first))?;
    send(rec, b, "s24-other-client-old-seqid", &[S24], 2, &call)?;
    let call = then(putfh(handles.directory)?, &close(0, first));
    send(rec, a, "s24-other-file-old-seqid", &[S24], 2, &call)?;
    Ok(current)
}

/// A retransmitted OPEN is answered from the slot's reply cache: the same stateid, no second open (RFC 8881
/// §2.10.6.1.3). The first OPEN asks for its reply to be cached.
fn open_replay(rec: &mut Recorder<'_>, a: &mut Client, handles: &Handles<'_>) -> Result<()> {
    a.seq += 1;
    let call = then(
        sequence(&a.session, a.seq, 0, true),
        &at_file(handles, &open_file(a, "xr", ACCESS_READ)?)?,
    );
    let original = rec.call("o39-open", &[O39], 3, &call)?;
    rec.resend("o39-open-replay", &[O39], &original.request)?;
    let held = open_stateid(&original.reply, &[22])?;
    let call = at_file(handles, &close(0, &held))?;
    send(rec, a, "o39-close", &[], 2, &call)?;
    Ok(())
}

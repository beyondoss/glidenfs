//! Rows of the pynfs tests of EXCHANGE_ID, CREATE_SESSION, DESTROY_CLIENTID, RECLAIM_COMPLETE and SEQUENCE
//! (RFC 8881 §18.35.4, §18.36.3, §18.50.3, §18.51.3, §2.10.6.1). Every test of those families starts with a
//! client of its own, so each step group here makes one: a new owner string, then EXCHANGE_ID, CREATE_SESSION.
//! Only the fixture file is read; nothing in the tree changes.
use super::super::commit_rows::SEQUENCE_BODY;
use super::super::evidence::{
    OP_PUTROOTFH, Recorder, Rows, Sent, compound_results, create_session, granted, ops, sequence,
    then,
};
use super::super::io_recovery_rows::close;
use super::super::*;
use super::{
    CSESS1, CSESS2, CSESS2B, CSESS4, CSESS5, CSESS5A, CSESS5B, CSESS7, CSESS8, CSESS18, CSESS19,
    CSESS24, CSESS26, CSESS27, Claim, DELEG4, DELEG9, DESCID1, DESCID2, DESCID4, DESCID5, DESCID6,
    DESCID8, EID3, EID5B, EID5D, EID5F, EID5H, EID6, EID6B, EID6D, EID6F, EID6H, EID8, RECC1,
    RECC2, RECC3, RECC4, SEQ9C, SEQ9E, SEQ9F, SEQ11, SEQ12, directory_handle, file_handle,
    open_call,
};
use std::path::Path;

const OP_EXCHANGE_ID: u32 = 42;
const OP_CREATE_SESSION: u32 = 43;
const OP_DESTROY_CLIENTID: u32 = 57;
const OP_RECLAIM_COMPLETE: u32 = 58;
const OP_GETATTR: u32 = 9;
const OP_LOOKUP: u32 = 15;
const OP_OPEN: u32 = 18;
const OP_ILLEGAL: u32 = 10_044;
/// `OPEN4_SHARE_ACCESS_WANT_NO_DELEG` and `_WANT_READ_DELEG` (RFC 8881 §18.16.1).
const WANT_NO_DELEG: u32 = 0x0400;
const WANT_READ_DELEG: u32 = 0x0100;
/// `EXCHGID4_FLAG_UPD_CONFIRMED_REC_A` (RFC 8881 §18.35.3).
const UPD_CONFIRMED_REC_A: u32 = 0x4000_0000;
/// The verifiers the cases present: a client's first incarnation and a restarted one.
const FIRST_INCARNATION: u64 = 1;
const NEW_INCARNATION: u64 = 2;
/// A client ID no server issues (RFC 8881 §18.50.3: not recognised).
const UNKNOWN_CLIENT: u64 = 0;
/// The sizes the small-session cases offer (pynfs `channel_attrs4(0, 400, 400, 400, 128, 8, [])`).
const SMALL_RESPONSE: u32 = 400;
const TINY_CACHE: u32 = 10;
/// The mandatory attributes as a two-word bitmap: supported_attrs to rdattr_error (bits 0 to 11) and
/// filehandle (bit 19), RFC 8881 §5.8.1. Six GETATTRs of them cannot fit in 400 bytes.
const MANDATORY_ATTRIBUTES: [u32; 2] = [0x0008_0fff, 0];
/// `OPEN4_SHARE_ACCESS_READ` and `OPEN4_SHARE_ACCESS_BOTH` (RFC 8881 §18.16.1).
const ACCESS_READ: u32 = 1;
const ACCESS_BOTH: u32 = 3;
const GETATTRS_PAST_SMALL_RESPONSE: usize = 6;
/// The two-element `ca_rdma_ird` array of pynfs `testRdmaArray2`, and the one-element array of `testRdmaArray1`.
const RDMA_ONE: &[u32] = &[57];
const RDMA_TWO: &[u32] = &[13, 57];
/// A name that cannot be a LOOKUP target (RFC 8881 §15.1.7: the zero-length name is invalid).
/// The slot and highest slot pynfs `testSessionidSequenceidSlotid` sends: a slot no other step uses.
const Q12_SLOT: u32 = 2;
const Q12_HIGHEST: u32 = 3;
const EMPTY_NAME: &str = "";

/// What EXCHANGE_ID returned: the client ID and the sequence ID of its first CREATE_SESSION.
#[derive(Clone, Copy)]
pub(super) struct Client {
    pub(super) id: u64,
    pub(super) first: u32,
}

/// The slot-0 sequence counter of one session.
pub(super) struct Session {
    pub(super) id: Id,
    pub(super) next: u32,
}

impl Session {
    pub(super) fn call(
        &mut self,
        rec: &mut Recorder<'_>,
        (step, rows): (&'static str, Rows<'_>),
        (body, count): (&Call, u32),
    ) -> Result<Sent> {
        let call = then(sequence(&self.id, self.next, 0, false), body);
        self.next += 1;
        rec.call(step, rows, 1 + count, &call)
    }
}

fn owner(nonce: u64, tag: &str) -> String {
    format!("rc4-{nonce}-{tag}")
}

/// EXCHANGE_ID with SP4_NONE and no implementation ID for owner `tag`.
fn exchange(nonce: u64, tag: &str, (verifier, flags): (u64, u32)) -> Result<Call> {
    let mut call = ops(&[OP_EXCHANGE_ID]);
    call.quad(verifier);
    call.opaque(owner(nonce, tag).as_bytes())?;
    call.words(&[flags, 0, 0]);
    Ok(call)
}

fn client_of(sent: &Sent) -> Result<Client> {
    let mut res = compound_results(&sent.reply)?;
    res.op(OP_EXCHANGE_ID)?;
    Ok(Client {
        id: res.quad()?,
        first: res.word()?,
    })
}

/// A new client: EXCHANGE_ID for `tag` at the first incarnation.
pub(super) fn new_client(
    rec: &mut Recorder<'_>,
    (step, rows): (&'static str, Rows<'_>),
    (nonce, tag): (u64, &str),
) -> Result<Client> {
    let call = exchange(nonce, tag, (FIRST_INCARNATION, 0))?;
    client_of(&rec.call(step, rows, 1, &call)?)
}

/// CREATE_SESSION of `client`'s first sequence ID.
pub(super) fn confirm(
    rec: &mut Recorder<'_>,
    (step, rows): (&'static str, Rows<'_>),
    client: Client,
) -> Result<Session> {
    let sent = rec.call(step, rows, 1, &create_session(client.id, client.first))?;
    Ok(Session {
        id: granted(&sent.reply)?.0,
        next: 1,
    })
}

/// CREATE_SESSION at `sequence`, expecting the result row only; the session is not used afterwards.
fn create_at(
    rec: &mut Recorder<'_>,
    (step, rows): (&'static str, Rows<'_>),
    (client, sequence): (u64, u32),
) -> Result<Sent> {
    rec.call(step, rows, 1, &create_session(client, sequence))
}

/// A channel a case offers: sizes, operation and slot counts and the `ca_rdma_ird` array.
#[derive(Clone, Copy)]
struct Channel {
    sizes: [u32; 3],
    counts: [u32; 2],
    rdma: &'static [u32],
}

const FORE: Channel = Channel {
    sizes: [1_048_576, 1_048_576, 4096],
    counts: [16, super::super::evidence::SLOTS],
    rdma: &[],
};
const BACK: Channel = Channel {
    sizes: [4096, 4096, 0],
    counts: [2, 1],
    rdma: &[],
};

fn channel(call: &mut Call, c: Channel) {
    let [request, response, cached] = c.sizes;
    call.words(&[0, request, response, cached, c.counts[0], c.counts[1]]);
    call.words(&[u32::try_from(c.rdma.len()).unwrap_or(0)]);
    call.words(c.rdma);
}

/// CREATE_SESSION offering `fore` and `back` (RFC 8881 §18.36.1): no flags, no callback program, AUTH_NONE.
fn create_offering(client: u64, sequence: u32, (fore, back): (Channel, Channel)) -> Call {
    let mut call = ops(&[OP_CREATE_SESSION]);
    call.quad(client);
    call.words(&[sequence, 0]);
    channel(&mut call, fore);
    channel(&mut call, back);
    call.words(&[0, 1, 0]);
    call
}

/// The session ID of the CREATE_SESSION that follows a SEQUENCE in `reply`.
fn session_after_sequence(reply: &[u8]) -> Result<Id> {
    let mut res = compound_results(reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    res.op(OP_CREATE_SESSION)?;
    res.fixed()
}

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    case: &'static str,
    nonce: u64,
    (peer, build, dir): (Peer, &str, &Path),
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build);
    exchange_rows(&mut rec, nonce)?;
    create_session_rows(&mut rec, nonce)?;
    destroy_clientid_rows(&mut rec, nonce)?;
    reclaim_complete_rows(&mut rec, nonce)?;
    delegation_rows(&mut rec, nonce)?;
    sequence_rows(&mut rec, nonce)?;
    rec.finish(dir)
}

/// RFC 8881 §18.35.4 cases 2, 4, 5, 6, 7 and 8, one pynfs test each, same principal throughout.
fn exchange_rows(rec: &mut Recorder<'_>, nonce: u64) -> Result<()> {
    // Case 4: an unconfirmed record is replaced, whatever the verifier, by a new client ID.
    for (first, second, tag, rows, verifier) in [
        ("e5b-first", "e5b-second", "e5b", EID5B, NEW_INCARNATION),
        ("e5d-first", "e5d-second", "e5d", EID5D, FIRST_INCARNATION),
    ] {
        new_client(rec, (first, &[rows]), (nonce, tag))?;
        let again = exchange(nonce, tag, (verifier, 0))?;
        rec.call(second, &[rows], 1, &again)?;
    }
    // Case 5: a confirmed client that restarts keeps its sessions until the new client ID is confirmed.
    let old = new_client(rec, ("e5f-first", &[EID5F]), (nonce, "e5f"))?;
    let mut session = confirm(rec, ("e5f-session", &[]), old)?;
    let restart = exchange(nonce, "e5f", (NEW_INCARNATION, 0))?;
    let new = client_of(&rec.call("e5f-restart", &[EID5F], 1, &restart)?)?;
    session.call(rec, ("e5f-seq-before-confirm", &[EID5F]), (&ops(&[]), 0))?;
    confirm(rec, ("e5f-confirm", &[]), new)?;
    let stale = sequence(&session.id, session.next, 0, false);
    rec.call("e5f-seq-after-confirm", &[EID5F], 1, &stale)?;
    // Case 2: the same owner and verifier on a confirmed record returns that record.
    let old = new_client(rec, ("e5h-first", &[EID5H]), (nonce, "e5h"))?;
    confirm(rec, ("e5h-session", &[]), old)?;
    rec.call(
        "e5h-again",
        &[EID5H],
        1,
        &exchange(nonce, "e5h", (FIRST_INCARNATION, 0))?,
    )?;
    // Case 7: an update of an owner with no confirmed record is NOENT, whether the owner is unknown or
    // has only an unconfirmed record, with the old or a new verifier.
    let update = |verifier| exchange(nonce, "e6", (verifier, UPD_CONFIRMED_REC_A));
    rec.call("e6-update-none", &[EID6], 1, &update(FIRST_INCARNATION)?)?;
    for (first, second, tag, rows, verifier) in [
        ("e6b-first", "e6b-update", "e6b", EID6B, NEW_INCARNATION),
        ("e6d-first", "e6d-update", "e6d", EID6D, FIRST_INCARNATION),
    ] {
        new_client(rec, (first, &[rows]), (nonce, tag))?;
        let call = exchange(nonce, tag, (verifier, UPD_CONFIRMED_REC_A))?;
        rec.call(second, &[rows], 1, &call)?;
    }
    // Cases 8 and 6: an update of a confirmed record with another verifier is NOT_SAME, with the same one
    // it is allowed.
    let old = new_client(rec, ("e6f-first", &[]), (nonce, "e6f"))?;
    confirm(rec, ("e6f-session", &[]), old)?;
    let call = exchange(nonce, "e6f", (NEW_INCARNATION, UPD_CONFIRMED_REC_A))?;
    rec.call("e6f-update", &[EID6F], 1, &call)?;
    let old = new_client(rec, ("e6h-first", &[EID6H]), (nonce, "e6h"))?;
    confirm(rec, ("e6h-session", &[]), old)?;
    let call = exchange(nonce, "e6h", (FIRST_INCARNATION, UPD_CONFIRMED_REC_A))?;
    rec.call("e6h-update", &[EID6H], 1, &call)?;
    // eia_client_impl_id<1> holds at most one element (§18.35.1): two is not XDR.
    let mut long = exchange(nonce, "e3", (FIRST_INCARNATION, 0))?;
    long.0.truncate(long.0.len() - 4);
    long.words(&[2]);
    for _ in 0..2 {
        long.opaque(b"example.org")?;
        long.opaque(b"remainder")?;
        long.words(&[0, 0, 0]);
    }
    rec.call("e3-long-impl-array", &[EID3], 1, &long)?;
    // RFC 8881 §18.35.3: EXCHANGE_ID without SEQUENCE must be the only operation.
    let not_only = then(
        exchange(nonce, "e8", (FIRST_INCARNATION, 0))?,
        &ops(&[OP_PUTROOTFH]),
    );
    rec.call("e8-not-only", &[EID8], 2, &not_only)?;
    Ok(())
}

/// RFC 8881 §18.36.3 and §18.36.4: sequence ID processing, replay, channel attributes.
fn create_session_rows(rec: &mut Recorder<'_>, nonce: u64) -> Result<()> {
    let c = new_client(rec, ("cs1-exchange", &[]), (nonce, "cs1"))?;
    confirm(rec, ("cs1-session", &[CSESS1, CSESS24]), c)?;
    // CREATE_SESSION after a SEQUENCE: of the same client, and of another client.
    let c = new_client(rec, ("cs2-exchange", &[]), (nonce, "cs2"))?;
    let mut first = confirm(rec, ("cs2-session", &[]), c)?;
    let after = then(
        sequence(&first.id, first.next, 0, false),
        &create_session(c.id, c.first.wrapping_add(1)),
    );
    first.next += 1;
    let sent = rec.call("cs2-second-session", &[CSESS2], 2, &after)?;
    let mut second = Session {
        id: session_after_sequence(&sent.reply)?,
        next: 1,
    };
    second.call(
        rec,
        ("cs2-use-second", &[CSESS2]),
        (&ops(&[OP_PUTROOTFH]), 1),
    )?;
    let other = new_client(rec, ("cs2b-exchange", &[]), (nonce, "cs2b"))?;
    let after = then(
        sequence(&first.id, first.next, 0, false),
        &create_session(other.id, other.first),
    );
    let sent = rec.call("cs2b-session", &[CSESS2B], 2, &after)?;
    let mut other_session = Session {
        id: session_after_sequence(&sent.reply)?,
        next: 1,
    };
    other_session.call(rec, ("cs2b-use", &[CSESS2B]), (&ops(&[OP_PUTROOTFH]), 1))?;
    // The contrived replay: the slot starts one below the first sequence ID.
    let c = new_client(rec, ("cs4-exchange", &[]), (nonce, "cs4"))?;
    create_at(
        rec,
        ("cs4-contrived", &[CSESS4]),
        (c.id, c.first.wrapping_sub(1)),
    )?;
    // A replay of a successful CREATE_SESSION returns the cached result: alone, then from the second
    // session's SEQUENCE, then as the second CREATE_SESSION of a COMPOUND replayed without SEQUENCE.
    let c = new_client(rec, ("cs5-exchange", &[]), (nonce, "cs5"))?;
    create_at(rec, ("cs5-first", &[CSESS5]), (c.id, c.first))?;
    create_at(rec, ("cs5-replay", &[CSESS5]), (c.id, c.first))?;
    let c = new_client(rec, ("cs5a-exchange", &[]), (nonce, "cs5a"))?;
    let session = confirm(rec, ("cs5a-first", &[]), c)?;
    let next = c.first.wrapping_add(1);
    create_at(rec, ("cs5a-second", &[CSESS5A]), (c.id, next))?;
    let replay = then(
        sequence(&session.id, session.next, 0, false),
        &create_session(c.id, next),
    );
    rec.call("cs5a-replay", &[CSESS5A], 2, &replay)?;
    let c = new_client(rec, ("cs5b-exchange", &[]), (nonce, "cs5b"))?;
    let session = confirm(rec, ("cs5b-first", &[]), c)?;
    let next = c.first.wrapping_add(1);
    let second = then(
        sequence(&session.id, 1, 0, false),
        &create_session(c.id, next),
    );
    rec.call("cs5b-second", &[CSESS5B], 2, &second)?;
    create_at(rec, ("cs5b-replay", &[CSESS5B]), (c.id, next))?;
    // A sequence ID two ahead, and one behind, of the slot is SEQ_MISORDERED.
    let c = new_client(rec, ("cs7-exchange", &[]), (nonce, "cs7"))?;
    confirm(rec, ("cs7-session", &[]), c)?;
    create_at(
        rec,
        ("cs7-ahead", &[CSESS7]),
        (c.id, c.first.wrapping_add(2)),
    )?;
    let c = new_client(rec, ("cs8-exchange", &[]), (nonce, "cs8"))?;
    confirm(rec, ("cs8-session", &[]), c)?;
    create_at(
        rec,
        ("cs8-behind", &[CSESS8]),
        (c.id, c.first.wrapping_sub(1)),
    )?;
    // ca_rdma_ird holds at most one element.
    for (steps, rows, tag, rdma) in [
        (("cs18-exchange", "cs18-one-ird"), CSESS18, "cs18", RDMA_ONE),
        (("cs19-exchange", "cs19-two-ird"), CSESS19, "cs19", RDMA_TWO),
    ] {
        let c = new_client(rec, (steps.0, &[]), (nonce, tag))?;
        let fore = Channel { rdma, ..FORE };
        let back = Channel { rdma, ..BACK };
        let call = create_offering(c.id, c.first, (fore, back));
        rec.call(steps.1, &[rows], 1, &call)?;
    }
    // A reply that exceeds ca_maxresponsesize, and one that exceeds ca_maxresponsesize_cached.
    let c = new_client(rec, ("cs26-exchange", &[]), (nonce, "cs26"))?;
    let small = Channel {
        sizes: [SMALL_RESPONSE; 3],
        ..FORE
    };
    let sent = rec.call(
        "cs26-session",
        &[],
        1,
        &create_offering(c.id, c.first, (small, BACK)),
    )?;
    let mut session = Session {
        id: granted(&sent.reply)?.0,
        next: 1,
    };
    let mut attributes = Call::default();
    for _ in 0..GETATTRS_PAST_SMALL_RESPONSE {
        attributes.words(&[OP_GETATTR, 2]);
        attributes.words(&MANDATORY_ATTRIBUTES);
    }
    let count = u32::try_from(GETATTRS_PAST_SMALL_RESPONSE).map_err(|e| e.to_string())? + 1;
    session.call(
        rec,
        ("cs26-rep-too-big", &[CSESS26]),
        (&then(ops(&[OP_PUTROOTFH]), &attributes), count),
    )?;
    let c = new_client(rec, ("cs27-exchange", &[]), (nonce, "cs27"))?;
    let tiny = Channel {
        sizes: [8192, 8192, TINY_CACHE],
        ..FORE
    };
    let sent = rec.call(
        "cs27-session",
        &[],
        1,
        &create_offering(c.id, c.first, (tiny, BACK)),
    )?;
    let id = granted(&sent.reply)?.0;
    rec.call(
        "cs27-rep-too-big-to-cache",
        &[CSESS27],
        1,
        &sequence(&id, 1, 0, true),
    )?;
    Ok(())
}

/// RFC 8881 §18.50.3.
fn destroy_clientid_rows(rec: &mut Recorder<'_>, nonce: u64) -> Result<()> {
    let destroy = |client: u64| {
        let mut call = ops(&[OP_DESTROY_CLIENTID]);
        call.quad(client);
        call
    };
    let lone = new_client(rec, ("d1-exchange", &[]), (nonce, "d1"))?;
    rec.call("d1-destroy", &[DESCID1, DESCID8], 1, &destroy(lone.id))?;
    rec.call("d8-destroy-again", &[DESCID8], 1, &destroy(lone.id))?;
    let holder = new_client(rec, ("d2-exchange-holder", &[]), (nonce, "d2h"))?;
    let mut session = confirm(rec, ("d2-session", &[]), holder)?;
    let other = new_client(rec, ("d2-exchange-other", &[]), (nonce, "d2o"))?;
    session.call(
        rec,
        ("d2-destroy-other", &[DESCID2]),
        (&destroy(other.id), 1),
    )?;
    session.call(
        rec,
        ("d4-destroy-unknown", &[DESCID4]),
        (&destroy(UNKNOWN_CLIENT), 1),
    )?;
    session.call(
        rec,
        ("d5-destroy-own", &[DESCID5]),
        (&destroy(holder.id), 1),
    )?;
    rec.call(
        "d6-destroy-with-session",
        &[DESCID6],
        1,
        &destroy(holder.id),
    )?;
    Ok(())
}

fn reclaim_complete(one_fs: bool) -> Call {
    ops(&[OP_RECLAIM_COMPLETE, u32::from(one_fs)])
}

/// RFC 8881 §18.51.3.
fn reclaim_complete_rows(rec: &mut Recorder<'_>, nonce: u64) -> Result<()> {
    let c = new_client(rec, ("r1-exchange", &[]), (nonce, "r1"))?;
    let mut session = confirm(rec, ("r1-session", &[]), c)?;
    let one_fs = then(ops(&[OP_PUTROOTFH]), &reclaim_complete(true));
    session.call(rec, ("r1-one-fs", &[RECC1]), (&one_fs, 2))?;
    session.call(rec, ("r1-global", &[RECC1]), (&reclaim_complete(false), 1))?;
    let c = new_client(rec, ("r2-exchange", &[]), (nonce, "r2"))?;
    let mut session = confirm(rec, ("r2-session", &[]), c)?;
    session.call(rec, ("r2-global", &[]), (&reclaim_complete(false), 1))?;
    let reclaim = then(
        file_handle()?,
        &open_call(c.id, ACCESS_BOTH, b"remainder-reclaim", Claim::Previous)?,
    );
    session.call(rec, ("r2-reclaim-late", &[RECC2]), (&reclaim, 5))?;
    let c = new_client(rec, ("r3-exchange", &[]), (nonce, "r3"))?;
    let mut session = confirm(rec, ("r3-session", &[]), c)?;
    let open = then(
        directory_handle()?,
        &open_call(c.id, ACCESS_READ, b"remainder-grace", Claim::Null("data"))?,
    );
    session.call(rec, ("r3-open-before-complete", &[RECC3]), (&open, 4))?;
    let c = new_client(rec, ("r4-exchange", &[]), (nonce, "r4"))?;
    let mut session = confirm(rec, ("r4-session", &[]), c)?;
    session.call(rec, ("r4-first", &[RECC4]), (&reclaim_complete(false), 1))?;
    session.call(rec, ("r4-second", &[RECC4]), (&reclaim_complete(false), 1))?;
    Ok(())
}

/// RFC 8881 §2.10.6.1.3 (replay of every kind of reply), §18.46.3 (what SEQUENCE returns, the first
/// operation) on a session whose slot 0 carries one request, and its retransmission, at a time.
fn sequence_rows(rec: &mut Recorder<'_>, nonce: u64) -> Result<()> {
    let c = new_client(rec, ("q-exchange", &[]), (nonce, "q"))?;
    let mut session = confirm(rec, ("q-session", &[]), c)?;
    rec.call("q11-putrootfh-first", &[SEQ11], 1, &ops(&[OP_PUTROOTFH]))?;
    let mut echo = ops(&[53]);
    echo.0.extend_from_slice(&session.id);
    echo.words(&[1, Q12_SLOT, Q12_HIGHEST, 1]);
    rec.call("q12-slots", &[SEQ12], 1, &echo)?;
    // A retransmission of a cached reply that is an error (LOOKUP of the empty name), of an unsupported
    // operation, and of SEQUENCE alone.
    let mut lookup = ops(&[OP_PUTROOTFH, OP_LOOKUP]);
    lookup.opaque(EMPTY_NAME.as_bytes())?;
    let id = session.id;
    let cached = |next: u32, body: &Call| then(sequence(&id, next, 0, true), body);
    let original = rec.call("q9c-first", &[SEQ9C], 3, &cached(session.next, &lookup))?;
    rec.resend("q9c-replay", &[SEQ9C], &original.request)?;
    session.next += 1;
    let original = rec.call(
        "q9e-first",
        &[SEQ9E],
        2,
        &cached(session.next, &ops(&[OP_ILLEGAL])),
    )?;
    rec.resend("q9e-replay", &[SEQ9E], &original.request)?;
    session.next += 1;
    let original = rec.call("q9f-first", &[SEQ9F], 1, &cached(session.next, &ops(&[])))?;
    rec.resend("q9f-replay", &[SEQ9F], &original.request)?;
    Ok(())
}

/// OPEN of the fixture file by a client that finished its reclaim phase.
fn open_data(client: u64, access: u32, owner: &[u8]) -> Result<Call> {
    Ok(then(
        directory_handle()?,
        &open_call(client, access, owner, Claim::Null("data"))?,
    ))
}

/// A client with a session that has sent RECLAIM_COMPLETE, so its OPENs are out of grace; `steps` name
/// its EXCHANGE_ID, CREATE_SESSION and RECLAIM_COMPLETE.
fn settled_client(
    rec: &mut Recorder<'_>,
    (nonce, tag): (u64, &str),
    steps: [&'static str; 3],
) -> Result<(Client, Session)> {
    let c = new_client(rec, (steps[0], &[]), (nonce, tag))?;
    let mut session = confirm(rec, (steps[1], &[]), c)?;
    session.call(rec, (steps[2], &[]), (&reclaim_complete(false), 1))?;
    Ok((c, session))
}

/// RFC 8881 §18.16.3: OPEN4_SHARE_ACCESS_WANT_NO_DELEG is answered without a delegation, and a client
/// that asks for a read delegation while another client holds the file open for write does not get one.
fn delegation_rows(rec: &mut Recorder<'_>, nonce: u64) -> Result<()> {
    let (c, mut session) = settled_client(
        rec,
        (nonce, "d4"),
        ["d4-exchange", "d4-session", "d4-reclaim"],
    )?;
    let open = open_data(c.id, ACCESS_READ | WANT_NO_DELEG, b"remainder-d4")?;
    session.call(rec, ("d4-no-deleg", &[DELEG4]), (&open, 4))?;
    let (a, mut session_a) = settled_client(
        rec,
        (nonce, "d9a"),
        ["d9a-exchange", "d9a-session", "d9a-reclaim"],
    )?;
    let open = open_data(a.id, ACCESS_BOTH, b"remainder-d9a")?;
    let sent = session_a.call(rec, ("d9-write-open", &[]), (&open, 4))?;
    let stateid = opened_in_fixture(&sent.reply)?;
    let (b, mut session_b) = settled_client(
        rec,
        (nonce, "d9b"),
        ["d9b-exchange", "d9b-session", "d9b-reclaim"],
    )?;
    let open = open_data(b.id, ACCESS_READ | WANT_READ_DELEG, b"remainder-d9b")?;
    session_b.call(rec, ("d9-read-want-deleg", &[DELEG9]), (&open, 4))?;
    let close = then(file_handle()?, &close(&stateid));
    session_a
        .call(rec, ("d9-write-close", &[]), (&close, 5))
        .map(|_| ())
}

/// The stateid of the OPEN that follows SEQUENCE, PUTROOTFH and the two LOOKUPs of `directory_handle`.
fn opened_in_fixture(reply: &[u8]) -> Result<[u8; 16]> {
    let mut res = compound_results(reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    res.op(OP_PUTROOTFH)?;
    res.op(OP_LOOKUP)?;
    res.op(OP_LOOKUP)?;
    res.op(OP_OPEN)?;
    res.fixed()
}

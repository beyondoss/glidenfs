//! Byte-range locking and cross-client isolation rows of verify/audit/locking-isolation.md, recorded
//! against Linux nfsd and GlideNFS (RFC 8881 §8.2.4, §9.4, §18.10-18.12, §18.38, §18.48, §18.50).
//! Two clients share one connection: every row that needs "another client" runs on both peers.
//! Each step is one COMPOUND. The outcome each row requires lives in verify/evidence/locking.toml and
//! is decided by verify/duvet/rowev.py from the capture, never here.
use super::commit_rows::{getfh, handle_after, lookup, putfh};
use super::evidence::{
    Export, OP_PUTROOTFH, Recorder, Rows, compound_results, create_session, exchange_id,
    open_session, ops, sequence, setup, then,
};
use super::*;
use std::path::Path;

mod more;
mod ranges;
mod scratch;

pub(super) type StateId = [u8; 16];

const OP_CLOSE: u32 = 4;
const OP_LOCK: u32 = 12;
const OP_LOCKT: u32 = 13;
const OP_LOCKU: u32 = 14;
const OP_OPEN: u32 = 18;
const OP_PUTFH: u32 = 22;
const OP_RELEASE_LOCKOWNER: u32 = 39;
const OP_FREE_STATEID: u32 = 45;
const OP_TEST_STATEID: u32 = 55;
const OP_DESTROY_CLIENTID: u32 = 57;
const OP_RECLAIM_COMPLETE: u32 = 58;
const OP_GETFH: u32 = 10;
const OP_LOOKUP: u32 = 15;
const SEQUENCE_BODY: usize = 16 + 5 * 4;
const HANDLE_LIMIT: usize = 128;
/// OPEN4args: share_access OPEN4_SHARE_ACCESS_BOTH, share_deny NONE, OPEN4_NOCREATE, CLAIM_NULL.
const SHARE_BOTH: u32 = 3;
/// nfs_lock_type4 (RFC 8881 §18.10.1).
const READ_LT: u32 = 1;
const WRITE_LT: u32 = 2;
/// A value outside nfs_lock_type4, which defines 1 to 4.
const UNDEFINED_LOCK_TYPE: u32 = 5;
/// NFS4_UINT64_MAX as a length: from the offset to the end of the file (§18.10.3).
const EOF: u64 = u64::MAX;
/// Arguments a server MUST ignore (§18.10.3, §18.11.3, §18.12.3) set to values no client would send.
const IGNORED_OPEN_SEQID: u32 = 0xdead_beef;
const IGNORED_LOCK_SEQID: u32 = 0xbeef;
const IGNORED_UNLOCK_SEQID: u32 = 0xdead;
const FOREIGN_CLIENT_ID: u64 = 0x1111_2222_3333_4444;
const SECOND_CLIENT_SALT: u64 = 0xb0b;
/// How far past the current seqid a stateid names a state the server never issued.
const SEQID_AHEAD: u32 = 5;
const BOGUS_SESSION: Id = [0xee; 16];
/// nfs_lock_type4 READW_LT and WRITEW_LT: tested like READ_LT and WRITE_LT (§18.11.3).
const READW_LT: u32 = 3;
const WRITEW_LT: u32 = 4;
/// The current stateid as an argument: seqid 1, other zero (§16.2.3.1.2).
const CURRENT_STATEID: StateId = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const SHORT_HANDLE: [u8; 3] = [1, 2, 3];
const EXPORT_B_SALT: u64 = 0xe2b0_0b2e;
/// A slot of A's session that no earlier step used: its first request carries sequence id 1.
const FRESH_SLOT: u32 = 3;
/// How far past A's client's first CREATE_SESSION sequence id the cross-export attempt aims.
const SEQUENCE_JUMP: u32 = 7;

const LK_01: (&str, &[u64]) = ("LK-01", &[1_149_099]);
const LK_02: (&str, &[u64]) = ("LK-02", &[1_149_099]);
const LK_03: (&str, &[u64]) = ("LK-03", &[1_148_941]);
const LK_04: (&str, &[u64]) = ("LK-04", &[1_156_269]);
const LK_05: (&str, &[u64]) = ("LK-05", &[1_159_168]);
const LK_07: (&str, &[u64]) = ("LK-07", &[1_149_699]);
const LK_08: (&str, &[u64]) = ("LK-08", &[1_151_724]);
const LK_10: (&str, &[u64]) = ("LK-10", &[1_150_844]);
const LK_11: (&str, &[u64]) = ("LK-11", &[1_150_844]);
const LK_12: (&str, &[u64]) = ("LK-12", &[1_156_381]);
const LK_17: (&str, &[u64]) = ("LK-17", &[1_108_880]);
const LK_27: (&str, &[u64]) = ("LK-27", &[1_158_860]);
const LK_28: (&str, &[u64]) = ("LK-28", &[912_632]);
const LK_29: (&str, &[u64]) = ("LK-29", &[1_159_280]);
const LK_30: (&str, &[u64]) = ("LK-30", &[455_736]);
const LK_36: (&str, &[u64]) = ("LK-36", &[394_800, 396_040, 396_214]);
const LK_37: (&str, &[u64]) = ("LK-37", &[395_163]);
const LK_39: (&str, &[u64]) = ("LK-39", &[395_460]);
const LK_40: (&str, &[u64]) = ("LK-40", &[394_121]);
const LK_44: (&str, &[u64]) = ("LK-44", &[463_870]);
const LK_46: (&str, &[u64]) = ("LK-46", &[1_353_952]);
const LK_47: (&str, &[u64]) = ("LK-47", &[1_353_952, 1_354_495]);
const LK_48: (&str, &[u64]) = ("LK-48", &[1_438_489]);
const LK_49: (&str, &[u64]) = ("LK-49", &[992_154]);
const TI_01: (&str, &[u64]) = ("TI-01", &[922_491]);
const TI_06: (&str, &[u64]) = ("TI-06", &[922_491]);
const TI_18: (&str, &[u64]) = ("TI-18", &[1_291_782]);
const TI_19: (&str, &[u64]) = ("TI-19", &[236_243]);
const TI_05: (&str, &[u64]) = ("TI-05", &[920_192]);
const TI_13: (&str, &[u64]) = ("TI-13", &[395_163]);
const TI_15: (&str, &[u64]) = ("TI-15", &[1_445_745]);
const TI_16: (&str, &[u64]) = ("TI-16", &[942_021]);
const TI_17: (&str, &[u64]) = ("TI-17", &[945_663]);
const LK_18: (&str, &[u64]) = ("LK-18", &[446_958]);
const LK_23: (&str, &[u64]) = ("LK-23", &[454_698, 455_225]);
const LK_25: (&str, &[u64]) = ("LK-25", &[453_675]);
const LK_33: (&str, &[u64]) = ("LK-33", &[457_115]);
const LK_13: (&str, &[u64]) = ("LK-13", &[1_151_942]);
const LK_14: (&str, &[u64]) = ("LK-14", &[1_152_050]);
const LK_15: (&str, &[u64]) = ("LK-15", &[1_152_140]);
const LK_38: (&str, &[u64]) = ("LK-38", &[395_055]);
const LK_16: (&str, &[u64]) = ("LK-16", &[1_156_671]);
const LK_19: (&str, &[u64]) = ("LK-19", &[1_157_746]);
const LK_20: (&str, &[u64]) = ("LK-20", &[1_156_025]);
const LK_26: (&str, &[u64]) = ("LK-26", &[1_160_168]);
const LK_35: (&str, &[u64]) = ("LK-35", &[1_353_705]);
const LK_41: (&str, &[u64]) = ("LK-41", &[1_086_951]);
const LK_43: (&str, &[u64]) = ("LK-43", &[395_163]);
const LK_62: (&str, &[u64]) = ("LK-62", &[390_976]);
pub(super) const LK_51: (&str, &[u64]) = ("LK-51", &[423_947]);
pub(super) const LK_52: (&str, &[u64]) = ("LK-52", &[424_811]);
pub(super) const LK_53: (&str, &[u64]) = ("LK-53", &[1_448_684]);
#[cfg(feature = "krb5i")]
pub(super) const TI_03: (&str, &[u64]) = ("TI-03", &[922_491]);
#[cfg(feature = "krb5i")]
pub(super) const TI_11: (&str, &[u64]) = ("TI-11", &[944_586]);
#[cfg(feature = "krb5i")]
pub(super) const TI_12: (&str, &[u64]) = ("TI-12", &[1_346_950]);
#[cfg(feature = "krb5i")]
pub(super) const TI_14: (&str, &[u64]) = ("TI-14", &[932_210]);

const LK_31: (&str, &[u64]) = ("LK-31", &[456_376]);
const LK_34: (&str, &[u64]) = ("LK-34", &[457_896]);
const LK_42: (&str, &[u64]) = ("LK-42", &[935_630]);
const LK_45: (&str, &[u64]) = ("LK-45", &[1_121_574]);
pub(super) const LK_54: (&str, &[u64]) = ("LK-54", &[415_635]);
pub(super) const LK_55: (&str, &[u64]) = ("LK-55", &[938_902]);
pub(super) const LK_56: (&str, &[u64]) = ("LK-56", &[938_071]);
const LK_57: (&str, &[u64]) = ("LK-57", &[1_191_319]);
const LK_59: (&str, &[u64]) = ("LK-59", &[446_958]);
const LK_60: (&str, &[u64]) = ("LK-60", &[449_329]);
const LK_61: (&str, &[u64]) = ("LK-61", &[444_026]);
const LK_63: (&str, &[u64]) = ("LK-63", &[243_450]);
const LK_65: (&str, &[u64]) = ("LK-65", &[1_148_941]);
const TI_07: (&str, &[u64]) = ("TI-07", &[243_450]);
const TI_09: (&str, &[u64]) = ("TI-09", &[1_252_884]);
const TI_10: (&str, &[u64]) = ("TI-10", &[1_251_399]);
const TI_33: (&str, &[u64]) = ("TI-33", &[1_322_627]);
const TI_35: (&str, &[u64]) = ("TI-35", &[389_273]);

/// One client of the case: its client id, its session and the next slot-0 sequence id.
struct Client {
    id: u64,
    session: Id,
    seq: u32,
}

impl Client {
    fn next(&mut self) -> Call {
        self.seq += 1;
        sequence(&self.session, self.seq, 0, false)
    }
}

fn send(
    rec: &mut Recorder<'_>,
    client: &mut Client,
    name: &'static str,
    rows: Rows<'_>,
    tail_ops: u32,
    tail: &Call,
) -> Result<Vec<u8>> {
    let call = then(client.next(), tail);
    Ok(rec.call(name, rows, 1 + tail_ops, &call)?.reply)
}

fn stateid(call: &mut Call, id: &StateId) {
    call.0.extend_from_slice(id);
}

pub(super) fn open(client: u64, owner: &[u8]) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, 0, SHARE_BOTH, 0]);
    call.quad(client);
    call.opaque(owner)?;
    call.words(&[0, 0]);
    call.opaque(b"data")?;
    Ok(call)
}

pub(super) fn lock_new(
    (kind, offset, length): (u32, u64, u64),
    (open_id, open_seqid, lock_seqid): (&StateId, u32, u32),
    (client, owner): (u64, &[u8]),
) -> Result<Call> {
    let mut call = ops(&[OP_LOCK, kind, 0]);
    call.quad(offset);
    call.quad(length);
    call.words(&[1, open_seqid]);
    stateid(&mut call, open_id);
    call.words(&[lock_seqid]);
    call.quad(client);
    call.opaque(owner)?;
    Ok(call)
}

fn lock_again(kind: u32, offset: u64, length: u64, held: &StateId) -> Call {
    let mut call = ops(&[OP_LOCK, kind, 0]);
    call.quad(offset);
    call.quad(length);
    call.words(&[0]);
    stateid(&mut call, held);
    call.words(&[0]);
    call
}

pub(super) fn lockt(
    kind: u32,
    offset: u64,
    length: u64,
    client: u64,
    owner: &[u8],
) -> Result<Call> {
    let mut call = ops(&[OP_LOCKT, kind]);
    call.quad(offset);
    call.quad(length);
    call.quad(client);
    call.opaque(owner)?;
    Ok(call)
}

pub(super) fn locku(kind: u32, seqid: u32, held: &StateId, offset: u64, length: u64) -> Call {
    let mut call = ops(&[OP_LOCKU, kind, seqid]);
    stateid(&mut call, held);
    call.quad(offset);
    call.quad(length);
    call
}

fn with_stateid(op: u32, id: &StateId) -> Call {
    let mut call = ops(&[op]);
    if op == OP_CLOSE {
        call.words(&[0]);
    }
    stateid(&mut call, id);
    call
}

fn test_stateids(ids: &[StateId]) -> Result<Call> {
    let mut call = ops(&[
        OP_TEST_STATEID,
        u32::try_from(ids.len()).map_err(|_| "stateids")?,
    ]);
    for id in ids {
        stateid(&mut call, id);
    }
    Ok(call)
}

/// The same stateid with a different `other`: a state this server never issued.
fn unissued(id: &StateId) -> StateId {
    let mut out = *id;
    out[15] ^= 0xff;
    out
}

/// The same `other` with a different seqid.
fn with_seqid(id: &StateId, seqid: u32) -> StateId {
    let mut out = *id;
    out[..4].copy_from_slice(&seqid.to_be_bytes());
    out
}

fn seqid_of(id: &StateId) -> u32 {
    u32::from_be_bytes([id[0], id[1], id[2], id[3]])
}

/// The stateid a LOCK or LOCKU reply carries, after SEQUENCE, PUTFH and the operation.
pub(super) fn lock_result(reply: &[u8], op: u32) -> Result<StateId> {
    let mut res = compound_results(reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    res.op(OP_PUTFH)?;
    res.op(op)?;
    res.fixed()
}

/// The stateid of an OPEN result, after SEQUENCE and PUTFH; the delegation that follows is not read.
fn open_body(res: &mut Xdr<'_>) -> Result<StateId> {
    res.op(OP_OPEN)?;
    let open = res.fixed()?;
    res.take(4 + 8 + 8)?; // change_info4
    res.word()?; // rflags
    let words = usize::try_from(res.word()?).map_err(|_| "attrset")?;
    res.take(4 * words)?;
    Ok(open)
}

/// The stateid of an OPEN reply (SEQUENCE, PUTFH, OPEN).
pub(super) fn open_stateid(reply: &[u8]) -> Result<StateId> {
    let mut res = compound_results(reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    res.op(OP_PUTFH)?;
    open_body(&mut res)
}

/// The open stateid and the file handle of an OPEN, GETFH reply.
pub(super) fn open_result(reply: &[u8]) -> Result<(StateId, Vec<u8>)> {
    let mut res = compound_results(reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    res.op(OP_PUTFH)?;
    let open = open_body(&mut res)?;
    res.expect("OPEN_DELEGATE_NONE", 0)?;
    res.op(OP_GETFH)?;
    Ok((open, res.opaque(HANDLE_LIMIT)?.to_vec()))
}

/// EXCHANGE_ID, CREATE_SESSION and RECLAIM_COMPLETE for a second client.
fn second_client(rec: &mut Recorder<'_>, nonce: u64) -> Result<Client> {
    let sent = rec.call(
        "exchange-id-b",
        &[LK_08],
        1,
        &exchange_id(nonce ^ SECOND_CLIENT_SALT)?,
    )?;
    let mut res = compound_results(&sent.reply)?;
    res.op(42)?;
    let (id, first) = (res.quad()?, res.word()?);
    let sent = rec.call("create-session-b", &[], 1, &create_session(id, first))?;
    let mut res = compound_results(&sent.reply)?;
    res.op(43)?;
    Ok(Client {
        id,
        session: res.fixed()?,
        seq: 0,
    })
}

fn reclaim_complete(rec: &mut Recorder<'_>, client: &mut Client, name: &'static str) -> Result<()> {
    let mut reclaim = ops(&[OP_RECLAIM_COMPLETE]);
    reclaim.words(&[0]);
    send(rec, client, name, &[], 1, &reclaim).map(|_| ())
}

/// What one client of export A holds that export B must not honour: its identifiers and its file.
struct Foreign<'a> {
    client: u64,
    first: u32,
    session: Id,
    directory: &'a [u8],
    file: &'a [u8],
    open: &'a StateId,
}

/// A new client on export B: EXCHANGE_ID, CREATE_SESSION and RECLAIM_COMPLETE on B's connection.
fn client_on_b(rec: &mut Recorder<'_>, nonce: u64) -> Result<Client> {
    rec.to(Export::B)?;
    let sent = rec.call(
        "exchange-id-export-b",
        &[TI_18],
        1,
        &exchange_id(nonce ^ EXPORT_B_SALT)?,
    )?;
    let mut res = compound_results(&sent.reply)?;
    res.op(42)?;
    let (id, first) = (res.quad()?, res.word()?);
    let sent = rec.call(
        "create-session-export-b",
        &[],
        1,
        &create_session(id, first),
    )?;
    let mut res = compound_results(&sent.reply)?;
    res.op(43)?;
    let mut client = Client {
        id,
        session: res.fixed()?,
        seq: 0,
    };
    reclaim_complete(rec, &mut client, "reclaim-export-b")?;
    Ok(client)
}

/// Export B's copy of the case file and the directory above it. Linux serves B below `/b` of the one
/// server; GlideNFS serves it as the whole tree of its own listener.
fn walk_b(
    rec: &mut Recorder<'_>,
    c: &mut Client,
    peer: Peer,
) -> Result<(Vec<u8>, Vec<u8>, StateId)> {
    let mut walk = ops(&[OP_PUTROOTFH]);
    let mut middle = vec![OP_PUTROOTFH];
    let mut names = vec!["v000", "d000"];
    if matches!(peer, Peer::Linux) {
        names.insert(0, "b");
    }
    for name in &names {
        walk = then(walk, &lookup(name)?);
        middle.push(OP_LOOKUP);
    }
    let count = u32::try_from(names.len() + 2).map_err(|e| e.to_string())?;
    let reply = send(
        rec,
        c,
        "lookup-dir-export-b",
        &[],
        count,
        &then(walk, &getfh()),
    )?;
    let directory = handle_after(&reply, &middle)?;
    let call = then(then(putfh(&directory)?, &open(c.id, b"oc")?), &getfh());
    let reply = send(rec, c, "open-export-b", &[], 3, &call)?;
    let (open_c, file) = open_result(&reply)?;
    Ok((directory, file, open_c))
}

/// Identifiers and state of export A used on export B, and B's on A (RFC 8881 §2.4, §2.10.3, §4, §8.2.4).
fn cross_export(
    rec: &mut Recorder<'_>,
    a: &mut Client,
    nonce: u64,
    peer: Peer,
    held: &Foreign<'_>,
) -> Result<()> {
    let mut c = client_on_b(rec, nonce)?;
    let (directory_b, file_b, open_b) = walk_b(rec, &mut c, peer)?;
    // Each export has a root of its own.
    let at_a = then(putfh(held.directory)?, &getfh());
    rec.to(Export::A)?;
    send(rec, a, "root-fh-export-a", &[TI_19], 2, &at_a)?;
    rec.to(Export::B)?;
    let at_b = then(putfh(&directory_b)?, &getfh());
    send(rec, &mut c, "root-fh-export-b", &[TI_19], 2, &at_b)?;
    // A special stateid is no client's: it reads B's file as it reads A's.
    let anonymous = then(
        putfh(&file_b)?,
        &super::io_recovery_rows::read(&[0; 16], 0, 1),
    );
    send(
        rec,
        &mut c,
        "ti35-export-b-anonymous-read",
        &[TI_35],
        2,
        &anonymous,
    )?;

    // A's session, file handle, state and client id mean nothing on B.
    rec.call(
        "xexport-session",
        &[TI_01, TI_16],
        1,
        &sequence(&held.session, 1, FRESH_SLOT, false),
    )?;
    send(
        rec,
        &mut c,
        "xexport-fh",
        &[TI_01, TI_06],
        1,
        &putfh(held.file)?,
    )?;
    let mut ghost = held.file.to_vec();
    let last = ghost.last_mut().ok_or("empty file handle")?;
    *last ^= 0xff;
    send(
        rec,
        &mut c,
        "xexport-fh-unknown",
        &[TI_06],
        1,
        &putfh(&ghost)?,
    )?;
    let call = then(putfh(&file_b)?, &test_stateids(&[*held.open])?);
    send(rec, &mut c, "xexport-state", &[TI_01], 2, &call)?;
    let jump = held.first + SEQUENCE_JUMP;
    rec.call(
        "xexport-create-session",
        &[TI_17],
        1,
        &create_session(held.client, jump),
    )?;
    let mut destroy = ops(&[OP_DESTROY_CLIENTID]);
    destroy.quad(held.client);
    rec.call("xexport-destroy-clientid", &[TI_17], 1, &destroy)?;

    // And B's mean nothing on A.
    rec.to(Export::A)?;
    send(rec, a, "xexport-fh-reverse", &[TI_01], 1, &putfh(&file_b)?)?;
    let call = then(putfh(held.file)?, &test_stateids(&[open_b])?);
    send(rec, a, "xexport-state-reverse", &[TI_01], 2, &call)?;
    Ok(())
}

pub(crate) fn check(
    [(mut stream, mut capture), (mut stream_b, mut capture_b)]: [(TcpStream, std::fs::File); 2],
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), "locking", peer, build)
        .with_export_b((&mut stream_b, &mut capture_b));
    let (a_id, first) = setup(&mut rec, nonce, &[LK_08])?;
    let session = open_session(&mut rec, a_id, first, &[])?;
    let mut a = Client {
        id: a_id,
        session,
        seq: 0,
    };
    let mut b = second_client(&mut rec, nonce)?;
    reclaim_complete(&mut rec, &mut a, "reclaim-a")?;
    reclaim_complete(&mut rec, &mut b, "reclaim-b")?;

    // The file both clients open: the same one the COMMIT rows use.
    let mut walk = ops(&[OP_PUTROOTFH]);
    walk = then(walk, &lookup("v000")?);
    walk = then(walk, &lookup("d000")?);
    let reply = send(
        &mut rec,
        &mut a,
        "lookup-dir",
        &[],
        4,
        &then(walk, &getfh()),
    )?;
    let directory = handle_after(&reply, &[OP_PUTROOTFH, OP_LOOKUP, OP_LOOKUP])?;
    let open_call = |client: u64, owner: &[u8]| -> Result<Call> {
        Ok(then(
            then(putfh(&directory)?, &open(client, owner)?),
            &getfh(),
        ))
    };
    let call = open_call(a.id, b"oa")?;
    let reply = send(&mut rec, &mut a, "open-a", &[LK_62, LK_57], 3, &call)?;
    let (open_a, file) = open_result(&reply)?;
    let call = open_call(b.id, b"ob")?;
    let reply = send(&mut rec, &mut b, "open-b", &[LK_62], 3, &call)?;
    let (open_b, _) = open_result(&reply)?;
    more::specials(&mut rec, (&mut a, &mut b), &file)?;
    more::secinfo(&mut rec, &mut a)?;
    let with_file = |tail: Call| -> Call {
        let mut call = Call::default();
        call.putfh(&file).ok();
        then(call, &tail)
    };

    // A holds WRITE [0,10) as lock-owner "la"; every ignored field carries a value no client sends.
    let call = with_file(lock_new(
        (WRITE_LT, 0, 10),
        (&open_a, IGNORED_OPEN_SEQID, IGNORED_LOCK_SEQID),
        (FOREIGN_CLIENT_ID, b"la"),
    )?);
    let reply = send(
        &mut rec,
        &mut a,
        "lock-a-first",
        &[LK_10, LK_11, LK_62],
        2,
        &call,
    )?;
    let mut held_a = lock_result(&reply, OP_LOCK)?;

    // B meets A's lock: LOCKT and LOCK are denied and name A's client id (not B's, not the argument's).
    let call = with_file(lockt(WRITE_LT, 5, 10, FOREIGN_CLIENT_ID, b"lb")?);
    send(
        &mut rec,
        &mut b,
        "lockt-b-denied",
        &[LK_07, LK_08, LK_12],
        2,
        &call,
    )?;
    let call = with_file(lock_new(
        (WRITE_LT, 5, 10),
        (&open_b, 0, 0),
        (FOREIGN_CLIENT_ID, b"lb"),
    )?);
    send(&mut rec, &mut b, "lock-b-denied", &[LK_07, LK_08], 2, &call)?;

    let call = with_file(lockt(WRITE_LT, 0, 10, a.id, b"la")?);
    send(&mut rec, &mut a, "lockt-a-own", &[LK_19], 2, &call)?;
    for (name, kind) in [("lockt-b-readw", READW_LT), ("lockt-b-writew", WRITEW_LT)] {
        let call = with_file(lockt(kind, 0, 10, b.id, b"lb")?);
        send(&mut rec, &mut b, name, &[LK_20], 2, &call)?;
    }

    // Two READ locks of different clients are compatible; a WRITE over them is denied.
    let call = with_file(lock_again(READ_LT, 20, 10, &held_a));
    let reply = send(&mut rec, &mut a, "lock-a-read", &[LK_30], 2, &call)?;
    let before = held_a;
    held_a = lock_result(&reply, OP_LOCK)?;
    ensure(held_a[4..] == before[4..], "lock stateid other changed")?;
    let call = then(
        with_file(lock_new((READ_LT, 20, 10), (&open_b, 0, 0), (b.id, b"lb"))?),
        &getfh(),
    );
    let reply = send(&mut rec, &mut b, "lock-b-read", &[LK_17, LK_62], 3, &call)?;
    let held_b = lock_result(&reply, OP_LOCK)?;
    let call = with_file(lock_again(WRITE_LT, 25, 1, &held_b));
    send(&mut rec, &mut b, "lock-b-write-vs-read", &[LK_07], 2, &call)?;

    // Range arithmetic (§18.10.3): zero length and overflow are INVAL; length 2^64-1 reaches EOF.
    let call = with_file(lock_again(WRITE_LT, 40, 0, &held_a));
    send(&mut rec, &mut a, "lock-len0", &[LK_01], 2, &call)?;
    let call = with_file(lock_again(WRITE_LT, EOF - 9, 100, &held_a));
    send(&mut rec, &mut a, "lock-overflow", &[LK_02], 2, &call)?;
    let call = with_file(lock_again(WRITE_LT, 100, EOF, &held_a));
    let reply = send(&mut rec, &mut a, "lock-eof", &[LK_03], 2, &call)?;
    held_a = lock_result(&reply, OP_LOCK)?;
    let call = with_file(lockt(WRITE_LT, 40, 0, b.id, b"lb")?);
    send(&mut rec, &mut b, "lockt-len0", &[LK_04], 2, &call)?;
    let call = with_file(locku(WRITE_LT, 0, &held_a, 40, 0));
    send(&mut rec, &mut a, "locku-len0", &[LK_05], 2, &call)?;

    // Another client's stateids (§8.2.4): BAD_STATEID for LOCKU, LOCK, CLOSE and TEST_STATEID.
    let call = with_file(locku(READ_LT, 0, &held_b, 20, 10));
    send(&mut rec, &mut a, "xclient-locku", &[LK_37, TI_13], 2, &call)?;
    let call = with_file(lock_again(READ_LT, 200, 1, &held_b));
    send(&mut rec, &mut a, "xclient-lock", &[LK_37], 2, &call)?;
    let call = with_file(with_stateid(OP_CLOSE, &open_a));
    send(&mut rec, &mut b, "xclient-close", &[TI_13], 2, &call)?;
    let call = with_file(lock_new(
        (WRITE_LT, 600, 1),
        (&open_a, 0, 0),
        (b.id, b"lx"),
    )?);
    send(
        &mut rec,
        &mut b,
        "xclient-lock-new",
        &[LK_43, TI_13],
        2,
        &call,
    )?;
    let call = with_file(test_stateids(&[held_b, held_a, unissued(&held_a)])?);
    send(&mut rec, &mut a, "xclient-test", &[LK_48], 2, &call)?;

    // A stateid of the wrong type, an unissued one, an old or future seqid, and the specials.
    let call = with_file(locku(WRITE_LT, 0, &open_a, 0, 10));
    send(&mut rec, &mut a, "type-locku-open", &[LK_39], 2, &call)?;
    let call = with_file(with_stateid(OP_CLOSE, &held_a));
    send(&mut rec, &mut a, "type-close-lock", &[LK_39], 2, &call)?;
    let call = with_file(locku(WRITE_LT, 0, &unissued(&held_a), 200, 1));
    send(&mut rec, &mut a, "locku-bad-other", &[LK_36], 2, &call)?;
    let ahead = with_seqid(&held_a, seqid_of(&held_a) + SEQID_AHEAD);
    let call = with_file(locku(WRITE_LT, 0, &ahead, 200, 1));
    send(&mut rec, &mut a, "locku-new", &[LK_36], 2, &call)?;
    let call = with_file(locku(WRITE_LT, 0, &with_seqid(&held_a, 1), 200, 1));
    send(&mut rec, &mut a, "locku-old", &[LK_36], 2, &call)?;
    let call = with_file(locku(WRITE_LT, 0, &[0; 16], 200, 1));
    send(&mut rec, &mut a, "locku-zero", &[LK_40], 2, &call)?;
    let call = with_file(locku(WRITE_LT, 0, &[0xff; 16], 200, 1));
    send(&mut rec, &mut a, "locku-ones", &[LK_40], 2, &call)?;
    let call = with_file(lock_again(UNDEFINED_LOCK_TYPE, 300, 1, &held_a));
    send(&mut rec, &mut a, "lock-badtype", &[LK_28], 2, &call)?;

    // LOCKU ignores seqid and accepts any legal locktype; the stateid advances by one.
    let call = with_file(locku(READ_LT, IGNORED_UNLOCK_SEQID, &held_a, 0, 5));
    let reply = send(
        &mut rec,
        &mut a,
        "locku-sub",
        &[LK_27, LK_29, LK_30],
        2,
        &call,
    )?;
    held_a = lock_result(&reply, OP_LOCKU)?;

    // A directory is not lockable (§18.11.3, §18.12.3).
    let at_directory = putfh(&directory)?;
    let call = then(
        Call(at_directory.0.clone()),
        &lockt(WRITE_LT, 0, 10, a.id, b"la")?,
    );
    send(&mut rec, &mut a, "lockt-dir", &[LK_16], 2, &call)?;
    // LOCKU of bytes nobody locked: success, or LOCK_RANGE (§18.12.4).
    let call = with_file(locku(WRITE_LT, 0, &held_a, 700, 1));
    send(&mut rec, &mut a, "locku-unlocked", &[LK_26], 2, &call)?;
    // Whether that advanced the seqid is the server's choice (§9.4): seqid 0 names the current one (§8.2.2).
    let mut held_a = with_seqid(&held_a, 0);
    // A LOCKU that names the current stateid (seqid 1, other 0) uses the one the LOCK just returned.
    let call = then(
        with_file(lock_new((WRITE_LT, 50, 1), (&open_a, 0, 0), (a.id, b"lc"))?),
        &locku(WRITE_LT, 0, &CURRENT_STATEID, 50, 1),
    );
    send(&mut rec, &mut a, "lock-then-locku", &[LK_41], 3, &call)?;

    let mut release = ops(&[OP_RELEASE_LOCKOWNER]);
    release.quad(a.id);
    release.opaque(b"la")?;
    send(&mut rec, &mut a, "release-lockowner", &[LK_49], 1, &release)?;

    // FREE_STATEID refuses state that still holds locks, then frees it once LOCKU released them.
    let call = with_file(with_stateid(OP_FREE_STATEID, &held_a));
    send(&mut rec, &mut a, "free-lock-held", &[LK_47], 2, &call)?;
    let call = with_file(with_stateid(OP_FREE_STATEID, &open_a));
    send(&mut rec, &mut a, "free-open-held", &[LK_46], 2, &call)?;
    let call = with_file(locku(WRITE_LT, 0, &held_a, 0, EOF));
    let reply = send(&mut rec, &mut a, "locku-all", &[], 2, &call)?;
    held_a = lock_result(&reply, OP_LOCKU)?;
    let call = with_file(test_stateids(&[held_a])?);
    send(&mut rec, &mut a, "test-unlocked", &[LK_35], 2, &call)?;
    let call = with_file(with_stateid(OP_FREE_STATEID, &held_a));
    send(&mut rec, &mut a, "free-lock-ok", &[LK_47], 2, &call)?;
    let call = with_file(test_stateids(&[held_a])?);
    send(&mut rec, &mut a, "test-freed", &[LK_47], 2, &call)?;

    // Identifiers of other clients and sessions (§2.10, §2.4, §18.50).
    let mut busy = ops(&[OP_DESTROY_CLIENTID]);
    busy.quad(b.id);
    send(&mut rec, &mut a, "ti-destroy-busy", &[TI_15], 1, &busy)?;
    rec.call(
        "ti-seq-unknown",
        &[TI_16],
        1,
        &sequence(&BOGUS_SESSION, 1, 0, false),
    )?;
    let stale = a.id ^ (0x5555 << 48);
    rec.call(
        "ti-create-stale",
        &[TI_17],
        1,
        &create_session(stale, first),
    )?;
    let mut unknown = ops(&[OP_DESTROY_CLIENTID]);
    unknown.quad(stale);
    rec.call("ti-destroyclient-stale", &[TI_17], 1, &unknown)?;
    let mut short = Call::default();
    short.putfh(&SHORT_HANDLE)?;
    send(&mut rec, &mut a, "ti-putfh-short", &[TI_05], 1, &short)?;

    let held = Foreign {
        client: a.id,
        first,
        session: a.session,
        directory: &directory,
        file: &file,
        open: &open_a,
    };
    cross_export(&mut rec, &mut a, nonce, peer, &held)?;

    let shared = ranges::Shared {
        open_a: &open_a,
        open_b: &open_b,
        file: &file,
        directory: &directory,
    };
    ranges::run(&mut rec, (&mut a, &mut b), &shared)?;
    more::run(&mut rec, (&mut a, &mut b), &shared)?;
    more::restarted_client(&mut rec, (&mut b, nonce), &shared)?;
    scratch::run(&mut rec, (&mut a, &mut b), &shared)?;

    // CLOSE while B still holds a lock: the server frees the lock or refuses (§18.2.3).
    let call = with_file(with_stateid(OP_CLOSE, &open_b));
    send(&mut rec, &mut b, "close-with-lock", &[LK_44], 2, &call)?;
    rec.finish(dir)
}

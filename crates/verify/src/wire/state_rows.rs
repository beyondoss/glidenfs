//! Audit rows of verify/audit/state.md (OPEN, CLOSE, OPEN_DOWNGRADE, stateids, RECLAIM_COMPLETE), recorded
//! against Linux nfsd and GlideNFS (RFC 8881 §8.2, §9.9, §18.2, §18.16, §18.18, §18.38, §18.48, §18.51).
//! Each step is one COMPOUND. The outcome each row requires lives in verify/evidence/state.toml and is
//! decided by verify/duvet/rowev.py from the capture, never here. The case only reads: it opens, upgrades,
//! downgrades and closes an existing file, so the fixture the paired run checks afterwards is unchanged.
use super::evidence::{
    OP_PUTROOTFH, Recorder, Rows, compound_results, open_session, ops, sequence, setup, then,
};
use super::*;
use std::path::Path;

mod clients;
mod declines;
mod locks;
mod scratch;
mod shares;
mod special;

const OP_CLOSE: u32 = 4;
const OP_CREATE: u32 = 6;
const OP_GETATTR: u32 = 9;
const OP_GETFH: u32 = 10;
const OP_LOCK: u32 = 12;
const OP_LOCKU: u32 = 14;
const OP_READ: u32 = 25;
const OP_REMOVE: u32 = 28;
const OP_WRITE: u32 = 38;
const OP_LOOKUP: u32 = 15;
const OP_OPEN_CONFIRM: u32 = 20;
const OP_OPEN: u32 = 18;
const OP_OPEN_DOWNGRADE: u32 = 21;
const OP_FREE_STATEID: u32 = 45;
const OP_TEST_STATEID: u32 = 55;
const OP_RECLAIM_COMPLETE: u32 = 58;
const SEQUENCE_BODY: usize = 16 + 5 * 4;
const HANDLE_LIMIT: usize = 128;

const ACCESS_READ: u32 = 1;
const ACCESS_BOTH: u32 = 3;
const DENY_NONE: u32 = 0;
/// share_access and share_deny values outside RFC 8881 §18.16.1 (access 1-3 and deny 0-3 are defined).
const UNDEFINED_ACCESS: u32 = 4;
const UNDEFINED_DENY: u32 = 4;
/// open_owner4.clientid and OPEN4args.seqid: RFC 8881 §18.16.3 has the server ignore both.
const IGNORED_CLIENTID: u64 = 0x1234_5678;
const IGNORED_SEQID: u32 = 77;
const UNUSED_SEQID: u32 = 0x00ab_cdef;
/// NFS4_UINT32_MAX, the seqid of the reserved invalid stateid (RFC 8881 §8.2.3).
const SEQID_MAX: u32 = u32::MAX;

type Stateid = [u8; 16];

const K02: (&str, &[u64]) = ("ST-K02", &[1_447_753]);
const K03: (&str, &[u64]) = ("ST-K03", &[1_448_359]);
const K09: (&str, &[u64]) = ("ST-K09", &[1_453_708]);
const S24: (&str, &[u64]) = ("ST-S24", &[395_055, 395_163, 395_460, 396_214]);
const X03: (&str, &[u64]) = ("ST-X03", &[918_792]);
const O39: (&str, &[u64]) = ("ST-O39", &[123_671]);
const H16: (&str, &[u64]) = ("ST-H16", &[444_026]);
const O35: (&str, &[u64]) = ("ST-O35", &[1_181_539]);
const K06: (&str, &[u64]) = ("ST-K06", &[936_110]);
const O08: (&str, &[u64]) = ("ST-O08", &[1_185_246]);
const O09: (&str, &[u64]) = ("ST-O09", &[1_185_345]);
const O14: (&str, &[u64]) = ("ST-O14", &[1_190_552]);
const O26: (&str, &[u64]) = ("ST-O26", &[1_204_351]);
const O29: (&str, &[u64]) = ("ST-O29", &[1_206_613]);
const H01: (&str, &[u64]) = ("ST-H01", &[1_204_351]);
const H04: (&str, &[u64]) = ("ST-H04", &[1_204_351]);
const H09: (&str, &[u64]) = ("ST-H09", &[465_297]);
const H12: (&str, &[u64]) = ("ST-H12", &[467_250]);
const H17: (&str, &[u64]) = ("ST-H17", &[456_620]);
const S05: (&str, &[u64]) = ("ST-S05", &[383_279]);
const S07: (&str, &[u64]) = ("ST-S07", &[384_841]);
const S03: (&str, &[u64]) = ("ST-S03", &[395_083]);
const S17: (&str, &[u64]) = ("ST-S17", &[388_895]);
const S18: (&str, &[u64]) = ("ST-S18", &[389_087]);
const T03: (&str, &[u64]) = ("ST-T03", &[1_438_513]);
const T07: (&str, &[u64]) = ("ST-T07", &[1_439_021]);
const T10: (&str, &[u64]) = ("ST-T10", &[1_439_335]);
const S15: (&str, &[u64]) = ("ST-S15", &[387_959]);
const S20: (&str, &[u64]) = ("ST-S20", &[389_876]);
const C09: (&str, &[u64]) = ("ST-C09", &[394_800]);
const F11: (&str, &[u64]) = ("ST-F11", &[394_800]);
const X01: (&str, &[u64]) = ("ST-X01", &[983_208]);
const F01: (&str, &[u64]) = ("ST-F01", &[912_632]);
const T01: (&str, &[u64]) = ("ST-T01", &[912_632]);
const O01: (&str, &[u64]) = ("ST-O01", &[912_632]);
const C01: (&str, &[u64]) = ("ST-C01", &[912_632]);
const K04: (&str, &[u64]) = ("ST-K04", &[1_448_533]);
const D03: (&str, &[u64]) = ("ST-D03", &[1_214_422]);
const S06: (&str, &[u64]) = ("ST-S06", &[384_463]);
const T06: (&str, &[u64]) = ("ST-T06", &[1_438_965]);
const D06: (&str, &[u64]) = ("ST-D06", &[1_214_783]);
const D07: (&str, &[u64]) = ("ST-D07", &[1_214_886]);
const F05: (&str, &[u64]) = ("ST-F05", &[1_353_947]);
const F07: (&str, &[u64]) = ("ST-F07", &[1_353_947]);
const C03: (&str, &[u64]) = ("ST-C03", &[1_121_654]);
const C04: (&str, &[u64]) = ("ST-C04", &[1_121_654]);
const C07: (&str, &[u64]) = ("ST-C07", &[1_122_639]);
const D02: (&str, &[u64]) = ("ST-D02", &[1_213_330]);

const S01: (&str, &[u64]) = ("ST-S01", &[379_589]);
const S02: (&str, &[u64]) = ("ST-S02", &[379_825]);
const S12: (&str, &[u64]) = ("ST-S12", &[387_332]);
const S14: (&str, &[u64]) = ("ST-S14", &[387_764]);
const S16: (&str, &[u64]) = ("ST-S16", &[1_090_111]);
const S19: (&str, &[u64]) = ("ST-S19", &[389_441]);
const S22: (&str, &[u64]) = ("ST-S22", &[390_284]);
const S25: (&str, &[u64]) = ("ST-S25", &[395_968]);
const S28: (&str, &[u64]) = ("ST-S28", &[398_454]);
const T04: (&str, &[u64]) = ("ST-T04", &[1_438_619]);
const T05: (&str, &[u64]) = ("ST-T05", &[1_438_852]);
pub(super) const O11: (&str, &[u64]) = ("ST-O11", &[1_189_037]);
pub(super) const K05: (&str, &[u64]) = ("ST-K05", &[1_448_883]);
pub(super) const K11: (&str, &[u64]) = ("ST-K11", &[413_922]);
pub(super) const H18: (&str, &[u64]) = ("ST-H18", &[469_015]);
pub(super) const S26: (&str, &[u64]) = ("ST-S26", &[392_920]);
pub(super) const R01: (&str, &[u64]) = ("ST-R01", &[435_217]);
pub(super) const T13: (&str, &[u64]) = ("ST-T13", &[1_437_541]);
const T08: (&str, &[u64]) = ("ST-T08", &[1_439_131]);
const F03: (&str, &[u64]) = ("ST-F03", &[1_353_700]);
const F04: (&str, &[u64]) = ("ST-F04", &[1_353_947]);
const F10: (&str, &[u64]) = ("ST-F10", &[1_354_490]);
const F14: (&str, &[u64]) = ("ST-F14", &[390_284]);
const O02: (&str, &[u64]) = ("ST-O02", &[1_178_140]);
const O03: (&str, &[u64]) = ("ST-O03", &[1_178_339]);
const O05: (&str, &[u64]) = ("ST-O05", &[1_178_816]);
const O06: (&str, &[u64]) = ("ST-O06", &[1_179_399]);

const H02: (&str, &[u64]) = ("ST-H02", &[461_986]);
const H03: (&str, &[u64]) = ("ST-H03", &[462_237]);
const H06: (&str, &[u64]) = ("ST-H06", &[463_673]);
const C02: (&str, &[u64]) = ("ST-C02", &[1_121_275]);
const D01: (&str, &[u64]) = ("ST-D01", &[1_213_791]);
const D04: (&str, &[u64]) = ("ST-D04", &[1_214_240]);
const D05: (&str, &[u64]) = ("ST-D05", &[1_214_667]);
const D08: (&str, &[u64]) = ("ST-D08", &[467_168]);
const H10: (&str, &[u64]) = ("ST-H10", &[465_798]);
const H14: (&str, &[u64]) = ("ST-H14", &[468_091]);
const S04: (&str, &[u64]) = ("ST-S04", &[465_244]);
const O36: (&str, &[u64]) = ("ST-O36", &[465_353]);
const S11: (&str, &[u64]) = ("ST-S11", &[386_774]);
const O15: (&str, &[u64]) = ("ST-O15", &[1_190_647]);
const O34: (&str, &[u64]) = ("ST-O34", &[1_184_081]);
const O21: (&str, &[u64]) = ("ST-O21", &[1_193_871]);
const O22: (&str, &[u64]) = ("ST-O22", &[1_194_362]);
const O23: (&str, &[u64]) = ("ST-O23", &[1_194_192]);
const O10: (&str, &[u64]) = ("ST-O10", &[480_271]);
const O17: (&str, &[u64]) = ("ST-O17", &[1_191_519]);
const C11: (&str, &[u64]) = ("ST-C11", &[922_006]);
const K12: (&str, &[u64]) = ("ST-K12", &[925_022]);
const T02: (&str, &[u64]) = ("ST-T02", &[1_437_328]);
const F02: (&str, &[u64]) = ("ST-F02", &[1_353_602]);
const F12: (&str, &[u64]) = ("ST-F12", &[389_087]);
const K01: (&str, &[u64]) = ("ST-K01", &[1_447_265]);
const H08: (&str, &[u64]) = ("ST-H08", &[464_225]);
const F16: (&str, &[u64]) = ("ST-F16", &[962_263]);
const X02: (&str, &[u64]) = ("ST-X02", &[1_210_453]);
const S09: (&str, &[u64]) = ("ST-S09", &[386_404]);
const C10: (&str, &[u64]) = ("ST-C10", &[952_749]);
const D09: (&str, &[u64]) = ("ST-D09", &[983_350]);
const O37: (&str, &[u64]) = ("ST-O37", &[1_208_170]);
const F13: (&str, &[u64]) = ("ST-F13", &[1_087_224, 387_959]);
const O07: (&str, &[u64]) = ("ST-O07", &[1_179_874]);
const O40: (&str, &[u64]) = ("ST-O40", &[1_202_508]);
pub(super) const F15: (&str, &[u64]) = ("ST-F15", &[962_263]);
pub(super) const T09: (&str, &[u64]) = ("ST-T09", &[1_439_225]);
pub(super) const O12: (&str, &[u64]) = ("ST-O12", &[1_189_204]);
pub(super) const L02: (&str, &[u64]) = ("ST-L02", &[400_614]);
pub(super) const L04: (&str, &[u64]) = ("ST-L04", &[401_067]);
pub(super) const L08: (&str, &[u64]) = ("ST-L08", &[400_614]);
pub(super) const R02: (&str, &[u64]) = ("ST-R02", &[435_694]);

/// A stateid seqid far from the stateid's own and from the 32-bit wrap: 2^31 + 2^28. RFC 8881 §8.2.2 orders
/// seqids numerically except within the client's slot count of the wrap, so this one is greater than any
/// small current seqid (ST-S09).
const WRAPPED_SEQID: u32 = 0x9000_0000;

/// Salt for the second client's EXCHANGE_ID, so it is a different client than the first.
const SECOND_CLIENT_SALT: u64 = 0xb0b;
/// The scratch directory every recording creates inside the export and removes again, so the fixture the
/// paired run compares before and after is unchanged (verify/EVIDENCE.md).
const SCRATCH: &str = "scratch";

/// One client of the case: its client id and one session with the next slot-0 sequence id.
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

/// Send `tail` as the operations after SEQUENCE on `client`'s session.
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

/// File handles of the export the new steps work on.
struct Handles<'a> {
    directory: &'a [u8],
    file: &'a [u8],
}

fn at_file(handles: &Handles<'_>, tail: &Call) -> Result<Call> {
    Ok(then(putfh(handles.file)?, tail))
}

fn read(id: &Stateid) -> Call {
    let mut call = ops(&[OP_READ]);
    call.0.extend_from_slice(id);
    call.quad(0);
    call.words(&[READ_COUNT]);
    call
}

fn write(id: &Stateid, data: &[u8]) -> Result<Call> {
    let mut call = ops(&[OP_WRITE]);
    call.0.extend_from_slice(id);
    call.quad(0);
    call.words(&[WRITE_FILE_SYNC]);
    call.opaque(data)?;
    Ok(call)
}

/// Bytes a READ asks for: enough to be real I/O, far below any server limit.
const READ_COUNT: u32 = 16;
/// stable_how4 FILE_SYNC4 (RFC 8881 §18.32.1).
const WRITE_FILE_SYNC: u32 = 2;

fn stateid(seqid: u32, other: [u8; 12]) -> Stateid {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&seqid.to_be_bytes());
    id[4..].copy_from_slice(&other);
    id
}

fn with_seqid(id: &Stateid, seqid: u32) -> Stateid {
    let mut out = *id;
    out[..4].copy_from_slice(&seqid.to_be_bytes());
    out
}

/// The `other` field of a stateid with its seqid set: a stateid of an unknown open.
fn bogus(seqid: u32) -> Stateid {
    stateid(seqid, [0x5a; 12])
}

fn lookup(name: &str) -> Result<Call> {
    let mut call = ops(&[OP_LOOKUP]);
    call.opaque(name.as_bytes())?;
    Ok(call)
}

fn getfh() -> Call {
    ops(&[OP_GETFH])
}

fn putfh(handle: &[u8]) -> Result<Call> {
    let mut call = Call::default();
    call.putfh(handle)?;
    Ok(call)
}

/// How an OPEN names the file (RFC 8881 §18.16.1 open_claim4).
enum Claim<'a> {
    Null(&'a str),
    Fh,
    /// CLAIM_PREVIOUS with delegate_type OPEN_DELEGATE_NONE.
    Previous,
    /// CLAIM_DELEGATE_PREV (RFC 8881 §18.16.1): a delegation claim a server without delegations refuses.
    DelegatePrev(&'a str),
}

struct Open<'a> {
    seqid: u32,
    access: u32,
    deny: u32,
    clientid: u64,
    owner: &'a str,
    claim: Claim<'a>,
}

/// Attribute bit 4 (size) in the first bitmap word, and the width of its value (RFC 8881 §5.8.1.5).
const FATTR4_SIZE_WORD: u32 = 1 << 4;
const SIZE_BYTES: u32 = 8;
/// Attribute bit 33 (mode) in the second bitmap word, its width, and mode 0600.
const FATTR4_MODE_WORD: u32 = 1 << 1;
const MODE_BYTES: u32 = 4;
const MODE_RW_OWNER: u32 = 0o600;

/// How an OPEN creates the file (RFC 8881 §18.16.1 openflag4, createhow4).
enum Create {
    No,
    Unchecked,
    /// UNCHECKED4 with createattrs `size = 0` (truncates an existing file).
    Truncate,
    Guarded,
    /// EXCLUSIVE4 with this createverf (RFC 8881 §18.16.1).
    Exclusive(u64),
    /// EXCLUSIVE4_1 with this verifier and createattrs mode 0600.
    Exclusive41(u64),
}

fn open(args: &Open<'_>) -> Result<Call> {
    open_how(args, &Create::No)
}

fn open_how(args: &Open<'_>, create: &Create) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, args.seqid, args.access, args.deny]);
    call.quad(args.clientid);
    call.opaque(args.owner.as_bytes())?;
    match create {
        Create::No => call.words(&[0]), // OPEN4_NOCREATE
        // Every create sets mode 0600: nfsd would otherwise create the file with mode 0 and refuse the open.
        Create::Unchecked => call.words(&[1, 0, 2, 0, FATTR4_MODE_WORD, MODE_BYTES, MODE_RW_OWNER]),
        Create::Guarded => call.words(&[1, 1, 2, 0, FATTR4_MODE_WORD, MODE_BYTES, MODE_RW_OWNER]),
        Create::Exclusive(verifier) => {
            call.words(&[1, 2]);
            call.quad(*verifier);
        }
        Create::Exclusive41(verifier) => {
            call.words(&[1, 3]);
            call.quad(*verifier);
            call.words(&[2, 0, FATTR4_MODE_WORD, MODE_BYTES, MODE_RW_OWNER]);
        }
        Create::Truncate => {
            let both = SIZE_BYTES + MODE_BYTES;
            call.words(&[1, 0, 2, FATTR4_SIZE_WORD, FATTR4_MODE_WORD, both]);
            call.quad(0);
            call.words(&[MODE_RW_OWNER]);
        }
    }
    match args.claim {
        Claim::Null(name) => {
            call.words(&[0]); // CLAIM_NULL
            call.opaque(name.as_bytes())?;
        }
        Claim::Fh => call.words(&[4]),          // CLAIM_FH
        Claim::Previous => call.words(&[1, 0]), // CLAIM_PREVIOUS, OPEN_DELEGATE_NONE
        Claim::DelegatePrev(name) => {
            call.words(&[3]); // CLAIM_DELEGATE_PREV
            call.opaque(name.as_bytes())?;
        }
    }
    Ok(call)
}

fn close(seqid: u32, id: &Stateid) -> Call {
    let mut call = ops(&[OP_CLOSE, seqid]);
    call.0.extend_from_slice(id);
    call
}

fn downgrade(id: &Stateid, seqid: u32, access: u32, deny: u32) -> Call {
    let mut call = ops(&[OP_OPEN_DOWNGRADE]);
    call.0.extend_from_slice(id);
    call.words(&[seqid, access, deny]);
    call
}

fn free(id: &Stateid) -> Call {
    let mut call = ops(&[OP_FREE_STATEID]);
    call.0.extend_from_slice(id);
    call
}

fn test_stateids(ids: &[Stateid]) -> Result<Call> {
    let mut call = ops(&[
        OP_TEST_STATEID,
        u32::try_from(ids.len()).map_err(|_| "count")?,
    ]);
    for id in ids {
        call.0.extend_from_slice(id);
    }
    Ok(call)
}

fn reclaim_complete(one_fs: bool) -> Call {
    ops(&[OP_RECLAIM_COMPLETE, u32::from(one_fs)])
}

/// Walk the results of `reply` past SEQUENCE and the `before` operations, then read the OPEN stateid.
fn open_stateid(reply: &[u8], before: &[u32]) -> Result<Stateid> {
    result_stateid(reply, before, OP_OPEN)
}

/// The stateid `op` returns, after SEQUENCE and the `before` operations (OPEN, LOCK, LOCKU: stateid first).
fn result_stateid(reply: &[u8], before: &[u32], op: u32) -> Result<Stateid> {
    let mut res = compound_results(reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    for earlier in before {
        res.op(*earlier)?;
    }
    res.op(op)?;
    res.fixed()
}

fn handle_after(reply: &[u8], before: &[u32]) -> Result<Vec<u8>> {
    let mut res = compound_results(reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    for op in before {
        res.op(*op)?;
    }
    res.op(OP_GETFH)?;
    Ok(res.opaque(HANDLE_LIMIT)?.to_vec())
}

fn step(
    rec: &mut Recorder<'_>,
    name: &'static str,
    rows: Rows<'_>,
    count: u32,
    call: &Call,
) -> Result<()> {
    rec.call(name, rows, count, call).map(|_| ())
}

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), "state", peer, build);
    let (client, first_sequence) = setup(&mut rec, nonce, &[])?;
    let session = open_session(&mut rec, client, first_sequence, &[])?;
    let mut seq = 0;
    let mut next = |cache: bool| {
        seq += 1;
        sequence(&session, seq, 0, cache)
    };
    let root = ops(&[OP_PUTROOTFH]);

    // RFC 8881 §18.51.3: a per-fs RECLAIM_COMPLETE on a file system not migrating is OK and otherwise ignored;
    // the global one needs no filehandle; a second global one is COMPLETE_ALREADY (§15.1.9.1).
    step(
        &mut rec,
        "reclaim-one-fs",
        &[K03, K09],
        3,
        &then(then(next(false), &root), &reclaim_complete(true)),
    )?;
    step(
        &mut rec,
        "reclaim-global",
        &[K02, K01, K09],
        2,
        &then(next(false), &reclaim_complete(false)),
    )?;
    step(
        &mut rec,
        "reclaim-again",
        &[K06],
        2,
        &then(next(false), &reclaim_complete(false)),
    )?;

    let walk_volume = then(then(clone_call(&root), &lookup("v000")?), &getfh());
    let sent = rec.call("lookup-volume", &[], 4, &then(next(false), &walk_volume))?;
    let volume = handle_after(&sent.reply, &[OP_PUTROOTFH, OP_LOOKUP])?;
    let call = then(
        then(next(false), &putfh(&volume)?),
        &then(lookup("d000")?, &getfh()),
    );
    let sent = rec.call("lookup-dir", &[O03], 4, &call)?;
    let directory = handle_after(&sent.reply, &[22, OP_LOOKUP])?;
    let call = then(
        then(next(false), &putfh(&directory)?),
        &then(lookup("data")?, &getfh()),
    );
    let sent = rec.call("lookup-file", &[], 4, &call)?;
    let file = handle_after(&sent.reply, &[22, OP_LOOKUP])?;

    // RFC 8881 §18.16.1, §18.16.3-4: values and objects an OPEN refuses.
    let owner_a = "owner-a";
    let probe = |access, deny, claim| {
        open(&Open {
            seqid: 0,
            access,
            deny,
            clientid: client,
            owner: owner_a,
            claim,
        })
    };
    step(
        &mut rec,
        "open-access-0",
        &[H01],
        3,
        &then(
            then(next(false), &putfh(&directory)?),
            &probe(0, DENY_NONE, Claim::Null("data"))?,
        ),
    )?;
    step(
        &mut rec,
        "open-access-4",
        &[O26],
        3,
        &then(
            then(next(false), &putfh(&directory)?),
            &probe(UNDEFINED_ACCESS, DENY_NONE, Claim::Null("data"))?,
        ),
    )?;
    step(
        &mut rec,
        "open-deny-4",
        &[H04],
        3,
        &then(
            then(next(false), &putfh(&directory)?),
            &probe(ACCESS_READ, UNDEFINED_DENY, Claim::Null("data"))?,
        ),
    )?;
    let call = then(
        then(next(false), &putfh(&volume)?),
        &probe(ACCESS_READ, DENY_NONE, Claim::Null("d000"))?,
    );
    step(&mut rec, "open-isdir", &[O29], 3, &call)?;
    let call = then(
        then(next(false), &putfh(&file)?),
        &probe(ACCESS_READ, DENY_NONE, Claim::Null("data"))?,
    );
    step(&mut rec, "open-notdir", &[O29], 3, &call)?;

    // First OPEN: seqid and clientid are ignored (§18.16.3); the stateid starts at seqid one (§8.2.2).
    let first = Open {
        seqid: IGNORED_SEQID,
        access: ACCESS_READ,
        deny: DENY_NONE,
        clientid: IGNORED_CLIENTID,
        owner: owner_a,
        claim: Claim::Null("data"),
    };
    let call = then(
        then(next(false), &putfh(&directory)?),
        &then(open(&first)?, &getfh()),
    );
    let sent = rec.call("open-first", &[O08, O09, S05, O14], 4, &call)?;
    let s1 = open_stateid(&sent.reply, &[22])?;
    let first_other: [u8; 12] = s1[4..].try_into().map_err(|_| "stateid")?;
    // A second OPEN of the same file by the same owner upgrades the one open (§9.9).
    let upgrade = open(&Open {
        seqid: 0,
        access: ACCESS_BOTH,
        deny: DENY_NONE,
        clientid: client,
        owner: owner_a,
        claim: Claim::Fh,
    })?;
    let call = then(then(next(false), &putfh(&file)?), &upgrade);
    let sent = rec.call("open-upgrade", &[H09], 3, &call)?;
    let s1 = open_stateid(&sent.reply, &[22])?;
    ensure(
        s1[4..] == first_other,
        "an upgrade changed the other field (the row decides; stopping)",
    )?;
    // A different open-owner gets its own stateid on the same file (§9.5).
    let other_owner = open(&Open {
        seqid: 0,
        access: ACCESS_READ,
        deny: DENY_NONE,
        clientid: client,
        owner: "owner-b",
        claim: Claim::Fh,
    })?;
    let call = then(then(next(false), &putfh(&file)?), &other_owner);
    let sent = rec.call("open-second-owner", &[H17], 3, &call)?;
    let s2 = open_stateid(&sent.reply, &[22])?;

    // TEST_STATEID (§18.48.3): current, lower seqid, higher seqid, unknown other, the two special stateids,
    // the reserved invalid stateid, and seqid zero.
    let ids = [
        s1,
        with_seqid(&s1, 1),
        with_seqid(&s1, 99),
        bogus(1),
        stateid(0, [0; 12]),
        stateid(SEQID_MAX, [0xff; 12]),
        stateid(SEQID_MAX, [0; 12]),
        with_seqid(&s1, 0),
    ];
    step(
        &mut rec,
        "test-stateids",
        &[T03, T07, T10, S07, S17, S06, T06, T02],
        2,
        &then(next(false), &test_stateids(&ids)?),
    )?;

    // FREE_STATEID (§18.38.3): an open is held state, freeing is refused and the stateid stays valid.
    step(
        &mut rec,
        "free-open",
        &[F05, F16],
        2,
        &then(next(false), &free(&s2)),
    )?;
    step(
        &mut rec,
        "test-after-free",
        &[F07],
        2,
        &then(next(false), &test_stateids(&[s2])?),
    )?;
    // An other of all ones with a seqid is no defined special stateid (§8.2.3).
    step(
        &mut rec,
        "free-ones",
        &[S18],
        2,
        &then(next(false), &free(&stateid(5, [0xff; 12]))),
    )?;

    // Arguments shorter than the XDR (§15.1.1.1 NFS4ERR_BADXDR): a stateid cut at 8 bytes, a TEST_STATEID
    // count of two with one stateid, an OPEN cut after its share_deny, a CLOSE without its stateid.
    let mut short_free = ops(&[OP_FREE_STATEID]);
    short_free.0.extend_from_slice(&s2[..8]);
    step(
        &mut rec,
        "free-short",
        &[F01],
        2,
        &then(next(false), &short_free),
    )?;
    let mut short_test = ops(&[OP_TEST_STATEID, 2]);
    short_test.0.extend_from_slice(&s2);
    step(
        &mut rec,
        "test-short",
        &[T01],
        2,
        &then(next(false), &short_test),
    )?;
    let short_open = ops(&[OP_OPEN, 0, ACCESS_READ, DENY_NONE]);
    let call = then(then(next(false), &putfh(&directory)?), &short_open);
    step(&mut rec, "open-short", &[O01], 3, &call)?;
    let short_close = ops(&[OP_CLOSE, 0]);
    let call = then(then(next(false), &putfh(&file)?), &short_close);
    step(&mut rec, "close-short", &[C01], 3, &call)?;
    // After the global RECLAIM_COMPLETE no reclaim is granted (§18.51.3).
    let reclaim_open = probe(ACCESS_READ, DENY_NONE, Claim::Previous)?;
    let call = then(then(next(false), &putfh(&file)?), &reclaim_open);
    step(&mut rec, "open-reclaim-late", &[K04], 3, &call)?;
    // A downgrade to a share the owner never held is refused (§18.18.3).
    let owner_d = open(&Open {
        seqid: 0,
        access: ACCESS_READ,
        deny: DENY_NONE,
        clientid: client,
        owner: "owner-d",
        claim: Claim::Fh,
    })?;
    let sent = rec.call(
        "open-owner-d",
        &[],
        3,
        &then(then(next(false), &putfh(&file)?), &owner_d),
    )?;
    let s4 = open_stateid(&sent.reply, &[22])?;
    step(
        &mut rec,
        "downgrade-beyond",
        &[D03, D09],
        3,
        &then(
            then(next(false), &putfh(&file)?),
            &downgrade(&s4, 0, ACCESS_BOTH, DENY_NONE),
        ),
    )?;
    step(
        &mut rec,
        "close-owner-d",
        &[],
        3,
        &then(then(next(false), &putfh(&file)?), &close(0, &s4)),
    )?;
    // An unknown other is BAD_STATEID on every operation that takes a stateid (§8.2.4).
    step(
        &mut rec,
        "free-unknown",
        &[F11, F16],
        2,
        &then(next(false), &free(&bogus(1))),
    )?;
    step(
        &mut rec,
        "close-unknown",
        &[C09, C10],
        3,
        &then(then(next(false), &putfh(&file)?), &close(0, &bogus(1))),
    )?;
    // CLOSE and OPEN_DOWNGRADE name no error for a pseudo-root or a directory handle (§15.2 lists neither ROFS
    // nor ISDIR for CLOSE): the error-set rows judge these replies with every other CLOSE and OPEN_DOWNGRADE.
    step(
        &mut rec,
        "close-pseudo-root",
        &[],
        3,
        &then(then(next(false), &root), &close(0, &bogus(1))),
    )?;
    step(
        &mut rec,
        "close-dir",
        &[],
        3,
        &then(then(next(false), &putfh(&directory)?), &close(0, &bogus(1))),
    )?;
    let lower = downgrade(&bogus(1), 0, ACCESS_READ, DENY_NONE);
    step(
        &mut rec,
        "downgrade-pseudo-root",
        &[],
        3,
        &then(then(next(false), &root), &lower),
    )?;
    step(
        &mut rec,
        "downgrade-dir",
        &[],
        3,
        &then(then(next(false), &putfh(&directory)?), &lower),
    )?;
    // NFSv4.0 operations are not in NFSv4.1 (§15.2: OPEN_CONFIRM answers NOTSUPP).
    let mut confirm = ops(&[OP_OPEN_CONFIRM]);
    confirm.0.extend_from_slice(&s1);
    confirm.words(&[0]);
    step(
        &mut rec,
        "open-confirm",
        &[X01],
        3,
        &then(then(next(false), &putfh(&file)?), &confirm),
    )?;

    // CLOSE: wrong filehandle, a lower and a higher seqid fail and leave the open (§8.2.2, §8.2.4).
    step(
        &mut rec,
        "close-wrong-fh",
        &[S03],
        3,
        &then(then(next(false), &putfh(&directory)?), &close(0, &s1)),
    )?;
    step(
        &mut rec,
        "close-old",
        &[S07],
        3,
        &then(
            then(next(false), &putfh(&file)?),
            &close(0, &with_seqid(&s1, 1)),
        ),
    )?;
    step(
        &mut rec,
        "close-future",
        &[S07],
        3,
        &then(
            then(next(false), &putfh(&file)?),
            &close(0, &with_seqid(&s1, 99)),
        ),
    )?;
    // A seqid 2^31 beyond the current one is greater, not older (§8.2.2); GlideNFS orders in a 2^31 window.
    step(
        &mut rec,
        "close-wrapped",
        &[S09],
        3,
        &then(
            then(next(false), &putfh(&file)?),
            &close(0, &with_seqid(&s1, WRAPPED_SEQID)),
        ),
    )?;

    // OPEN_DOWNGRADE: an undefined share is INVAL; a defined one keeps the other and bumps seqid (§9.9).
    step(
        &mut rec,
        "downgrade-access-0",
        &[D02],
        3,
        &then(
            then(next(false), &putfh(&file)?),
            &downgrade(&s1, 0, 0, DENY_NONE),
        ),
    )?;
    let call = then(
        then(next(false), &putfh(&file)?),
        &then(
            downgrade(&s1, UNUSED_SEQID, ACCESS_READ, DENY_NONE),
            &getfh(),
        ),
    );
    let sent = rec.call("downgrade-ok", &[H12, D06, D07], 4, &call)?;
    let mut res = compound_results(&sent.reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    res.op(22)?;
    res.op(OP_OPEN_DOWNGRADE)?;
    let s1 = res.fixed::<16>()?;

    // CLOSE ignores its seqid, keeps the filehandle and answers with the invalid special stateid.
    let call = then(
        then(next(false), &putfh(&file)?),
        &then(close(UNUSED_SEQID, &s1), &getfh()),
    );
    step(&mut rec, "close-ok", &[C03, C04, C07], 4, &call)?;
    // The current stateid (seqid one, other zero) names the stateid the OPEN just returned (§8.2.3); the
    // closed stateid then validates no more (§8.2.4).
    let owner_c = open(&Open {
        seqid: 0,
        access: ACCESS_READ,
        deny: DENY_NONE,
        clientid: client,
        owner: "owner-c",
        claim: Claim::Fh,
    })?;
    let call = then(
        then(next(false), &putfh(&file)?),
        &then(owner_c, &close(0, &stateid(1, [0; 12]))),
    );
    let sent = rec.call("open-close-current", &[S15], 4, &call)?;
    let s3 = open_stateid(&sent.reply, &[22])?;
    step(
        &mut rec,
        "test-after-close",
        &[S20],
        2,
        &then(next(false), &test_stateids(&[s3])?),
    )?;
    step(
        &mut rec,
        "close-closed",
        &[S20],
        3,
        &then(then(next(false), &putfh(&file)?), &close(0, &s3)),
    )?;
    step(
        &mut rec,
        "close-second-owner",
        &[],
        3,
        &then(then(next(false), &putfh(&file)?), &close(0, &s2)),
    )?;
    // Two clients, lock stateids, the special stateids and a scratch directory (state rows that need them).
    let mut a = Client {
        id: client,
        session,
        seq,
    };
    let mut b = clients::second_client(&mut rec, nonce)?;
    let handles = Handles {
        directory: &directory,
        file: &file,
    };
    let held = clients::run(&mut rec, (&mut a, &mut b), first_sequence, &handles)?;
    locks::run(&mut rec, &mut a, &handles, &held)?;
    special::run(&mut rec, (&mut a, &mut b), &handles)?;
    scratch::run(&mut rec, &mut a, &handles)?;
    shares::run(&mut rec, (&mut a, &mut b), &handles)?;
    declines::run(&mut rec, &mut a, &handles)?;
    rec.finish(dir)
}

fn clone_call(call: &Call) -> Call {
    Call(call.0.clone())
}

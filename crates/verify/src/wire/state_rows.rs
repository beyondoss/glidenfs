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

const OP_CLOSE: u32 = 4;
const OP_GETFH: u32 = 10;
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
}

struct Open<'a> {
    seqid: u32,
    access: u32,
    deny: u32,
    clientid: u64,
    owner: &'a str,
    claim: Claim<'a>,
}

fn open(args: &Open<'_>) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, args.seqid, args.access, args.deny]);
    call.quad(args.clientid);
    call.opaque(args.owner.as_bytes())?;
    call.words(&[0]); // OPEN4_NOCREATE
    match args.claim {
        Claim::Null(name) => {
            call.words(&[0]); // CLAIM_NULL
            call.opaque(name.as_bytes())?;
        }
        Claim::Fh => call.words(&[4]),          // CLAIM_FH
        Claim::Previous => call.words(&[1, 0]), // CLAIM_PREVIOUS, OPEN_DELEGATE_NONE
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
    let mut res = compound_results(reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    for op in before {
        res.op(*op)?;
    }
    res.op(OP_OPEN)?;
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
    let (client, first) = setup(&mut rec, nonce, &[])?;
    let session = open_session(&mut rec, client, first, &[])?;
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
        &[K03],
        3,
        &then(then(next(false), &root), &reclaim_complete(true)),
    )?;
    step(
        &mut rec,
        "reclaim-global",
        &[K02],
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
    let sent = rec.call("lookup-dir", &[], 4, &call)?;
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
        &[T03, T07, T10, S07, S17, S06, T06],
        2,
        &then(next(false), &test_stateids(&ids)?),
    )?;

    // FREE_STATEID (§18.38.3): an open is held state, freeing is refused and the stateid stays valid.
    step(
        &mut rec,
        "free-open",
        &[F05],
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
        &[D03],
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
        &[F11],
        2,
        &then(next(false), &free(&bogus(1))),
    )?;
    step(
        &mut rec,
        "close-unknown",
        &[C09],
        3,
        &then(then(next(false), &putfh(&file)?), &close(0, &bogus(1))),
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
    rec.finish(dir)
}

fn clone_call(call: &Call) -> Call {
    Call(call.0.clone())
}

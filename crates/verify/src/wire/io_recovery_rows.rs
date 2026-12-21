//! WRITE, READ, SETATTR(size) and RECLAIM_COMPLETE rows of verify/audit/io-recovery.md (RFC 8881
//! §18.32, §18.22, §18.30, §18.51), recorded against Linux nfsd and GlideNFS on the fixture file
//! `v000/d000/data`. The outcome each row requires lives in verify/evidence/io-recovery.toml and is
//! decided by verify/duvet/rowev.py from the capture, never here. Rows whose outcome is only visible
//! on disk or after a restart (D-*, most G-*) do not belong to this mechanism.
use super::commit_rows::{OP_RECLAIM_COMPLETE, SEQUENCE_BODY, getfh, locate, putfh, step};
use super::evidence::{Recorder, Rows, ops, sequence, setup, then};
use super::*;
use std::path::Path;

pub(super) mod scratch;

const ACCESS_READ: u32 = 1;
const ACCESS_BOTH: u32 = 3;
/// OPEN4_SHARE_ACCESS_WANT_NO_DELEG (RFC 8881 §18.16.1).
const WANT_NO_DELEG: u32 = 0x400;
const DENY_NONE: u32 = 0;
/// Attribute bitmap words asking for `change` (bit 3) and `time_modify` (bit 53), RFC 8881 §5.8.
const CHANGE_AND_MTIME: [u32; 3] = [2, 1 << 3, 1 << 21];
const OP_CLOSE: u32 = 4;
const OP_GETATTR: u32 = 9;
const OP_OPEN: u32 = 18;
const OP_PUTFH: u32 = 22;
const OP_READ: u32 = 25;
const OP_SETATTR: u32 = 34;
const OP_WRITE: u32 = 38;
/// stable_how4 (§18.32.1).
pub(super) const UNSTABLE4: u32 = 0;
const DATA_SYNC4: u32 = 1;
pub(super) const FILE_SYNC4: u32 = 2;
/// A value stable_how4 does not define.
const UNDEFINED_STABLE: u32 = 3;
/// The size attribute is bit 4 of the first word of an attribute bitmap (§5.8.1.2).
const SIZE_BITMAP: u32 = 1 << 4;
/// The special stateids of §8.2.3, as the 16 bytes of `stateid4`.
pub(super) const ANONYMOUS: [u8; 16] = [0; 16];
const BYPASS: [u8; 16] = [0xff; 16];
/// seqid 1, other 0: the placeholder that stands for the current stateid (§16.2.3.1.2).
const CURRENT: [u8; 16] = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// A stateid no OPEN or LOCK ever returned: seqid 1, an unissued `other`.
const UNISSUED: [u8; 16] = [0, 0, 0, 1, 0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8];
/// The fixture file is `1 << 20` zero bytes and the paired witness requires it byte-identical afterwards,
/// so every WRITE stays inside it and writes zeros.
const FILE_SIZE: u64 = 1 << 20;
pub(super) const ZEROS: [u8; 16] = [0; 16];
/// An offset beyond every file system's maximum size and below 2^63.
const BEYOND_MAX: u64 = 1 << 62;
/// An offset well past the end of the file that fits every file system.
const FAR: u64 = 1 << 40;

const G_16: (&str, &[u64]) = ("G-16", &[1_447_748]);
const G_17: (&str, &[u64]) = ("G-17", &[1_448_270]);
const G_18: (&str, &[u64]) = ("G-18", &[1_452_140]);
const W_02: (&str, &[u64]) = ("W-02", &[1_267_630]);
const W_03: (&str, &[u64]) = ("W-03", &[1_267_924]);
const W_04: (&str, &[u64]) = ("W-04", &[1_268_181]);
const W_06: (&str, &[u64]) = ("W-06", &[1_269_872]);
const W_07: (&str, &[u64]) = ("W-07", &[1_270_984]);
const W_13: (&str, &[u64]) = ("W-13", &[1_272_006]);
const W_16: (&str, &[u64]) = ("W-16", &[1_274_842]);
const W_20: (&str, &[u64]) = ("W-20", &[1_005_502]);
const W_21: (&str, &[u64]) = ("W-21", &[927_542]);
const W_23: (&str, &[u64]) = ("W-23", &[912_632]);
const W_25: (&str, &[u64]) = ("W-25", &[1_272_227]);
const W_28: (&str, &[u64]) = ("W-28", &[449_868]);
const G_15: (&str, &[u64]) = ("G-15", &[1_448_679]);
const W_17: (&str, &[u64]) = ("W-17", &[1_272_791]);
const R_01: (&str, &[u64]) = ("R-01", &[1_221_127]);
const R_03: (&str, &[u64]) = ("R-03", &[1_221_339]);
const R_05: (&str, &[u64]) = ("R-05", &[1_222_049]);
const R_06: (&str, &[u64]) = ("R-06", &[1_222_536]);
const R_12: (&str, &[u64]) = ("R-12", &[930_106]);
const R_13: (&str, &[u64]) = ("R-13", &[388_457]);
const W_01: (&str, &[u64]) = ("W-01", &[1_267_742]);
const W_24: (&str, &[u64]) = ("W-24", &[1_332_878, 1_267_742]);
const W_10: (&str, &[u64]) = ("W-10", &[1_269_006]);
const W_11: (&str, &[u64]) = ("W-11", &[1_269_211]);
const W_12: (&str, &[u64]) = ("W-12", &[1_271_808]);
const W_29: (&str, &[u64]) = ("W-29", &[934_548]);
const W_30: (&str, &[u64]) = ("W-30", &[1_272_654]);
const R_04: (&str, &[u64]) = ("R-04", &[1_221_488]);
const R_07: (&str, &[u64]) = ("R-07", &[1_222_790]);
const R_08: (&str, &[u64]) = ("R-08", &[1_222_985]);
const R_10: (&str, &[u64]) = ("R-10", &[450_166]);
const R_14: (&str, &[u64]) = ("R-14", &[930_106]);
const S_03: (&str, &[u64]) = ("S-03", &[922_919]);
const S_04: (&str, &[u64]) = ("S-04", &[1_262_905]);
const S_05: (&str, &[u64]) = ("S-05", &[1_258_850]);
const G_02: (&str, &[u64]) = ("G-02", &[432_713]);
const G_09: (&str, &[u64]) = ("G-09", &[1_449_112]);
const G_21: (&str, &[u64]) = ("G-21", &[1_448_883]);
const G_23: (&str, &[u64]) = ("G-23", &[937_440]);
const S_01: (&str, &[u64]) = ("S-01", &[449_868]);
const S_02: (&str, &[u64]) = ("S-02", &[927_542]);
pub(super) const G_10: (&str, &[u64]) = ("G-10", &[415_871]);
pub(super) const G_14: (&str, &[u64]) = ("G-14", &[421_206]);
pub(super) const R_15: (&str, &[u64]) = ("R-15", &[413_922]);
pub(super) const W_27: (&str, &[u64]) = ("W-27", &[413_922]);
pub(super) const W_08: (&str, &[u64]) = ("W-08", &[1_271_068]);
pub(super) const D_04: (&str, &[u64]) = ("D-04", &[1_270_827]);
pub(super) const SS_01: (&str, &[u64]) = ("SS-01", &[406_788]);
pub(super) const SS_02: (&str, &[u64]) = ("SS-02", &[406_943]);
pub(super) const SS_09: (&str, &[u64]) = ("SS-09", &[435_217]);
pub(super) const G_25: (&str, &[u64]) = ("G-25", &[469_388]);
pub(super) const SS_10: (&str, &[u64]) = ("SS-10", &[424_811]);
pub(super) const RV_01: (&str, &[u64]) = ("RV-01", &[423_947]);
pub(super) const G_01: (&str, &[u64]) = ("G-01", &[414_652]);
pub(super) const G_04: (&str, &[u64]) = ("G-04", &[408_474, 408_769]);
pub(super) const G_05: (&str, &[u64]) = ("G-05", &[431_582]);
pub(super) const G_06: (&str, &[u64]) = ("G-06", &[431_676]);
pub(super) const G_11: (&str, &[u64]) = ("G-11", &[421_698]);
pub(super) const G_12: (&str, &[u64]) = ("G-12", &[938_902]);
pub(super) const G_13: (&str, &[u64]) = ("G-13", &[938_071]);
pub(super) const G_26: (&str, &[u64]) = ("G-26", &[421_206]);
pub(super) const G_20: (&str, &[u64]) = ("G-20", &[1_452_393, 1_450_385]);
pub(super) const S_06: (&str, &[u64]) = ("S-06", &[444_896, 413_922]);
pub(super) const SS_03: (&str, &[u64]) = ("SS-03", &[435_429]);
pub(super) const SS_04: (&str, &[u64]) = ("SS-04", &[56_272]);
pub(super) const SS_06: (&str, &[u64]) = ("SS-06", &[420_477]);
pub(super) const W_05: (&str, &[u64]) = ("W-05", &[1_268_826]);

/// One WRITE exchange of the case.
struct Put<'a> {
    step: &'static str,
    rows: Rows<'a>,
    stateid: &'a [u8; 16],
    offset: u64,
    stable: u32,
    data: &'a [u8],
}

pub(super) fn write(stateid: &[u8; 16], offset: u64, stable: u32, data: &[u8]) -> Result<Call> {
    let mut call = ops(&[OP_WRITE]);
    call.0.extend_from_slice(stateid);
    call.quad(offset);
    call.words(&[stable]);
    call.opaque(data)?;
    Ok(call)
}

/// SETATTR of the size to the file's own size, with `stateid`: no data changes, so the fixture stays identical.
pub(super) fn keep_size(stateid: &[u8; 16]) -> Call {
    set_size(stateid, FILE_SIZE)
}

pub(super) fn read(stateid: &[u8; 16], offset: u64, count: u32) -> Call {
    let mut call = ops(&[OP_READ]);
    call.0.extend_from_slice(stateid);
    call.quad(offset);
    call.words(&[count]);
    call
}

/// SETATTR with only the size attribute (an 8-byte `attr_vals`).
fn set_size(stateid: &[u8; 16], size: u64) -> Call {
    let mut call = ops(&[OP_SETATTR]);
    call.0.extend_from_slice(stateid);
    call.words(&[1, SIZE_BITMAP, 8]);
    call.quad(size);
    call
}

/// OPEN without create. `claim` is CLAIM_NULL (0) of `file`, or CLAIM_PREVIOUS (1) naming the delegation
/// type the client says it held (§18.16.1: `open_delegation_type4`, 0 is none).
pub(super) fn open_read(client: u64, claim: Claim<'_>) -> Result<Call> {
    let mut call = ops(&[OP_OPEN]);
    call.words(&[0, ACCESS_READ, DENY_NONE]);
    call.quad(client);
    // A claim of a held delegation is another open-owner's open, so it cannot upgrade the first one.
    let owner: &[u8] = match claim {
        Claim::PreviousHeld(_) => b"io-recovery-delegation-owner",
        _ => b"io-recovery-owner",
    };
    call.opaque(owner)?;
    call.words(&[0]);
    match claim {
        Claim::Null(file) => {
            call.words(&[0]);
            call.opaque(file.as_bytes())?;
        }
        Claim::Previous => call.words(&[1, 0]),
        Claim::PreviousHeld(delegation) => call.words(&[1, delegation]),
    }
    Ok(call)
}

/// OPEN with CLAIM_PREVIOUS for read and write access (§18.16.1), so a write lock may be reclaimed on it. It
/// asks for no delegation: a server that gave one would answer the next client's open with DELAY while it
/// recalls it, and the case would never reach the reclaim it records.
pub(super) fn open_previous_both(client: u64) -> Result<Call> {
    let mut call = ops(&[OP_OPEN]);
    call.words(&[0, ACCESS_BOTH | WANT_NO_DELEG, DENY_NONE]);
    call.quad(client);
    call.opaque(b"io-recovery-write-owner")?;
    call.words(&[0, 1, 0]);
    Ok(call)
}

pub(super) enum Claim<'a> {
    Null(&'a str),
    Previous,
    /// CLAIM_PREVIOUS that says the client held a delegation of this `open_delegation_type4`.
    PreviousHeld(u32),
}

pub(super) fn close(stateid: &[u8; 16]) -> Call {
    let mut call = ops(&[OP_CLOSE, 0]);
    call.0.extend_from_slice(stateid);
    call
}

/// The stateid of the OPEN that follows SEQUENCE and PUTFH in `reply`.
pub(super) fn opened(reply: &[u8]) -> Result<[u8; 16]> {
    let mut res = super::evidence::compound_results(reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    res.op(OP_PUTFH)?;
    res.op(OP_OPEN)?;
    res.fixed()
}

fn getattr() -> Call {
    let mut call = ops(&[OP_GETATTR]);
    call.words(&CHANGE_AND_MTIME);
    call
}

pub(super) fn reclaim_complete(one_fs: bool) -> Call {
    let mut call = ops(&[OP_RECLAIM_COMPLETE]);
    call.words(&[u32::from(one_fs)]);
    call
}

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), "io_recovery", peer, build);
    let (client, first) = setup(&mut rec, nonce, &[])?;
    let (session, sizes) = super::evidence::open_session_sized(&mut rec, client, first, &[])?;
    let mut seq = 0;
    let mut next = |cache: bool| {
        seq += 1;
        sequence(&session, seq, 0, cache)
    };
    let (directory, file) = locate_after_reclaim(&mut rec, &mut next)?;
    // WRITE on the file, one COMPOUND each: SEQUENCE, PUTFH, WRITE.
    let w = |step, rows, stateid, offset, stable, data| Put {
        step,
        rows,
        stateid,
        offset,
        stable,
        data,
    };
    let writes = [
        w(
            "write-unstable",
            &[W_07][..],
            &ANONYMOUS,
            16,
            UNSTABLE4,
            &ZEROS[..],
        ),
        w(
            "write-unstable2",
            &[W_07],
            &ANONYMOUS,
            32,
            UNSTABLE4,
            &ZEROS,
        ),
        w(
            "write-data-sync",
            &[W_04, W_06],
            &ANONYMOUS,
            48,
            DATA_SYNC4,
            &ZEROS,
        ),
        w(
            "write-file-sync",
            &[W_03, W_06],
            &ANONYMOUS,
            0,
            FILE_SYNC4,
            &ZEROS,
        ),
        w("write-zero", &[W_02], &ANONYMOUS, 0, UNSTABLE4, b""),
        w("write-ones", &[W_13], &BYPASS, 64, UNSTABLE4, &ZEROS),
        w(
            "write-bad-stable",
            &[W_23],
            &ANONYMOUS,
            0,
            UNDEFINED_STABLE,
            b"x",
        ),
        w(
            "write-beyond-max",
            &[W_21, W_20],
            &ANONYMOUS,
            BEYOND_MAX,
            UNSTABLE4,
            b"x",
        ),
        w("write-unissued", &[R_12], &UNISSUED, 0, UNSTABLE4, b"x"),
    ];
    for put in writes {
        let call = then(
            then(next(false), &putfh(&file)?),
            &write(put.stateid, put.offset, put.stable, put.data)?,
        );
        step(&mut rec, put.step, put.rows, 3, &call)?;
    }
    let call = then(
        then(next(false), &putfh(&directory)?),
        &write(&ANONYMOUS, 0, UNSTABLE4, b"x")?,
    );
    step(&mut rec, "write-dir", &[W_16], 3, &call)?;
    let call = then(
        then(
            then(next(false), &putfh(&file)?),
            &write(&ANONYMOUS, 80, UNSTABLE4, &ZEROS)?,
        ),
        &getfh(),
    );
    step(&mut rec, "write-getfh", &[W_25], 4, &call)?;

    let call = then(
        then(next(false), &putfh(&file)?),
        &set_size(&ANONYMOUS, BEYOND_MAX),
    );
    step(&mut rec, "setattr-beyond-max", &[S_02], 3, &call)?;

    let end = FILE_SIZE - 16;
    let reads: [(&'static str, Rows<'_>, &[u8; 16], u64, u32); 7] = [
        ("read-whole", &[R_05], &ANONYMOUS, end, 16),
        ("read-short", &[R_05], &ANONYMOUS, end, 8),
        ("read-past-end", &[R_05], &ANONYMOUS, end + 8, 100),
        ("read-at-end", &[R_01], &ANONYMOUS, FILE_SIZE, 1),
        ("read-far", &[R_01], &ANONYMOUS, FAR, 10),
        ("read-zero", &[R_03], &ANONYMOUS, 0, 0),
        ("read-current", &[R_13], &CURRENT, 0, 4),
    ];
    for (name, rows, stateid, offset, count) in reads {
        let call = then(
            then(next(false), &putfh(&file)?),
            &read(stateid, offset, count),
        );
        step(&mut rec, name, rows, 3, &call)?;
    }
    let call = then(
        then(next(false), &putfh(&directory)?),
        &read(&ANONYMOUS, 0, 1),
    );
    step(&mut rec, "read-dir", &[R_06], 3, &call)?;
    let call = then(then(next(false), &putfh(&file)?), &read(&UNISSUED, 0, 1));
    step(&mut rec, "read-unissued", &[R_12], 3, &call)?;

    // A zero-count WRITE leaves change and time_modify alone, a WRITE of data moves them (§18.32.4).
    let observe =
        |rec: &mut Recorder<'_>, next: &mut dyn FnMut(bool) -> Call, name| -> Result<()> {
            let call = then(then(next(false), &putfh(&file)?), &getattr());
            step(rec, name, &[W_17], 3, &call)
        };
    observe(&mut rec, &mut next, "getattr-before")?;
    let call = then(
        then(next(false), &putfh(&file)?),
        &write(&ANONYMOUS, 0, UNSTABLE4, b"")?,
    );
    step(&mut rec, "write-zero-count", &[W_17], 3, &call)?;
    observe(&mut rec, &mut next, "getattr-after-zero")?;
    let call = then(
        then(next(false), &putfh(&file)?),
        &write(&ANONYMOUS, 0, UNSTABLE4, &ZEROS)?,
    );
    step(&mut rec, "write-changes", &[W_17], 3, &call)?;
    observe(&mut rec, &mut next, "getattr-after-write")?;

    // A read-only open: WRITE-type operations on its stateid are refused (§9.1.2).
    let call = then(
        then(next(false), &putfh(&directory)?),
        &open_read(client, Claim::Null("data"))?,
    );
    let read_open = opened(&rec.call("open-read", &[], 3, &call)?.reply)?;
    let call = then(
        then(next(false), &putfh(&file)?),
        &write(&read_open, 0, UNSTABLE4, &ZEROS)?,
    );
    step(&mut rec, "write-read-open", &[W_28], 3, &call)?;
    let call = then(
        then(next(false), &putfh(&file)?),
        &set_size(&read_open, FILE_SIZE),
    );
    step(&mut rec, "setattr-read-open", &[S_01], 3, &call)?;
    let call = then(then(next(false), &putfh(&file)?), &close(&read_open));
    step(&mut rec, "close-read-open", &[], 3, &call)?;

    // After the global RECLAIM_COMPLETE a reclaim is refused (§18.51.3).
    let call = then(
        then(next(false), &putfh(&file)?),
        &open_read(client, Claim::Previous)?,
    );
    step(&mut rec, "open-reclaim", &[G_15], 3, &call)?;

    let call = then(then(next(false), &putfh(&file)?), &reclaim_complete(true));
    step(&mut rec, "reclaim-one-fs", &[G_17], 3, &call)?;
    scratch::run(&mut rec, &mut next, (client, &directory, nonce), sizes)?;
    rec.finish(dir)
}

/// RECLAIM_COMPLETE in the three forms the RFC distinguishes, then the fixture walk.
fn locate_after_reclaim(
    rec: &mut Recorder<'_>,
    next: &mut impl FnMut(bool) -> Call,
) -> Result<(Vec<u8>, Vec<u8>)> {
    for (name, rows, one_fs) in [
        ("reclaim-global", &[G_16][..], false),
        ("reclaim-again", &[G_18][..], false),
        ("reclaim-one-fs-no-fh", &[G_17][..], true),
    ] {
        let call = then(next(false), &reclaim_complete(one_fs));
        step(rec, name, rows, 2, &call)?;
    }
    locate(rec, next)
}

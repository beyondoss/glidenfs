//! Round 4 steps inside the scratch directory: special nodes (FIFO, socket, device, symlink), exclusive
//! create, CLAIM_FH, the current stateid across LOCK, LOCKU, WRITE, SETATTR, FREE_STATEID and SAVEFH, a
//! rename over an open file, VERIFY of the mandatory attributes and the replay of RENAME (RFC 8881
//! §18.4, §18.14, §18.16, §18.26, §18.31, §16.2.3.1.2, §2.10.6.1.3). Device nodes are created without a
//! row, so the capture records whether either peer lets a client make them.
use super::super::evidence::compound_results;
use super::super::io_recovery_rows::opened;
use super::super::locking_rows::{StateId, lock_new, locku};
use super::super::{
    CSID2, CSID4, CSID5, CSID8, CSID9, CSID10, Claim, LKPP1A, LKPP1F, LKPP1S, OPEN6, OPEN7, OPEN8,
    PUTFH1A, PUTFH1F, PUTFH1S, RNM1F, RNM1S, RNM2A, RNM2F, RNM2S, RNM3A, RNM3F, RNM3S, RNM21, SEC1,
    SEC2, SEQ9B, SEQ9D, SEQ10B, VF1R, file_handle, open_call,
};
use super::*;

const OP_LOOKUPP: u32 = 16;
const OP_RESTOREFH: u32 = 31;
const OP_SETATTR: u32 = 34;
const OP_FREE_STATEID: u32 = 45;
const OP_GETATTR: u32 = 9;
const OP_VERIFY: u32 = 37;
const OP_SECINFO: u32 = 33;
const OP_SEQUENCE: u32 = 53;
/// createtype4 NF4BLK, NF4CHR, NF4SOCK and NF4FIFO (RFC 8881 §18.4.1).
const NF4BLK: u32 = 3;
const NF4CHR: u32 = 4;
const NF4SOCK: u32 = 6;
const NF4FIFO: u32 = 7;
/// `specdata4` of the device nodes pynfs creates.
const DEVICE_NUMBERS: [u32; 2] = [1, 2];
/// createmode4 EXCLUSIVE4_1 and openflag4 OPEN4_CREATE (RFC 8881 §18.16.1).
const EXCLUSIVE4_1: u32 = 3;
const WRITE_LT: u32 = 2;
/// The whole file: offset 0, length NFS4_UINT64_MAX (§18.10.1).
const WHOLE_FILE: (u64, u64) = (0, u64::MAX);
/// The size attribute (bit 4 of word 0) set to eight bytes (§5.8.1.2).
const SIZE_BITMAP: u32 = 1 << 4;
const NEW_SIZE: u64 = 8;
/// `testOPENClaimFH` writes at this offset and reads everything back.
const CLAIM_FH_OFFSET: u64 = 5;
const READ_ALL: u32 = 1000;
const LOCK_OWNER: &[u8] = b"lock1";
const VERIFIER_A: [u8; 8] = *b"verifier";
const VERIFIER_B: [u8; 8] = *b"Justtest";
/// Mandatory attributes but rdattr_error (RFC 8881 §5.8.1: supported_attrs to unique_handles and
/// lease_time, bits 0 to 10, and filehandle, bit 19), the set pynfs `testMandFile` verifies.
const MANDATORY_WITHOUT_RDATTR_ERROR: u32 = 0x0008_07ff;
/// OPEN4_SHARE_ACCESS_BOTH with OPEN4_SHARE_ACCESS_WANT_NO_DELEG (§18.16.1).
const BOTH_NO_DELEG: u32 = SHARE_BOTH | 0x0400;
const OPEN_SEQID_UNUSED: u32 = 0;

struct Node {
    kind: u32,
    name: &'static str,
}

fn create_node(node: &Node) -> Result<Call> {
    let mut call = ops(&[OP_CREATE, node.kind]);
    if node.kind == NF4BLK || node.kind == NF4CHR {
        call.words(&DEVICE_NUMBERS);
    }
    call.opaque(node.name.as_bytes())?;
    call.words(&[2, 0, MODE_WORD, 4, MODE_FILE]);
    Ok(call)
}

/// OPEN with EXCLUSIVE4_1, `verifier` and mode 0600 (RFC 8881 §18.16.3).
fn open_exclusive(client: u64, name: &str, verifier: [u8; 8]) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, OPEN_SEQID_UNUSED, SHARE_BOTH, 0]);
    call.quad(client);
    call.opaque(OWNER)?;
    call.words(&[OPEN4_CREATE, EXCLUSIVE4_1]);
    call.0.extend_from_slice(&verifier);
    call.words(&[2, 0, MODE_WORD, 4, MODE_FILE, 0]);
    call.opaque(name.as_bytes())?;
    Ok(call)
}

fn set_size(stateid: &StateId, size: u64) -> Call {
    let mut call = ops(&[OP_SETATTR]);
    call.0.extend_from_slice(stateid);
    call.words(&[1, SIZE_BITMAP, 8]);
    call.quad(size);
    call
}

fn free_stateid(stateid: &StateId) -> Call {
    let mut call = ops(&[OP_FREE_STATEID]);
    call.0.extend_from_slice(stateid);
    call
}

/// The stateid with its seqid word zero: the same state in any generation (RFC 8881 §8.2.2).
fn seqid_zero(stateid: &StateId) -> StateId {
    let mut out = *stateid;
    out[..4].fill(0);
    out
}

/// The steps one object gets: PUTFH then GETFH, LOOKUPP, RENAME with it saved, RENAME with it current.
type ObjectSteps<'a> = [(&'static str, Rows<'a>); 4];

impl Tree<'_, '_> {
    /// CREATE of a special node, then LOOKUP and GETFH for its handle.
    fn make_node(&mut self, steps: (&'static str, &'static str), node: &Node) -> Result<Vec<u8>> {
        let body = then(self.in_scratch()?, &create_node(node)?);
        self.go(steps.0, &[], (&body, 2))?;
        self.handle_of(steps.1, &[], node.name)
    }

    /// OPEN with creation of `name`: the stateid and handle, the file left open.
    fn open_keep(
        &mut self,
        step: &'static str,
        rows: Rows<'_>,
        name: &str,
    ) -> Result<(StateId, Vec<u8>)> {
        let body = then(
            then(self.in_scratch()?, &open_create(self.client, name)?),
            &getfh(),
        );
        let sent = self.go(step, rows, (&body, 3))?;
        open_result(&sent.reply)
    }

    fn close_open(
        &mut self,
        step: &'static str,
        rows: Rows<'_>,
        (stateid, handle): (&StateId, &[u8]),
    ) -> Result<()> {
        let body = then(putfh(handle)?, &close(stateid));
        self.go(step, rows, (&body, 2)).map(|_| ())
    }

    /// Close the open `sent` made of `name` (an OPEN after PUTFH): look the handle up, then CLOSE.
    fn close_by_name(
        &mut self,
        (lookup_step, close_step): (&'static str, &'static str),
        sent: &Sent,
        name: &str,
    ) -> Result<()> {
        let stateid = opened(&sent.reply)?;
        let handle = self.handle_of(lookup_step, &[], name)?;
        self.close_open(close_step, &[], (&stateid, &handle))
    }

    /// PUTFH of `handle` and GETFH, LOOKUPP, and the two RENAMEs in which it is the saved or the
    /// current filehandle (RFC 8881 §18.19.3, §18.14.3, §18.26.3, §15.1.2.5).
    fn probe_object(&mut self, handle: &[u8], steps: ObjectSteps<'_>) -> Result<()> {
        let [put, up, saved, current] = steps;
        self.go(put.0, put.1, (&then(putfh(handle)?, &getfh()), 2))?;
        self.go(up.0, up.1, (&then(putfh(handle)?, &ops(&[OP_LOOKUPP])), 2))?;
        let body = then(
            then(
                then(putfh(handle)?, &ops(&[OP_SAVEFH])),
                &self.in_scratch()?,
            ),
            &rename_of(b"a", b"b")?,
        );
        self.go(saved.0, saved.1, (&body, 4))?;
        let body = then(
            then(
                then(self.in_scratch()?, &ops(&[OP_SAVEFH])),
                &putfh(handle)?,
            ),
            &rename_of(b"a", b"b")?,
        );
        self.go(current.0, current.1, (&body, 4)).map(|_| ())
    }
}

/// FIFO, socket and the symlink `lnk` as PUTFH, LOOKUPP and RENAME objects; each node is then renamed;
/// device nodes are attempted without a row.
pub(super) fn special_nodes(t: &mut Tree<'_, '_>) -> Result<()> {
    let fifo = t.make_node(
        ("r4-mkfifo", "r4-lookup-fifo"),
        &Node {
            kind: NF4FIFO,
            name: "p1",
        },
    )?;
    let socket = t.make_node(
        ("r4-mksock", "r4-lookup-sock"),
        &Node {
            kind: NF4SOCK,
            name: "k1",
        },
    )?;
    let link = t.handle_of("r4-lookup-lnk", &[], "lnk2")?;
    t.probe_object(
        &fifo,
        [
            ("r4-putfh-fifo", &[PUTFH1F]),
            ("r4-lookupp-fifo", &[LKPP1F]),
            ("r4-rename-saved-fifo", &[RNM2F]),
            ("r4-rename-current-fifo", &[RNM3F]),
        ],
    )?;
    t.probe_object(
        &socket,
        [
            ("r4-putfh-sock", &[PUTFH1S]),
            ("r4-lookupp-sock", &[LKPP1S]),
            ("r4-rename-saved-sock", &[RNM2S]),
            ("r4-rename-current-sock", &[RNM3S]),
        ],
    )?;
    t.probe_object(
        &link,
        [
            ("r4-putfh-lnk", &[PUTFH1A]),
            ("r4-lookupp-lnk", &[LKPP1A]),
            ("r4-rename-saved-lnk", &[RNM2A]),
            ("r4-rename-current-lnk", &[RNM3A]),
        ],
    )?;
    t.rename("r4-rename-valid-fifo", &[RNM1F], (b"p1", b"p1n"))?;
    t.rename("r4-rename-valid-sock", &[RNM1S], (b"k1", b"k1n"))?;
    for (step, kind, name) in [("r4-mkblk", NF4BLK, "b1"), ("r4-mkchr", NF4CHR, "c1")] {
        let body = then(t.in_scratch()?, &create_node(&Node { kind, name })?);
        t.go(step, &[], (&body, 2))?;
    }
    Ok(())
}

/// OPEN6, OPEN7 and OPEN8: exclusive create, CLAIM_FH and CLOSE with a zero seqid (RFC 8881 §18.16.3,
/// §8.2.2).
pub(super) fn opens(t: &mut Tree<'_, '_>) -> Result<()> {
    let first = then(
        t.in_scratch()?,
        &open_exclusive(t.client, "x1", VERIFIER_A)?,
    );
    let sent = t.go("r4-open-exclusive", &[OPEN6], (&first, 2))?;
    t.close_by_name(("r4-lookup-x1", "r4-close-x1"), &sent, "x1")?;
    let other = then(
        t.in_scratch()?,
        &open_exclusive(t.client, "x1", VERIFIER_B)?,
    );
    t.go("r4-open-exclusive-other", &[OPEN6], (&other, 2))?;

    let handle = t.make_file(("r4-open-o7", "r4-close-o7"), &[], "o7")?;
    let claim = then(
        putfh(&handle)?,
        &open_call(t.client, BOTH_NO_DELEG, OWNER, Claim::Fh)?,
    );
    let sent = t.go("r4-open-claim-fh", &[OPEN7], (&claim, 2))?;
    let stateid = seqid_zero(&opened(&sent.reply)?);
    let data = then(
        putfh(&handle)?,
        &write(&stateid, CLAIM_FH_OFFSET, FILE_SYNC4, PAYLOAD)?,
    );
    t.go("r4-claim-fh-write", &[OPEN7], (&data, 2))?;
    let data = then(putfh(&handle)?, &read(&stateid, 0, READ_ALL));
    t.go("r4-claim-fh-read", &[OPEN7], (&data, 2))?;
    t.close_open("r4-claim-fh-close", &[], (&stateid, &handle))?;

    let (open, handle) = t.open_keep("r4-open-o8", &[], "o8")?;
    t.close_open(
        "r4-close-seqid-zero",
        &[OPEN8],
        (&seqid_zero(&open), &handle),
    )
}

/// CSID2 to CSID10: operations that take the current stateid, in the COMPOUND that produced it.
pub(super) fn current_stateid(t: &mut Tree<'_, '_>) -> Result<()> {
    let client = t.client;
    // LOCK then LOCKU, and LOCK, WRITE, LOCKU, CLOSE, each on an open the previous COMPOUND made.
    let (open, handle) = t.open_keep("r4-open-c2", &[], "c2")?;
    let lock = lock_new(
        (WRITE_LT, WHOLE_FILE.0, WHOLE_FILE.1),
        (&open, 0, 0),
        (client, LOCK_OWNER),
    )?;
    let body = then(
        then(putfh(&handle)?, &lock),
        &locku(WRITE_LT, 0, &CURRENT, WHOLE_FILE.0, WHOLE_FILE.1),
    );
    t.go("r4-lock-locku-current", &[CSID2], (&body, 3))?;
    t.close_open("r4-close-c2", &[], (&open, &handle))?;
    let (open, handle) = t.open_keep("r4-open-c4", &[], "c4")?;
    let lock = lock_new(
        (WRITE_LT, WHOLE_FILE.0, WHOLE_FILE.1),
        (&open, 0, 0),
        (client, LOCK_OWNER),
    )?;
    let body = then(
        then(
            then(
                then(putfh(&handle)?, &lock),
                &write(&CURRENT, CLAIM_FH_OFFSET, FILE_SYNC4, PAYLOAD)?,
            ),
            &locku(WRITE_LT, 0, &CURRENT, WHOLE_FILE.0, WHOLE_FILE.1),
        ),
        &close(&open),
    );
    t.go("r4-lock-write-locku-current", &[CSID4], (&body, 5))?;

    // OPEN then LOOKUP: the current stateid is (0, 0) after any operation that sets the filehandle.
    let body = then(
        then(then(t.create("c5")?, &t.in_scratch()?), &lookup("c5")?),
        &close(&CURRENT),
    );
    let sent = t.go("r4-open-lookup-close-current", &[CSID5], (&body, 5))?;
    t.close_by_name(("r4-lookup-c5", "r4-close-c5"), &sent, "c5")?;
    let body = then(
        then(t.create("c8")?, &getfh()),
        &set_size(&CURRENT, NEW_SIZE),
    );
    let sent = t.go("r4-open-setattr-current", &[CSID8], (&body, 4))?;
    t.close_by_name(("r4-lookup-c8", "r4-close-c8"), &sent, "c8")?;
    let body = then(
        then(then(t.create("c9")?, &getfh()), &free_stateid(&CURRENT)),
        &close(&CURRENT),
    );
    let sent = t.go("r4-open-free-close-current", &[CSID9], (&body, 5))?;
    t.close_by_name(("r4-lookup-c9", "r4-close-c9"), &sent, "c9")?;
    let body = then(
        then(
            then(then(t.create("c10")?, &ops(&[OP_SAVEFH])), &t.in_scratch()?),
            &ops(&[OP_RESTOREFH]),
        ),
        &close(&CURRENT),
    );
    t.go("r4-open-savefh-restorefh-close", &[CSID10], (&body, 6))
        .map(|_| ())
}

/// RENAME of a file over another that a client holds open (RFC 8881 §18.26.4), then the CLOSE of the
/// replaced file's open.
pub(super) fn stale_rename(t: &mut Tree<'_, '_>) -> Result<()> {
    let (open, handle) = t.open_keep("r4-open-s1", &[], "s1")?;
    t.make_file(("r4-open-s2", "r4-close-s2"), &[], "s2")?;
    t.rename("r4-rename-over-open", &[RNM21], (b"s2", b"s1"))?;
    t.close_open("r4-close-replaced", &[], (&open, &handle))
}

/// SEQ9b, SEQ9d and SEQ10b: a retransmitted RENAME with `sa_cachethis` set and not (RFC 8881 §2.10.6.1.3).
pub(super) fn replayed_renames(t: &mut Tree<'_, '_>) -> Result<()> {
    t.make_file(("r4-open-q9b", "r4-close-q9b"), &[], "q9b")?;
    let body = t.rename_body(b"q9b", b"q9bn")?;
    let first = t
        .slot
        .call_caching(t.rec, "r4-q9b-first", &[SEQ9B], ((&body, 4), true))?;
    t.rec.resend("r4-q9b-replay", &[SEQ9B], &first.request)?;
    let body = t.rename_body(b"", b"q9dn")?;
    let first = t
        .slot
        .call_caching(t.rec, "r4-q9d-first", &[SEQ9D], ((&body, 4), true))?;
    t.rec.resend("r4-q9d-replay", &[SEQ9D], &first.request)?;
    t.make_file(("r4-open-q10", "r4-close-q10"), &[], "q10")?;
    let body = t.rename_body(b"q10", b"q10n")?;
    let first = t
        .slot
        .call_caching(t.rec, "r4-q10-first", &[SEQ10B], ((&body, 4), false))?;
    t.rec.resend("r4-q10-replay", &[SEQ10B], &first.request)?;
    Ok(())
}

/// SEC1, SEC2, LKPP4 and VF1r on the fixture tree: SECINFO of a name, its consumed filehandle, the
/// parent of an export root and VERIFY of a file's mandatory attributes (RFC 8881 §18.29, §18.14, §18.31).
pub(super) fn fixture_objects(t: &mut Tree<'_, '_>) -> Result<()> {
    let mut secinfo = ops(&[OP_SECINFO]);
    secinfo.opaque(b"data")?;
    let body = then(directory_handle()?, &secinfo);
    t.go("r4-secinfo", &[SEC1], (&body, 4))?;
    t.go("r4-secinfo-getfh", &[SEC2], (&then(body, &getfh()), 5))?;
    // GETATTR of the mandatory attributes, then VERIFY with exactly those bytes.
    let mut getattr = ops(&[OP_GETATTR, 1, MANDATORY_WITHOUT_RDATTR_ERROR]);
    let sent = t.go(
        "r4-getattr-mandatory",
        &[],
        (
            &then(file_handle()?, &{
                let mut g = Call::default();
                g.0.append(&mut getattr.0);
                g
            }),
            5,
        ),
    )?;
    let attributes = mandatory_attributes(&sent.reply)?;
    let body = then(file_handle()?, &attributes);
    t.go("r4-verify-mandatory", &[VF1R], (&body, 5)).map(|_| ())
}

/// The VERIFY operation that repeats the GETATTR of `reply` (SEQUENCE, PUTROOTFH, LOOKUP x3, GETATTR).
fn mandatory_attributes(reply: &[u8]) -> Result<Call> {
    let mut res = compound_results(reply)?;
    res.op(OP_SEQUENCE)?;
    res.take(crate::wire::commit_rows::SEQUENCE_BODY)?;
    res.op(24)?;
    for _ in 0..3 {
        res.op(15)?;
    }
    res.op(OP_GETATTR)?;
    let words = usize::try_from(res.word()?).map_err(|e| e.to_string())?;
    let mask = (0..words).map(|_| res.word()).collect::<Result<Vec<_>>>()?;
    let values = res.opaque(1 << 16)?.to_vec();
    let mut call = ops(&[OP_VERIFY, u32::try_from(words).map_err(|e| e.to_string())?]);
    call.words(&mask);
    call.opaque(&values)?;
    Ok(call)
}

impl Tree<'_, '_> {
    /// PUTFH of the scratch directory, then OPEN with creation of `name`.
    fn create(&self, name: &str) -> Result<Call> {
        Ok(then(self.in_scratch()?, &open_create(self.client, name)?))
    }

    /// SAVEFH of the scratch directory, then RENAME (without the trailing GETFH `rename` adds).
    fn rename_body(&self, old: &[u8], new: &[u8]) -> Result<Call> {
        Ok(then(
            then(
                then(self.in_scratch()?, &ops(&[OP_SAVEFH])),
                &self.in_scratch()?,
            ),
            &rename_of(old, new)?,
        ))
    }
}

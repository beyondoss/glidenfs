//! Audit rows of verify/audit/remainder.md, recorded against Linux nfsd and GlideNFS (RFC 8881 §15.2,
//! §16.2.3, §18.45, §18.47, §12.1). Each step is one COMPOUND. The outcome each row requires lives in
//! verify/evidence/remainder.toml and is decided by verify/duvet/rowev.py from the capture, never here.
use super::commit_rows::lookup;
use super::evidence::{
    OP_PUTROOTFH, Recorder, Rows, Sent, open_session, ops, sequence, setup, then,
};
use super::*;
use std::path::Path;

mod callbacks;
pub(crate) use callbacks::check as check_callbacks;

/// Opcode of the ILLEGAL operation (RFC 8881 §18.52), the one illegal opcode the decoder can name.
const OP_ILLEGAL: u32 = 10_044;
/// An opcode RFC 8881 §16.2.3 reserves ("Operation 2 is not defined").
const OP_RESERVED: u32 = 2;
/// A minor version this server does not implement.
const UNSUPPORTED_MINOR: u32 = 2;
const SECINFO_STYLE_CURRENT_FH: u32 = 0;
const SECINFO_STYLE_PARENT: u32 = 1;
const OP_GETFH: u32 = 10;
/// A value outside `secinfo_style4` (0 and 1 are defined).
const UNDEFINED_SECINFO_STYLE: u32 = 7;
/// 0xff and 0xfe never occur in UTF-8 (RFC 3629 §3).
const NOT_UTF8: &[u8] = &[0xff, 0xfe];
/// An `open_claim_type4` value outside RFC 8881 §18.16.1 (0 to 6 are defined).
const UNDEFINED_CLAIM_TYPE: u32 = 99;
/// A tag one byte over the 1,024 bytes GlideNFS accepts (RFC 8881 §16.2.3 leaves resources to the server).
const OVERSIZE_TAG: usize = 1025;
/// Exactly nine bytes: the row asserts the reply tag equals it (RFC 8881 §16.2.3).
const ECHO_TAG: &[u8] = b"rc09-echo";
const OP_READ: u32 = 25;
/// `SECINFO_NO_NAME` opcode (RFC 8881 §18.45).
const OP_SECINFO_NO_NAME: u32 = 52;
/// A slot per step that leaves the session's slot 0 sequence alone: a peer that does not consume a slot's
/// sequence ID for a decode failure cannot desynchronise a later step.
const SLOT_ARGS_CUT: u32 = 1;
const SLOT_TRAILING: u32 = 2;
const OP_GETATTR: u32 = 9;
const OP_OPEN: u32 = 18;
const OP_RECLAIM_COMPLETE: u32 = 58;
/// `OPEN4_SHARE_ACCESS_READ` and `OPEN4_SHARE_ACCESS_WANT_READ_DELEG` (RFC 8881 §18.16.1).
const SHARE_ACCESS_READ: u32 = 1;
const WANT_READ_DELEG: u32 = 0x100;
/// `open_claim_type4` CLAIM_DELEGATE_PREV and CLAIM_DELEG_PREV_FH (§18.16.1).
const CLAIM_DELEGATE_PREV: u32 = 3;
const CLAIM_DELEG_PREV_FH: u32 = 6;
/// Attributes supported_attrs (0) and named_attr (7), as one bitmap word (§5.8.1.1, §5.8.1.8).
const SUPPORTED_AND_NAMED: u32 = 1 | 1 << 7;
/// Opcodes no minor version defines (§16.2.3): zero, one and the first value above RECLAIM_COMPLETE, and one
/// far above every defined operation. Operation 2 is reserved and has its own step.
const UNDEFINED_OPCODES: [(&str, u32); 4] = [
    ("illegal-op-0", 0),
    ("illegal-op-1", 1),
    ("illegal-op-59", 59),
    ("illegal-op-1000", 1000),
];
/// The ILLEGAL step whose row (IL06) allows the replier either answer.
const PRE_PARSE_STEP: &str = "illegal-op-59";
/// The fixture directory and file the in-session steps walk to (`v000/d000/data`).
const FIXTURE_PATH: [&str; 2] = ["v000", "d000"];
const FIXTURE_FILE: &str = "data";

const CB01: (&str, &[u64]) = ("CB01", &[1_456_370]);
const CB03: (&str, &[u64]) = ("CB03", &[1_460_735]);
const CB09: (&str, &[u64]) = ("CB09", &[1_496_100]);
const CB17: (&str, &[u64]) = ("CB17", &[1_496_701]);
const CB21: (&str, &[u64]) = ("CB21", &[1_493_136]);
const RC02: (&str, &[u64]) = ("RC02", &[1_069_319]);
const RC03: (&str, &[u64]) = ("RC03", &[1_081_913]);
const RC07: (&str, &[u64]) = ("RC07", &[1_083_114]);
const RC08: (&str, &[u64]) = ("RC08", &[1_082_588]);
const IL02: (&str, &[u64]) = ("IL02", &[924_619]);
const IL06: (&str, &[u64]) = ("IL06", &[924_776]);
const OA02: (&str, &[u64]) = ("OA02", &[280_329]);
const PN05: (&str, &[u64]) = ("PN05", &[278_225]);
const MS01: (&str, &[u64]) = ("MS01", &[278_225]);
const DG02: (&str, &[u64]) = ("DG02", &[1_194_362]);
const PN03: (&str, &[u64]) = ("PN03", &[827_264]);
const RC10: (&str, &[u64]) = ("RC10", &[1_091_678]);
const RC04: (&str, &[u64]) = ("RC04", &[1_083_015]);
const IL01: (&str, &[u64]) = ("IL01", &[1_455_172]);
const IL03: (&str, &[u64]) = ("IL03", &[1_083_325]);
const IL04: (&str, &[u64]) = ("IL04", &[918_792]);
const SN02: (&str, &[u64]) = ("SN02", &[1_418_267]);
const SN01: (&str, &[u64]) = ("SN01", &[1_417_234]);
const SN04: (&str, &[u64]) = ("SN04", &[1_418_389]);
const SN06: (&str, &[u64]) = ("SN06", &[912_632]);
const OA01: (&str, &[u64]) = ("OA01", &[918_792]);
const SS01: (&str, &[u64]) = ("SS01", &[1_433_641]);
const SS02: (&str, &[u64]) = ("SS02", &[1_433_716]);
const DG04: (&str, &[u64]) = ("DG04", &[918_792]);
const DG06: (&str, &[u64]) = ("DG06", &[918_792]);
const DG08: (&str, &[u64]) = ("DG08", &[918_792]);
const DG10: (&str, &[u64]) = ("DG10", &[918_792]);
const DG15: (&str, &[u64]) = ("DG15", &[912_632]);
const PN06: (&str, &[u64]) = ("PN06", &[805_146]);
const PN07: (&str, &[u64]) = ("PN07", &[805_146]);
const PN08: (&str, &[u64]) = ("PN08", &[805_146]);
const PN09: (&str, &[u64]) = ("PN09", &[805_146]);
const PN10: (&str, &[u64]) = ("PN10", &[805_146]);
const RC05: (&str, &[u64]) = ("RC05", &[1_082_079]);
const RC06: (&str, &[u64]) = ("RC06", &[1_080_660]);
const RC09: (&str, &[u64]) = ("RC09", &[1_083_831]);
const RC12: (&str, &[u64]) = ("RC12", &[1_081_163, 912_632]);
const RC13: (&str, &[u64]) = ("RC13", &[1_081_163, 912_632]);
const RC14: (&str, &[u64]) = ("RC14", &[1_080_660]);
const RC15: (&str, &[u64]) = ("RC15", &[1_080_824, 1_081_163]);
const RC18: (&str, &[u64]) = ("RC18", &[1_090_288]);
const SN03: (&str, &[u64]) = ("SN03", &[1_417_368]);
const SN05: (&str, &[u64]) = ("SN05", &[922_312]);
const SN08: (&str, &[u64]) = ("SN08", &[922_006]);
const DG03: (&str, &[u64]) = ("DG03", &[1_136_230]);
const PN02: (&str, &[u64]) = ("PN02", &[862_025]);
const RS03: (&str, &[u64]) = ("RS03", &[1_333_918, 1_334_626]);
const RS04: (&str, &[u64]) = ("RS04", &[1_335_795]);
const RS05: (&str, &[u64]) = ("RS05", &[1_336_459, 1_336_649]);

/// One session slot and its next sequence ID; every in-session step advances it.
struct Slot {
    session: Id,
    slot: u32,
    next: u32,
}

impl Slot {
    /// `SEQUENCE` followed by `body`, `body_ops` operations long; returns what was sent and received.
    fn call(
        &mut self,
        rec: &mut Recorder<'_>,
        name: &'static str,
        rows: Rows<'_>,
        (body, body_ops): (&Call, u32),
    ) -> Result<Sent> {
        let call = then(sequence(&self.session, self.next, self.slot, false), body);
        self.next += 1;
        rec.call(name, rows, 1 + body_ops, &call)
    }

    fn step(
        &mut self,
        rec: &mut Recorder<'_>,
        name: &'static str,
        rows: Rows<'_>,
        body: (&Call, u32),
    ) -> Result<()> {
        self.call(rec, name, rows, body).map(|_| ())
    }

    /// Like `step`, in a COMPOUND carrying `tag`.
    fn tagged(
        &mut self,
        rec: &mut Recorder<'_>,
        (name, rows, tag): (&'static str, Rows<'_>, &[u8]),
        (body, body_ops): (&Call, u32),
    ) -> Result<()> {
        let call = then(sequence(&self.session, self.next, self.slot, false), body);
        self.next += 1;
        rec.call_header(name, rows, (1, tag, 1 + body_ops), &call)
            .map(|_| ())
    }
}

fn stateid_zero() -> [u8; 16] {
    [0; 16]
}

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), "remainder", peer, build);
    // RFC 8881 §16.1: NULL, procedure 0, takes and returns nothing. AUTH_NONE credential and verifier.
    let mut null = Call::default();
    null.words(&[0, 0, 2, 100_003, 4, 0, 0, 0, 0, 0]);
    rec.raw("null", &[RC02], null.0)?;
    // RFC 8881 §16.2.3: a minor version the server does not support is answered before anything else.
    rec.call_header(
        "minor-mismatch",
        &[RC03],
        (UNSUPPORTED_MINOR, b"", 1),
        &ops(&[OP_PUTROOTFH]),
    )?;
    rec.call_header("minor0-op2", &[RC08], (0, b"", 1), &ops(&[OP_RESERVED]))?;
    rec.call_header(
        "minor-mismatch-op2",
        &[RC04, RC08],
        (UNSUPPORTED_MINOR, b"", 1),
        &ops(&[OP_RESERVED]),
    )?;
    // RFC 8881 §16.2.3 Table 15: a tag that is not UTF-8 is answered INVAL.
    rec.call_header(
        "tag-not-utf8",
        &[RC10],
        (1, NOT_UTF8, 1),
        &ops(&[OP_PUTROOTFH]),
    )?;
    // RFC 8881 §16.2.3: an empty argarray executes nothing (RC14); a tag beyond what the server accepts
    // is refused as an RPC XDR decode error (RC15).
    rec.call_header("empty-compound", &[RC14], (1, b"", 0), &ops(&[]))?;
    rec.call_header(
        "tag-too-long",
        &[RC15],
        (1, &[b't'; OVERSIZE_TAG], 1),
        &ops(&[OP_PUTROOTFH]),
    )?;
    // ILLEGAL as the first operation: the opcode is decoded before the session rules apply.
    rec.call("illegal-no-session", &[IL03], 1, &ops(&[OP_ILLEGAL]))?;
    // SET_SSV without a SEQUENCE in front of it.
    let mut ssv = ops(&[54]);
    ssv.opaque(&[0; 8])?;
    ssv.opaque(&[0; 8])?;
    rec.call("set-ssv-no-sequence", &[SS01], 1, &ssv)?;

    let (client, first) = setup(&mut rec, nonce, &[PN03, PN02])?;
    let session = open_session(&mut rec, client, first, &[RS03, RS04, RS05])?;
    let mut slot = Slot {
        session,
        slot: 0,
        next: 1,
    };

    slot.step(
        &mut rec,
        "illegal-in-session",
        &[IL01],
        (&ops(&[OP_ILLEGAL]), 1),
    )?;
    // Operations of NFSv4.0 that RFC 8881 §8.8 and §15.2 forbid in minor version 1.
    let mut renew = ops(&[30]);
    renew.quad(client);
    slot.step(&mut rec, "mni-renew", &[IL04], (&renew, 1))?;
    let setclientid = ops(&[35, 0, 0, 4, 0x7465_7374, 0, 0, 0, 0]);
    slot.step(&mut rec, "mni-setclientid", &[IL04], (&setclientid, 1))?;
    slot.step(
        &mut rec,
        "mni-setclientid-confirm",
        &[IL04],
        (&ops(&[36, 0, 0, 0, 0]), 1),
    )?;
    slot.step(
        &mut rec,
        "mni-release-lockowner",
        &[IL04],
        (&ops(&[39, 0, 0, 4, 0x7465_7374]), 1),
    )?;

    // RFC 8881 §16.2.3: the reply tag repeats the request tag (RC09), the COMPOUND status is the last
    // result's (RC05) and nothing runs after the first failure (RC06).
    slot.tagged(&mut rec, ("tag-echo", &[RC09], ECHO_TAG), (&root(), 1))?;
    let absent = then(walk(&["rc06-absent"])?, &ops(&[OP_GETFH]));
    slot.step(&mut rec, "stop-after-failure", &[RC05, RC06], (&absent, 3))?;
    let present = then(root(), &ops(&[OP_GETFH]));
    slot.step(&mut rec, "compound-all-ok", &[RC05, RC06], (&present, 2))?;

    // SECINFO_NO_NAME (§18.45.3) and OPENATTR (§18.17.3).
    let secinfo = |style| then(root(), &ops(&[OP_SECINFO_NO_NAME, style]));
    slot.step(
        &mut rec,
        "secinfo-parent-of-root",
        &[SN02],
        (&secinfo(SECINFO_STYLE_PARENT), 2),
    )?;
    // RFC 8881 §18.45.3: on success the current filehandle is consumed.
    let consumed = then(secinfo(SECINFO_STYLE_CURRENT_FH), &ops(&[OP_GETFH]));
    slot.step(
        &mut rec,
        "secinfo-consumes-fh",
        &[SN01, SN04],
        (&consumed, 3),
    )?;
    // PARENT of the export root `v000` is the pseudo-root (SN03); of a regular file it is NOTDIR (SN05);
    // with no current filehandle it is NOFILEHANDLE (SN08).
    let parent = ops(&[OP_SECINFO_NO_NAME, SECINFO_STYLE_PARENT]);
    slot.step(
        &mut rec,
        "secinfo-parent-of-export-root",
        &[SN03],
        (&then(walk(&["v000"])?, &parent), 3),
    )?;
    let file = ["v000", "d000", "data"];
    slot.step(
        &mut rec,
        "secinfo-parent-of-file",
        &[SN05],
        (&then(walk(&file)?, &parent), 5),
    )?;
    slot.step(
        &mut rec,
        "secinfo-no-filehandle",
        &[SN08],
        (&ops(&[OP_SECINFO_NO_NAME, SECINFO_STYLE_CURRENT_FH]), 1),
    )?;
    // RFC 8881 §16.2.3.1.2 Figure 6: READ with stateid (1, 0) after an operation that returned no stateid.
    let mut read = then(walk(&file)?, &ops(&[OP_READ, 1, 0, 0, 0]));
    read.words(&[0, 0, 1024]);
    slot.step(&mut rec, "read-current-stateid-unset", &[RC18], (&read, 5))?;
    slot.step(
        &mut rec,
        "secinfo-bad-style",
        &[SN06],
        (&secinfo(UNDEFINED_SECINFO_STYLE), 2),
    )?;
    slot.step(
        &mut rec,
        "openattr",
        &[OA01],
        (&then(root(), &ops(&[19, 0])), 2),
    )?;
    // SET_SSV on a client ID that did not ask for SP4_SSV.
    slot.step(&mut rec, "set-ssv-sp4-none", &[SS02], (&ssv, 1))?;

    // Optional delegation operations (§15.2: NOTSUPP; §18.5, §18.6, §18.39, §18.49).
    slot.step(&mut rec, "delegpurge", &[DG04, DG03], (&ops(&[7, 0, 0]), 1))?;
    let mut delegreturn = then(root(), &ops(&[8]));
    delegreturn.0.extend_from_slice(&stateid_zero());
    slot.step(&mut rec, "delegreturn", &[DG06], (&delegreturn, 2))?;
    slot.step(
        &mut rec,
        "get-dir-delegation",
        &[DG08],
        (&then(root(), &ops(&[46, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])), 2),
    )?;
    slot.step(
        &mut rec,
        "want-delegation",
        &[DG10],
        (&ops(&[56, 0x100, 4]), 1),
    )?;
    // OPEN with a claim type outside the XDR enum.
    let mut open = ops(&[18, 0, 1, 0]);
    open.quad(client);
    open.opaque(b"remainder")?;
    open.words(&[0, UNDEFINED_CLAIM_TYPE]);
    slot.step(
        &mut rec,
        "open-undefined-claim",
        &[DG15],
        (&then(root(), &open), 2),
    )?;

    // pNFS operations on a server that answered NON_PNFS (§12.1); each is followed by PUTROOTFH to show
    // the COMPOUND stops at the refusal.
    let pnfs = |body: Call| then(then(root(), &body), &root());
    slot.step(
        &mut rec,
        "getdeviceinfo",
        &[PN06],
        (&pnfs(ops(&[47, 0, 0, 0, 0, 1, 4096, 0])), 3),
    )?;
    slot.step(
        &mut rec,
        "getdevicelist",
        &[PN07],
        (&pnfs(ops(&[48, 1, 1, 0, 0, 0, 0])), 3),
    )?;
    let mut commit = ops(&[49, 0, 0, 0, 4096, 0]);
    commit.0.extend_from_slice(&stateid_zero());
    commit.words(&[0, 0, 1, 0]);
    slot.step(&mut rec, "layoutcommit", &[PN08], (&pnfs(commit), 3))?;
    let mut get = ops(&[50, 0, 1, 1, 0, 0, 0, 4096, 0, 4096]);
    get.0.extend_from_slice(&stateid_zero());
    get.words(&[4096]);
    slot.step(&mut rec, "layoutget", &[PN09], (&pnfs(get), 3))?;
    slot.step(
        &mut rec,
        "layoutreturn",
        &[PN10],
        (&pnfs(ops(&[51, 0, 1, 3, 3])), 3),
    )?;

    // Operation codes below ACCESS and above the last operation are answered OP_ILLEGAL (§16.2.3, §15.1.3.4).
    for (name, opcode) in UNDEFINED_OPCODES {
        let pre_parse: Rows<'_> = if name == PRE_PARSE_STEP {
            &[RC07, IL02, IL06]
        } else {
            &[RC07, IL02]
        };
        slot.step(&mut rec, name, pre_parse, (&ops(&[opcode]), 1))?;
    }
    slot.step(
        &mut rec,
        "illegal-op-2",
        &[RC08, IL02],
        (&ops(&[OP_RESERVED]), 1),
    )?;

    // Attributes of the root: supported_attrs and named_attr (§5.8.1.1, §5.8.1.8).
    let attributes = then(root(), &ops(&[OP_GETATTR, 1, SUPPORTED_AND_NAMED]));
    slot.step(
        &mut rec,
        "getattr-supported",
        &[OA02, PN05, MS01],
        (&attributes, 2),
    )?;

    // Delegation requests and claims (§18.16.1, §18.5.3).
    slot.step(
        &mut rec,
        "reclaim-complete",
        &[],
        (&ops(&[OP_RECLAIM_COMPLETE, 0]), 1),
    )?;
    let owner = |tag: &str| format!("remainder-{tag}");
    let want = then(
        directory_handle()?,
        &open_call(
            client,
            SHARE_ACCESS_READ | WANT_READ_DELEG,
            owner("want").as_bytes(),
            Claim::Null(FIXTURE_FILE),
        )?,
    );
    slot.step(&mut rec, "open-want-delegation", &[DG02], (&want, 4))?;
    let previous = then(
        directory_handle()?,
        &open_call(
            client,
            SHARE_ACCESS_READ,
            owner("prev").as_bytes(),
            Claim::DelegatePrev(FIXTURE_FILE),
        )?,
    );
    slot.step(
        &mut rec,
        "open-claim-delegate-prev",
        &[DG03],
        (&previous, 4),
    )?;
    let previous_fh = then(
        file_handle()?,
        &open_call(
            client,
            SHARE_ACCESS_READ,
            owner("prev-fh").as_bytes(),
            Claim::DelegPrevFh,
        )?,
    );
    slot.step(
        &mut rec,
        "open-claim-deleg-prev-fh",
        &[DG03],
        (&previous_fh, 5),
    )?;
    // Decode failures last: each uses its own slot, so a peer that answers without consuming a sequence ID
    // cannot disturb the steps above. RFC 8881 §15.1.1.1: an operation whose arguments end early answers
    // BADXDR (RC12); bytes after the last operation are that operation's arguments not matching (RC13).
    let mut cut = Slot {
        session,
        slot: SLOT_ARGS_CUT,
        next: 1,
    };
    let mut short = then(root(), &ops(&[OP_READ]));
    short.words(&[1, 0, 0, 0]);
    cut.step(&mut rec, "args-cut-short", &[RC12], (&short, 2))?;
    let mut trailing = Slot {
        session,
        slot: SLOT_TRAILING,
        next: 1,
    };
    let extra = ops(&[OP_PUTROOTFH, OP_GETFH, 0]);
    trailing.step(&mut rec, "trailing-bytes", &[RC13], (&extra, 2))?;
    rec.finish(dir)
}

/// PUTROOTFH then one LOOKUP per name: the fixture's `v000` is an export root, `v000/d000/data` a regular file.
fn walk(names: &[&str]) -> Result<Call> {
    names.iter().try_fold(root(), |path, name| -> Result<Call> {
        Ok(then(path, &lookup(name)?))
    })
}

/// OPEN of `file` by `owner` without create (RFC 8881 §18.16.1).
enum Claim<'a> {
    Null(&'a str),
    DelegatePrev(&'a str),
    DelegPrevFh,
}

fn open_call(client: u64, access: u32, owner: &[u8], claim: Claim<'_>) -> Result<Call> {
    let mut call = ops(&[OP_OPEN, 0, access, 0]);
    call.quad(client);
    call.opaque(owner)?;
    call.words(&[0]); // OPEN4_NOCREATE
    match claim {
        Claim::Null(file) => {
            call.words(&[0]);
            call.opaque(file.as_bytes())?;
        }
        Claim::DelegatePrev(file) => {
            call.words(&[CLAIM_DELEGATE_PREV]);
            call.opaque(file.as_bytes())?;
        }
        Claim::DelegPrevFh => call.words(&[CLAIM_DELEG_PREV_FH]),
    }
    Ok(call)
}

/// PUTROOTFH and LOOKUP down to the fixture directory: the current filehandle is `v000/d000`.
fn directory_handle() -> Result<Call> {
    let mut call = root();
    for name in FIXTURE_PATH {
        call = then(call, &lookup(name)?);
    }
    Ok(call)
}

/// The same walk, one LOOKUP further: the current filehandle is the fixture file.
fn file_handle() -> Result<Call> {
    Ok(then(directory_handle()?, &lookup(FIXTURE_FILE)?))
}

/// PUTROOTFH: the current filehandle the in-session steps start from.
fn root() -> Call {
    ops(&[OP_PUTROOTFH])
}

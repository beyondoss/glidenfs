//! Audit rows of verify/audit/remainder.md, recorded against Linux nfsd and GlideNFS (RFC 8881 §15.2,
//! §16.2.3, §18.45, §18.47, §12.1). Each step is one COMPOUND. The outcome each row requires lives in
//! verify/evidence/remainder.toml and is decided by verify/duvet/rowev.py from the capture, never here.
use super::evidence::{OP_PUTROOTFH, Recorder, Rows, open_session, ops, sequence, setup, then};
use super::*;
use std::path::Path;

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

const RC03: (&str, &[u64]) = ("RC03", &[1_081_913]);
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

/// One session slot 0 and the next sequence ID; every in-session step advances it.
struct Slot {
    session: Id,
    next: u32,
}

impl Slot {
    /// `SEQUENCE` followed by `body`, `body_ops` operations long.
    fn step(
        &mut self,
        rec: &mut Recorder<'_>,
        name: &'static str,
        rows: Rows<'_>,
        (body, body_ops): (&Call, u32),
    ) -> Result<()> {
        let call = then(sequence(&self.session, self.next, 0, false), body);
        self.next += 1;
        rec.call(name, rows, 1 + body_ops, &call).map(|_| ())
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
    // RFC 8881 §16.2.3: a minor version the server does not support is answered before anything else.
    rec.call_header(
        "minor-mismatch",
        &[RC03],
        (UNSUPPORTED_MINOR, b"", 1),
        &ops(&[OP_PUTROOTFH]),
    )?;
    rec.call_header(
        "minor-mismatch-op2",
        &[RC04],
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
    // ILLEGAL as the first operation: the opcode is decoded before the session rules apply.
    rec.call("illegal-no-session", &[IL03], 1, &ops(&[OP_ILLEGAL]))?;
    // SET_SSV without a SEQUENCE in front of it.
    let mut ssv = ops(&[54]);
    ssv.opaque(&[0; 8])?;
    ssv.opaque(&[0; 8])?;
    rec.call("set-ssv-no-sequence", &[SS01], 1, &ssv)?;

    let (client, first) = setup(&mut rec, nonce, &[PN03])?;
    let session = open_session(&mut rec, client, first, &[])?;
    let mut slot = Slot { session, next: 1 };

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

    // SECINFO_NO_NAME (§18.45.3) and OPENATTR (§18.17.3).
    let secinfo = |style| then(root(), &ops(&[52, style]));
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
    slot.step(&mut rec, "delegpurge", &[DG04], (&ops(&[7, 0, 0]), 1))?;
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
    rec.finish(dir)
}

/// PUTROOTFH: the current filehandle the in-session steps start from.
fn root() -> Call {
    ops(&[OP_PUTROOTFH])
}

//! Namespace rows round 4 (RFC 8881 §16.2.3.1, §18.1, §18.9, §18.26, §18.30, §18.31, §5.8): the current and saved
//! stateid across SAVEFH and RESTOREFH, filehandles that do not leak between COMPOUNDs, attribute values and
//! bitmaps, SETATTR of owner, times and set-id bits, ACCESS bit rules, LINK and RENAME refusals. Everything is
//! created in a directory this case makes inside the export and removes again.
use super::scratch::{close, make_file, open_create};
use super::*;
use crate::wire::locking_rows::open_result;

const OP_PUTFH: u32 = 22;
const OP_READ: u32 = 25;
const OP_SECINFO: u32 = 33;
const MX: &str = "mx";
/// The special stateid that names the current stateid: seqid 1, other zero (RFC 8881 §16.2.3.1.2, Figure 4).
const CURRENT_STATEID: [u8; 16] = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// Attribute numbers (RFC 8881 §5.8) in the bitmap word that holds them.
const ATTR_CHANGE: u32 = 1 << 3;
const ATTR_UNIQUE_HANDLES: u32 = 1 << 9;
const ATTR_CANSETTIME: u32 = 1 << 15;
const ATTR_SIZE: u32 = 1 << 4;
const ATTR_OWNER_WORD1: u32 = 1 << (36 - 32);
const ATTR_MOUNTED_ON_FILEID_WORD1: u32 = 1 << (55 - 32);
/// Every attribute `wirecap.ATTRS` decodes that a client can read: 0-23 and 25-31, then 32-47, 49-53 and 55.
const KNOWN_WORD0: u32 = 0xfeff_ffff;
const KNOWN_WORD1: u32 = 0x00be_ffff;
/// Set-only attributes (RFC 8881 §5.5): a GETATTR that asks for one is INVAL.
const SET_ONLY: [u32; 6] = [48, 54, 63, 70, 72, 74];
/// A bit beyond every attribute NFSv4.1 defines (word 6, bit 0 = attribute 192).
const BEYOND_WORDS: [u32; 7] = [0, 0, 0, 0, 0, 0, 1];
const SUID_MODE: u32 = 0o4755;
const MODE_OWNER_ONLY: u32 = 0o600;
const MODE_NONE: u32 = 0;
/// ACCESS4_READ, ACCESS4_EXECUTE and ACCESS4_DELETE (RFC 8881 §18.1.1).
const ACCESS_READ_EXECUTE: u32 = 0x21;
const ACCESS_DELETE: u32 = 0x10;
/// Bit 6 and bit 31 of an access mask: ACCESS4_* defines only bits 0 to 5 (RFC 8881 §18.1.1).
const ACCESS_UNDEFINED: u32 = 0x40;
const ACCESS_HIGH_BIT: u32 = 0x8000_0000;
/// A name no account has, to be set as an owner (RFC 8881 §5.9).
const UNMAPPABLE_OWNER: &[u8] = b"no-such-user@invalid.example";
const OTHER_OWNER: &[u8] = b"4242";

/// The handles and requests the main walk made, which these rows reuse.
pub(super) struct Known<'a> {
    pub client: u64,
    pub root_fh: &'a [u8],
    pub root: &'a Call,
    pub in_export: &'a Call,
    pub in_dir: &'a Call,
    pub in_file: &'a Call,
    pub in_link: &'a Call,
}

/// READ of 16 bytes at offset 0 with the current-stateid special value.
fn read_current() -> Call {
    let mut call = ops(&[OP_READ]);
    call.0.extend_from_slice(&CURRENT_STATEID);
    call.quad(0);
    call.words(&[16]);
    call
}

/// An fattr4 whose attribute values are already encoded.
fn fattr_bytes(mask: &[u32], values: &[u8]) -> Result<Call> {
    let mut call = ops(&[u32::try_from(mask.len()).map_err(|e| e.to_string())?]);
    call.words(mask);
    call.words(&[u32::try_from(values.len()).map_err(|e| e.to_string())?]);
    call.0.extend_from_slice(values);
    Ok(call)
}

/// SETATTR with the anonymous stateid of one string-valued attribute word.
fn setattr_owner(owner: &[u8]) -> Result<Call> {
    let mut values = Call::default();
    values.opaque(owner)?;
    let mut call = ops(&[OP_SETATTR]);
    call.0.extend_from_slice(&[0; 16]);
    Ok(then(call, &fattr_bytes(&[0, ATTR_OWNER_WORD1], &values.0)?))
}

fn verify_owner(op: u32, owner: &[u8]) -> Result<Call> {
    let mut values = Call::default();
    values.opaque(owner)?;
    Ok(then(
        ops(&[op]),
        &fattr_bytes(&[0, ATTR_OWNER_WORD1], &values.0)?,
    ))
}

/// The attribute bitmap and the opaque value block of the GETATTR result after SEQUENCE, PUTFH and `middle`.
fn attr_block(sent: &Sent, middle: &[u32]) -> Result<Vec<u8>> {
    let mut res = crate::wire::evidence::compound_results(&sent.reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    res.op(OP_PUTFH)?;
    for op in middle {
        res.op(*op)?;
    }
    res.op(OP_GETATTR)?;
    let words = usize::try_from(res.word()?).map_err(|e| e.to_string())?;
    res.take(words * 4)?;
    Ok(res.opaque(ENTRY_LIMIT)?.to_vec())
}

/// The words of the `supported_attrs` value a GETATTR of attribute 0 returned.
fn supported_words(sent: &Sent) -> Result<Vec<u32>> {
    let block = attr_block(sent, &[])?;
    let mut values = Xdr(&block);
    let count = usize::try_from(values.word()?).map_err(|e| e.to_string())?;
    (0..count).map(|_| values.word()).collect()
}

/// The owner string a GETATTR of attribute 36 returned.
fn owner_of(sent: &Sent) -> Result<Vec<u8>> {
    let block = attr_block(sent, &[])?;
    Ok(Xdr(&block).opaque(ENTRY_LIMIT)?.to_vec())
}

/// A request for every attribute `supported` names that GETATTR may carry.
fn gettable(supported: &[u32]) -> Vec<u32> {
    let mut words = supported.to_vec();
    for number in SET_ONLY {
        if let Some(word) = words.get_mut(usize::try_from(number / 32).unwrap_or(0)) {
            *word &= !(1 << (number % 32));
        }
    }
    words
}

pub(super) fn run(w: &mut Walk<'_, '_>, k: &Known<'_>) -> Result<()> {
    let (getfh, savefh, restorefh) = (ops(&[OP_GETFH]), ops(&[OP_SAVEFH]), ops(&[OP_RESTOREFH]));
    handles(w, k, &getfh, &savefh, &restorefh)?;
    let sent = w.go("mx-mkdir", &[], &[k.in_dir, &create_dir(MX)?, &getfh])?;
    let in_mx = putfh(&handle_after(&sent, &[22, OP_CREATE])?)?;
    stateids(w, k, &in_mx, (&savefh, &restorefh, &getfh))?;
    let change = getattr(&[ATTR_CHANGE]);
    w.go("change-dir-1", &[NA14A], &[&in_mx, &change])?;
    make_file(
        w,
        k.client,
        &in_mx,
        ("mx-open-f", "mx-close-f"),
        &[],
        "mx-f",
    )?;
    w.go("change-dir-2", &[NA14A], &[&in_mx, &change])?;
    let sent = w.go("mx-lookup-f", &[], &[&in_mx, &lookup("mx-f")?, &getfh])?;
    let in_f = putfh(&handle_after(&sent, &[22, OP_LOOKUP])?)?;
    attributes(w, k, &in_f)?;
    access_and_verify(w, k, &in_f, &getfh)?;
    setattrs(w, &in_f)?;
    namespace(w, k, &in_mx, (&savefh, &getfh))?;
    w.go("mx-remove-f", &[], &[&in_mx, &remove("mx-f")?])?;
    w.go("mx-rmdir", &[], &[k.in_dir, &remove(MX)?])?;
    Ok(())
}

/// The current and saved filehandle across operations and COMPOUNDs (RFC 8881 §15.1.2.5, §18.8, §18.29).
fn handles(
    w: &mut Walk<'_, '_>,
    k: &Known<'_>,
    getfh: &Call,
    savefh: &Call,
    restorefh: &Call,
) -> Result<()> {
    w.go("getfh-twice", &[NF17], &[k.in_dir, getfh, getfh])?;
    w.go("putfh-pseudo", &[NF19], &[&putfh(k.root_fh)?, getfh])?;
    w.go("leak-save", &[], &[k.in_dir, savefh])?;
    w.go("leak-getfh", &[NF28], &[getfh])?;
    w.go("leak-restore", &[NF28], &[restorefh])?;
    let secinfo = named(OP_SECINFO, b"item")?;
    w.go("secinfo-consumes", &[NF29], &[k.in_dir, &secinfo, getfh])?;
    let secinfo = named(OP_SECINFO, b"d000")?;
    w.go(
        "secinfo-keeps-saved",
        &[NF29],
        &[k.in_dir, savefh, k.in_export, &secinfo, restorefh, getfh],
    )?;
    w.go("lookup-slash", &[NL06], &[k.in_dir, &lookup("a/b")?])?;
    Ok(())
}

/// The current stateid is cleared by PUTFH and saved and restored with the filehandle (RFC 8881 §16.2.3.1.2).
fn stateids(
    w: &mut Walk<'_, '_>,
    k: &Known<'_>,
    in_mx: &Call,
    (savefh, restorefh, getfh): (&Call, &Call, &Call),
) -> Result<()> {
    let open_a = open_create(k.client, "cs-a")?;
    let read = read_current();
    let sent = w.go(
        "cs-cleared",
        &[NF02],
        &[in_mx, &open_a, getfh, k.in_file, &read],
    )?;
    let (stateid, handle) = open_result(&sent.reply)?;
    w.go("cs-close-a", &[], &[&putfh(&handle)?, &close(&stateid)])?;
    let (open_b, open_c) = (
        open_create(k.client, "cs-b")?,
        open_create(k.client, "cs-c")?,
    );
    let current = close(&CURRENT_STATEID);
    w.go(
        "cs-saved",
        &[NF21, NF25],
        &[
            in_mx, &open_b, savefh, in_mx, &open_c, &current, restorefh, &read, &current,
        ],
    )?;
    for name in ["cs-a", "cs-b", "cs-c"] {
        w.go("cs-remove", &[], &[in_mx, &remove(name)?])?;
    }
    Ok(())
}

/// GETATTR of values and bitmaps, and the time attributes (RFC 8881 §5.8, §18.7, §18.30).
fn attributes(w: &mut Walk<'_, '_>, k: &Known<'_>, in_f: &Call) -> Result<()> {
    w.go(
        "getattr-unique",
        &[NA17],
        &[k.in_dir, &getattr(&[ATTR_UNIQUE_HANDLES])],
    )?;
    let sent = w.go("getattr-supported", &[], &[k.in_dir, &getattr(&[1])])?;
    let request = gettable(&supported_words(&sent)?);
    w.go("getattr-honored", &[NA20], &[k.in_dir, &getattr(&request)])?;
    let known = getattr(&[KNOWN_WORD0, KNOWN_WORD1]);
    w.go("getattr-known", &[NA26], &[k.in_dir, &known])?;
    w.go("mounted-root", &[NA23], &[k.root, &getattr(&[ATTR_FILEID])])?;
    let mounted = getattr(&[ATTR_FILEID, ATTR_MOUNTED_ON_FILEID_WORD1]);
    w.go("mounted-export", &[NA23], &[k.in_export, &mounted])?;
    let high = getattr(&[ATTR_TYPE, 0, 0, 0, 0, 0, 1]);
    w.go("getattr-high", &[NA25], &[k.in_dir, &high])?;
    w.go(
        "setattr-high",
        &[NA25],
        &[in_f, &setattr(&BEYOND_WORDS, &[])?],
    )?;
    let beyond = verify(OP_NVERIFY, &BEYOND_WORDS, &[])?;
    w.go("nverify-high", &[NA25, NV06], &[k.in_dir, &beyond])?;
    let beyond = verify(OP_VERIFY, &BEYOND_WORDS, &[])?;
    w.go("verify-high", &[NV06], &[k.in_dir, &beyond])?;
    w.go(
        "getattr-cansettime",
        &[NA24],
        &[in_f, &getattr(&[ATTR_CANSETTIME])],
    )?;
    let time_back = getattr(&[0, scratch::TIME_MODIFY_WORD1]);
    let client_time = setattr(
        &[0, scratch::TIME_MODIFY_SET_WORD1],
        &[scratch::SET_TO_CLIENT_TIME, 0, scratch::CLIENT_SECONDS, 0],
    )?;
    w.go("settime-client", &[NA24], &[in_f, &client_time, &time_back])?;
    let server_time = setattr(&[0, scratch::TIME_MODIFY_SET_WORD1], &[SET_TO_SERVER_TIME])?;
    w.go("settime-server", &[NA24], &[in_f, &server_time, &time_back])?;
    Ok(())
}

/// ACCESS bits for a file whose mode is 0600, then VERIFY and NVERIFY by value (RFC 8881 §18.1.3, §18.31).
fn access_and_verify(w: &mut Walk<'_, '_>, k: &Known<'_>, in_f: &Call, getfh: &Call) -> Result<()> {
    let mut access = ops(&[OP_ACCESS]);
    access.words(&[ACCESS_READ_EXECUTE]);
    w.go("access-exec", &[NR31], &[in_f, &access])?;
    let mut delete = ops(&[OP_ACCESS]);
    delete.words(&[ACCESS_DELETE]);
    w.go("access-delete", &[NR33], &[in_f, &delete])?;
    for (step, bits) in [
        ("access-undefined", ACCESS_UNDEFINED),
        ("access-high-bit", ACCESS_HIGH_BIT),
    ] {
        let mut call = ops(&[OP_ACCESS]);
        call.words(&[bits]);
        w.go(step, &[NR32], &[in_f, &call])?;
    }
    let differs = verify(OP_NVERIFY, &[ATTR_TYPE], &[FTYPE_REG])?;
    w.go("nverify-keeps-fh", &[NV02], &[k.in_dir, &differs, getfh])?;
    let mode = [0, ATTR_MODE_WORD1];
    for (step, op, value) in [
        ("verify-mode-same", OP_VERIFY, MODE_OWNER_ONLY),
        ("verify-mode-differs", OP_VERIFY, MODE_RWX_OWNER),
        ("nverify-mode-same", OP_NVERIFY, MODE_OWNER_ONLY),
        ("nverify-mode-differs", OP_NVERIFY, MODE_RWX_OWNER),
    ] {
        w.go(step, &[NV07], &[in_f, &verify(op, &mode, &[value])?])?;
    }
    w.go(
        "verify-size-zero",
        &[NV07],
        &[in_f, &verify(OP_VERIFY, &[ATTR_SIZE], &[0, 0])?],
    )?;
    let sent = w.go(
        "getattr-owner",
        &[],
        &[in_f, &getattr(&[0, ATTR_OWNER_WORD1])],
    )?;
    let owner = owner_of(&sent)?;
    w.go(
        "verify-owner-same",
        &[NV08],
        &[in_f, &verify_owner(OP_VERIFY, &owner)?],
    )?;
    w.go(
        "nverify-owner-same",
        &[NV08],
        &[in_f, &verify_owner(OP_NVERIFY, &owner)?],
    )?;
    w.go(
        "verify-owner-other",
        &[NV08],
        &[in_f, &verify_owner(OP_VERIFY, OTHER_OWNER)?],
    )?;
    w.go(
        "setattr-owner-same",
        &[NA10],
        &[in_f, &setattr_owner(&owner)?],
    )?;
    w.go(
        "setattr-owner-bad",
        &[NA11],
        &[in_f, &setattr_owner(UNMAPPABLE_OWNER)?],
    )?;
    Ok(())
}

/// Set-id bits (RFC 8881 §6.2.4, §18.30.3): attrsset names mode only when GETATTR shows what was asked.
fn setattrs(w: &mut Walk<'_, '_>, in_f: &Call) -> Result<()> {
    let mode = [0, ATTR_MODE_WORD1];
    let mode_back = getattr(&[0, ATTR_MODE_WORD1]);
    w.go(
        "setattr-suid",
        &[NA13],
        &[in_f, &setattr(&mode, &[SUID_MODE])?, &mode_back],
    )?;
    let change = getattr(&[ATTR_CHANGE]);
    w.go("change-before", &[NA14A], &[in_f, &change])?;
    w.go(
        "setattr-unsuid",
        &[],
        &[in_f, &setattr(&mode, &[MODE_OWNER_ONLY])?],
    )?;
    w.go("change-after", &[NA14A], &[in_f, &change])?;
    Ok(())
}

/// LINK and RENAME (RFC 8881 §18.9, §18.26) and a directory mode with no owner search bit (§18.30.3).
fn namespace(
    w: &mut Walk<'_, '_>,
    k: &Known<'_>,
    in_mx: &Call,
    (savefh, getfh): (&Call, &Call),
) -> Result<()> {
    let link = named(OP_LINK, b"ns-ln")?;
    w.go(
        "link-symlink",
        &[NC24],
        &[k.in_link, savefh, k.in_dir, &link],
    )?;
    w.go("link-symlink-clean", &[], &[k.in_dir, &remove("ns-ln")?])?;
    let pseudo = named(OP_LINK, b"ns-pl")?;
    w.go(
        "link-pseudo",
        &[NC25],
        &[k.in_file, savefh, k.root, &pseudo],
    )?;
    w.go("link-pseudo-clean", &[], &[k.root, &remove("ns-pl")?])?;

    make_file(w, k.client, in_mx, ("lk-open", "lk-close"), &[], "lk1")?;
    let again = named(OP_LINK, b"lk1b")?;
    w.go(
        "link-removed",
        &[NC26],
        &[
            in_mx,
            &lookup("lk1")?,
            savefh,
            in_mx,
            &remove("lk1")?,
            &again,
        ],
    )?;
    w.go("link-removed-clean", &[], &[in_mx, &remove("lk1b")?])?;

    let sent = w.go("sub-mkdir", &[], &[in_mx, &create_dir("mx-p")?, getfh])?;
    let in_p = putfh(&handle_after(&sent, &[22, OP_CREATE])?)?;
    let sent = w.go("sub-mkdir-q", &[], &[&in_p, &create_dir("mx-q")?, getfh])?;
    let in_q = putfh(&handle_after(&sent, &[22, OP_CREATE])?)?;
    let into_self = rename_of("mx-p", "mx-pp")?;
    w.go(
        "rename-subtree",
        &[NC37],
        &[in_mx, savefh, &in_q, &into_self],
    )?;
    w.go("rename-subtree-intact", &[NC37], &[in_mx, &lookup("mx-p")?])?;
    w.go("sub-rm-q", &[], &[&in_p, &remove("mx-q")?])?;
    w.go("sub-rm-p", &[], &[in_mx, &remove("mx-p")?])?;

    let sent = w.go("dir-mkdir", &[], &[in_mx, &create_dir("mx-d")?, getfh])?;
    let in_d = putfh(&handle_after(&sent, &[22, OP_CREATE])?)?;
    let mode = [0, ATTR_MODE_WORD1];
    w.go(
        "chmod-dir-none",
        &[NA32],
        &[&in_d, &setattr(&mode, &[MODE_NONE])?],
    )?;
    w.go(
        "chmod-dir-back",
        &[],
        &[&in_d, &setattr(&mode, &[MODE_RWX_OWNER])?],
    )?;
    w.go("dir-rm", &[], &[in_mx, &remove("mx-d")?])?;
    Ok(())
}

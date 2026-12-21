//! Audit rows of verify/audit/namespace.md (RFC 8881 §4, §18.1-18.28), recorded against Linux nfsd and
//! GlideNFS. Each step is one COMPOUND behind a SEQUENCE. Paths that must stay inside the export come
//! first: LOOKUPP at the export root and the pseudo-root, `.` and `..` as names, symlinks that point
//! outside the tree. The outcome each row requires lives in verify/evidence/namespace.toml and is
//! decided by verify/duvet/rowev.py from the capture, never here. The case removes everything it
//! creates: the fixture witnesses the tree afterwards.
use super::evidence::{
    OP_PUTROOTFH, Recorder, Rows, Sent, open_session, ops, sequence, setup, then,
};
use super::*;
use std::path::Path;

mod exports;
mod more;
mod restart;
mod scratch;

const OP_ACCESS: u32 = 3;
const OP_CREATE: u32 = 6;
const OP_GETATTR: u32 = 9;
const OP_GETFH: u32 = 10;
const OP_LINK: u32 = 11;
const OP_LOOKUP: u32 = 15;
const OP_LOOKUPP: u32 = 16;
const OP_PUTPUBFH: u32 = 23;
const OP_READDIR: u32 = 26;
const OP_READLINK: u32 = 27;
const OP_REMOVE: u32 = 28;
const OP_NVERIFY: u32 = 17;
const OP_RENAME: u32 = 29;
const OP_SETATTR: u32 = 34;
const OP_VERIFY: u32 = 37;
const OP_RESTOREFH: u32 = 31;
const OP_SAVEFH: u32 = 32;
const OP_RECLAIM_COMPLETE: u32 = 58;
/// createtype4 values of RFC 8881 §18.4.1.
const NF4REG: u32 = 1;
const NF4DIR: u32 = 2;
const NF4LNK: u32 = 5;
/// mode4 (attribute 33) is bit 1 of the second bitmap word.
const MODE_WORD: u32 = 0b10;
const MODE_RWX_OWNER: u32 = 0o700;
const SEQUENCE_BODY: usize = 16 + 5 * 4;
const HANDLE_LIMIT: usize = 128;
/// NFS4_FHSIZE is 128 (RFC 8881 §2.2.1 and §4): 129 bytes cannot be a nfs_fh4.
const OVERSIZE_HANDLE: usize = HANDLE_LIMIT + 1;
/// A handle length no server issues (they are 16 bytes or the 8-byte pseudo root).
const SHORT_HANDLE: usize = 3;
/// Longer than any file system's name limit (ext4: 255).
const LONG_NAME: usize = 300;
/// change_info4 on the wire: bool, two u64.
const CHANGE_INFO: usize = 4 + 8 + 8;
/// ACCESS4_READ .. ACCESS4_EXECUTE (RFC 8881 §18.1.3), all six.
const ACCESS_ALL: u32 = 0x3f;
/// READDIR sizes: any entry fits.
const DIR_COUNT: u32 = 1024;
const MAX_COUNT: u32 = 4096;
/// REQUIRED attribute numbers (RFC 8881 §5.6, Table 4): 0-11, 19 (filehandle), 75 (suppattr_exclcreat).
const REQUIRED_WORDS: [u32; 3] = [0x0008_0fff, 0, 1 << (75 - 64)];
/// Attribute numbers (RFC 8881 §5.8): type 1, change 3, size 4, fsid 8, archive 14, filehandle 19, fileid 20,
/// time_access_set 48. A bitmap word holds 32 numbers.
const ATTR_TYPE: u32 = 1 << 1;
const ATTR_CHANGE_SIZE: u32 = (1 << 3) | (1 << 4);
const ATTR_FSID: u32 = 1 << 8;
const ATTR_ARCHIVE: u32 = 1 << 14;
const ATTR_FILEHANDLE: u32 = 1 << 19;
const ATTR_FILEID: u32 = 1 << 20;
const ATTR_TIME_ACCESS_SET_WORD1: u32 = 1 << (48 - 32);
/// nfs_ftype4 (RFC 8881 §5.8.2.37): regular file 1, directory 2.
const ATTR_MODE_WORD1: u32 = 1 << (33 - 32);
/// settime4 how (RFC 8881 §3.3.5): SET_TO_SERVER_TIME4.
const SET_TO_SERVER_TIME: u32 = 0;
const FTYPE_REG: u32 = 1;
const FTYPE_DIR: u32 = 2;
/// A READDIR maxcount that no reply fits in (the reply alone has a verifier and an EOF flag).
const TINY_COUNT: u32 = 8;
/// READDIR4args.cookieverf the client was never given (RFC 8881 §18.23.3: sent as zero with cookie zero).
const NO_VERIFIER: [u8; 8] = [0; 8];
const BOGUS_VERIFIER: [u8; 8] = [0xff; 8];
/// Longest component and attribute value a READDIR entry in this case can carry.
const ENTRY_LIMIT: usize = 4096;
/// A symlink target that names a file outside any export, and one that climbs out of the tree.
const ABSOLUTE_TARGET: &str = "/etc/passwd";
const CLIMBING_TARGET: &str = "../../../..";
const NA01: (&str, &[u64]) = ("NA-01", &[1_139_193]);
const NA02: (&str, &[u64]) = ("NA-02", &[1_138_450]);
const NA04: (&str, &[u64]) = ("NA-04", &[1_139_346]);
const NA05: (&str, &[u64]) = ("NA-05", &[260_794]);
const NA06: (&str, &[u64]) = ("NA-06", &[260_794]);
const NA07: (&str, &[u64]) = ("NA-07", &[1_264_422]);
const NA08: (&str, &[u64]) = ("NA-08", &[1_264_547]);
const NA16: (&str, &[u64]) = ("NA-16", &[280_475]);
const NA09: (&str, &[u64]) = ("NA-09", &[1_259_499]);
const NA12: (&str, &[u64]) = ("NA-12", &[344_980]);
const NA28: (&str, &[u64]) = ("NA-28", &[1_259_420]);
const NA19: (&str, &[u64]) = ("NA-19", &[281_042]);
const NC01: (&str, &[u64]) = ("NC-01", &[1_130_216]);
const NC02: (&str, &[u64]) = ("NC-02", &[1_130_653]);
const NC03: (&str, &[u64]) = ("NC-03", &[1_130_807]);
const NC04: (&str, &[u64]) = ("NC-04", &[1_130_925]);
const NC05: (&str, &[u64]) = ("NC-05", &[1_131_376]);
const NC06: (&str, &[u64]) = ("NC-06", &[1_131_606]);
const NC09: (&str, &[u64]) = ("NC-09", &[1_131_518]);
const NC32: (&str, &[u64]) = ("NC-32", &[1_240_991]);
const NC13: (&str, &[u64]) = ("NC-13", &[928_659]);
const NC20: (&str, &[u64]) = ("NC-20", &[1_141_951]);
const NC21: (&str, &[u64]) = ("NC-21", &[1_142_331]);
const NC22: (&str, &[u64]) = ("NC-22", &[1_142_451]);
const NC23: (&str, &[u64]) = ("NC-23", &[920_641]);
const NC30: (&str, &[u64]) = ("NC-30", &[1_240_684]);
const NC31: (&str, &[u64]) = ("NC-31", &[1_241_582]);
const NC33: (&str, &[u64]) = ("NC-33", &[1_241_742]);
const NC34: (&str, &[u64]) = ("NC-34", &[1_241_953]);
const NC35: (&str, &[u64]) = ("NC-35", &[1_242_492]);
const NC39: (&str, &[u64]) = ("NC-39", &[922_006]);
const NC50: (&str, &[u64]) = ("NC-50", &[1_233_875]);
const NC51: (&str, &[u64]) = ("NC-51", &[1_234_208]);
const NC52: (&str, &[u64]) = ("NC-52", &[928_551]);
const NC53: (&str, &[u64]) = ("NC-53", &[922_312]);
const NF01: (&str, &[u64]) = ("NF-01", &[1_219_626]);
const NF03: (&str, &[u64]) = ("NF-03", &[1_216_505]);
const NF05: (&str, &[u64]) = ("NF-05", &[1_215_593]);
const NF07: (&str, &[u64]) = ("NF-07", &[213_743]);
const NF08: (&str, &[u64]) = ("NF-08", &[920_192]);
const NF10: (&str, &[u64]) = ("NF-10", &[242_706]);
const NF15: (&str, &[u64]) = ("NF-15", &[1_141_951]);
const NF16: (&str, &[u64]) = ("NF-16", &[922_006]);
const NF27: (&str, &[u64]) = ("NF-27", &[922_594]);
const NF20: (&str, &[u64]) = ("NF-20", &[1_249_817]);
const NF22: (&str, &[u64]) = ("NF-22", &[1_249_881]);
const NF23: (&str, &[u64]) = ("NF-23", &[922_006]);
const NF24: (&str, &[u64]) = ("NF-24", &[1_248_477]);
const NF26: (&str, &[u64]) = ("NF-26", &[1_248_596]);
const NL01: (&str, &[u64]) = ("NL-01", &[1_161_544]);
const NL03: (&str, &[u64]) = ("NL-03", &[1_161_913]);
const NL05: (&str, &[u64]) = ("NL-05", &[1_163_247]);
const NL07: (&str, &[u64]) = ("NL-07", &[933_178]);
const NL08: (&str, &[u64]) = ("NL-08", &[1_163_474]);
const NL09: (&str, &[u64]) = ("NL-09", &[1_163_696]);
const NL10: (&str, &[u64]) = ("NL-10", &[1_161_679]);
const NL13: (&str, &[u64]) = ("NL-13", &[1_163_138]);
const NL20: (&str, &[u64]) = ("NL-20", &[1_164_186]);
const NL21: (&str, &[u64]) = ("NL-21", &[1_164_378]);
const NL22: (&str, &[u64]) = ("NL-22", &[1_164_668]);
const NL23: (&str, &[u64]) = ("NL-23", &[1_164_599]);
const NL24: (&str, &[u64]) = ("NL-24", &[1_164_186]);
const NL26: (&str, &[u64]) = ("NL-26", &[1_164_456]);
const NL27: (&str, &[u64]) = ("NL-27", &[1_163_474]);
const NR01: (&str, &[u64]) = ("NR-01", &[1_226_267]);
const NR03: (&str, &[u64]) = ("NR-03", &[1_226_502]);
const NR02: (&str, &[u64]) = ("NR-02", &[1_226_769]);
const NR05: (&str, &[u64]) = ("NR-05", &[1_229_840]);
const NR07: (&str, &[u64]) = ("NR-07", &[1_227_506, 1_227_297]);
const NR09: (&str, &[u64]) = ("NR-09", &[1_230_593]);
const NR10: (&str, &[u64]) = ("NR-10", &[1_229_386]);
const NR11: (&str, &[u64]) = ("NR-11", &[1_227_664]);
const NR12: (&str, &[u64]) = ("NR-12", &[1_230_007, 1_228_023]);
const NR13: (&str, &[u64]) = ("NR-13", &[1_227_814]);
const NR14: (&str, &[u64]) = ("NR-14", &[922_312]);
const NR20: (&str, &[u64]) = ("NR-20", &[1_232_292]);
const NR21: (&str, &[u64]) = ("NR-21", &[1_233_278]);
const NR22: (&str, &[u64]) = ("NR-22", &[1_232_676]);
const NR30: (&str, &[u64]) = ("NR-30", &[1_108_938]);
const NV01: (&str, &[u64]) = ("NV-01", &[1_166_669]);
const NV03: (&str, &[u64]) = ("NV-03", &[1_167_669]);
const NV05: (&str, &[u64]) = ("NV-05", &[344_980]);
const NF30: (&str, &[u64]) = ("NF-30", &[920_192]);
const NL28: (&str, &[u64]) = ("NL-28", &[1_142_145]);
const NF11: (&str, &[u64]) = ("NF-11", &[242_309]);
const NA14A: (&str, &[u64]) = ("NA-14a", &[279_669]);
const NA14B: (&str, &[u64]) = ("NA-14b", &[279_669]);
const NF09: (&str, &[u64]) = ("NF-09", &[920_303]);
const NR32: (&str, &[u64]) = ("NR-32", &[918_590]);
const NV04: (&str, &[u64]) = ("NV-04", &[1_167_445]);
const NF02: (&str, &[u64]) = ("NF-02", &[1_215_663]);
const NF21: (&str, &[u64]) = ("NF-21", &[1_249_817]);
const NF25: (&str, &[u64]) = ("NF-25", &[1_248_477]);
const NF04: (&str, &[u64]) = ("NF-04", &[1_217_197]);
const NF12: (&str, &[u64]) = ("NF-12", &[240_822]);
const NF17: (&str, &[u64]) = ("NF-17", &[1_140_672]);
const NF19: (&str, &[u64]) = ("NF-19", &[1_140_672]);
const NF28: (&str, &[u64]) = ("NF-28", &[922_006]);
const NF29: (&str, &[u64]) = ("NF-29", &[1_252_884]);
const NL06: (&str, &[u64]) = ("NL-06", &[932_800]);
const NA17: (&str, &[u64]) = ("NA-17", &[280_689]);
const NA20: (&str, &[u64]) = ("NA-20", &[278_225]);
const NA23: (&str, &[u64]) = ("NA-23", &[285_596]);
const NA24: (&str, &[u64]) = ("NA-24", &[281_791]);
const NA25: (&str, &[u64]) = ("NA-25", &[1_264_422]);
const NA26: (&str, &[u64]) = ("NA-26", &[222_768]);
const NV06: (&str, &[u64]) = ("NV-06", &[1_264_422]);
const NA13: (&str, &[u64]) = ("NA-13", &[1_258_369]);
const NA10: (&str, &[u64]) = ("NA-10", &[296_174]);
const NA11: (&str, &[u64]) = ("NA-11", &[296_174]);
const NC24: (&str, &[u64]) = ("NC-24", &[1_141_951]);
const NA32: (&str, &[u64]) = ("NA-32", &[1_258_369]);
const NC25: (&str, &[u64]) = ("NC-25", &[1_142_145]);
const NC26: (&str, &[u64]) = ("NC-26", &[1_141_951]);
const NC37: (&str, &[u64]) = ("NC-37", &[1_240_541]);
const NR04: (&str, &[u64]) = ("NR-04", &[1_229_840]);
const NR31: (&str, &[u64]) = ("NR-31", &[1_116_250]);
const NR33: (&str, &[u64]) = ("NR-33", &[1_120_272]);
const NV02: (&str, &[u64]) = ("NV-02", &[1_166_751]);
const NV07: (&str, &[u64]) = ("NV-07", &[1_265_289]);
const NV08: (&str, &[u64]) = ("NV-08", &[1_265_289]);

fn named(op: u32, name: &[u8]) -> Result<Call> {
    let mut call = ops(&[op]);
    call.opaque(name)?;
    Ok(call)
}

fn lookup(name: &str) -> Result<Call> {
    named(OP_LOOKUP, name.as_bytes())
}

fn remove(name: &str) -> Result<Call> {
    named(OP_REMOVE, name.as_bytes())
}

fn rename_of(old: &str, new: &str) -> Result<Call> {
    let mut call = ops(&[OP_RENAME]);
    call.opaque(old.as_bytes())?;
    call.opaque(new.as_bytes())?;
    Ok(call)
}

fn putfh(handle: &[u8]) -> Result<Call> {
    let mut call = Call::default();
    call.putfh(handle)?;
    Ok(call)
}

fn attrs_mode() -> Call {
    let mut call = Call::default();
    call.words(&[2, 0, MODE_WORD, 4, MODE_RWX_OWNER]);
    call
}

/// CREATE of a directory with mode 0700, so the creating user can enter it.
fn create_dir(name: &str) -> Result<Call> {
    create_of(NF4DIR, None, name, &attrs_mode())
}

fn create_symlink(name: &str, target: &str) -> Result<Call> {
    create_of(NF4LNK, Some(target), name, &Call(vec![0; 8]))
}

fn create_of(kind: u32, target: Option<&str>, name: &str, attrs: &Call) -> Result<Call> {
    let mut call = ops(&[OP_CREATE, kind]);
    if let Some(target) = target {
        call.opaque(target.as_bytes())?;
    }
    call.opaque(name.as_bytes())?;
    call.0.extend_from_slice(&attrs.0);
    Ok(call)
}

fn getattr(words: &[u32]) -> Call {
    let mut call = ops(&[OP_GETATTR, u32::try_from(words.len()).unwrap_or(0)]);
    call.words(words);
    call
}

fn readdir(max: u32) -> Call {
    let mut call = ops(&[OP_READDIR]);
    call.quad(0);
    call.0.extend_from_slice(&[0; 8]);
    call.words(&[DIR_COUNT, max, 1, 0]);
    call
}

/// READDIR asking for `type` and `fileid` of each entry (RFC 8881 §18.23.1).
fn readdir_from(cookie: u64, verifier: [u8; 8], dircount: u32, maxcount: u32) -> Call {
    let mut call = ops(&[OP_READDIR]);
    call.quad(cookie);
    call.0.extend_from_slice(&verifier);
    call.words(&[dircount, maxcount, 1, ATTR_TYPE | ATTR_FILEID]);
    call
}

/// READDIR successes (RFC 8881 §18.23.3) in a directory made to hold exactly two entries, then the pseudo-root.
fn list_directory(w: &mut Walk<'_, '_>, root: &Call, in_dir: &Call) -> Result<()> {
    let getfh = ops(&[OP_GETFH]);
    let sent = w.go("create-ls", &[], &[in_dir, &create_dir("ns-ls")?, &getfh])?;
    let ls = putfh(&handle_after(&sent, &[22, OP_CREATE])?)?;
    w.go("create-e1", &[], &[&ls, &create_dir("ns-e1")?])?;
    w.go("create-e2", &[], &[&ls, &create_dir("ns-e2")?])?;
    let wanted = [ATTR_TYPE | ATTR_FILEID];
    for (step, name) in [("getattr-e1", "ns-e1"), ("getattr-e2", "ns-e2")] {
        w.go(step, &[NR11], &[&ls, &lookup(name)?, &getattr(&wanted)])?;
    }
    let first = readdir_from(0, NO_VERIFIER, DIR_COUNT, MAX_COUNT);
    let sent = w.go("readdir-all", &[NR01, NR04, NR05, NR10], &[&ls, &first])?;
    let page = page_after(&sent, &[22])?;
    let next = readdir_from(page.first_cookie, page.verifier, DIR_COUNT, MAX_COUNT);
    w.go("readdir-cont", &[NR01], &[&ls, &next])?;
    let bogus = readdir_from(0, BOGUS_VERIFIER, DIR_COUNT, MAX_COUNT);
    w.go("readdir-badverf", &[NR03], &[&ls, &bogus])?;
    let no_hint = readdir_from(0, NO_VERIFIER, 0, MAX_COUNT);
    w.go("readdir-dircount0", &[NR09], &[&ls, &no_hint])?;
    // One byte under the whole reply: the last entry no longer fits and EOF is false.
    let tight = readdir_from(0, NO_VERIFIER, DIR_COUNT, page.size - 1);
    w.go("readdir-small", &[NR07, NR12], &[&ls, &tight])?;
    w.go("readdir-retains", &[NR12], &[&ls, &first, &getfh])?;
    w.go("readdir-root", &[NR13, NR05], &[root, &first])?;
    w.go("remove-e1", &[], &[&ls, &remove("ns-e1")?])?;
    w.go("remove-e2", &[], &[&ls, &remove("ns-e2")?])?;
    w.go("remove-ls", &[], &[in_dir, &remove("ns-ls")?])?;
    Ok(())
}

/// What a READDIR reply gives the next request (RFC 8881 §18.23.2): the verifier, the first entry's
/// cookie and the encoded size of READDIR4resok, the quantity maxcount bounds.
struct Page {
    verifier: [u8; 8],
    first_cookie: u64,
    size: u32,
}

/// Walk a READDIR reply that follows SEQUENCE and the operations `middle` (none with a result body).
fn page_after(sent: &Sent, middle: &[u32]) -> Result<Page> {
    let mut res = super::evidence::compound_results(&sent.reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    for op in middle {
        res.op(*op)?;
    }
    res.op(OP_READDIR)?;
    let start = res.0.len();
    let verifier = res.fixed()?;
    let mut first_cookie = None;
    while res.boolean()? {
        let cookie = res.quad()?;
        first_cookie.get_or_insert(cookie);
        res.opaque(ENTRY_LIMIT)?;
        let words = usize::try_from(res.word()?).map_err(|e| e.to_string())?;
        res.take(words * 4)?;
        res.opaque(ENTRY_LIMIT)?;
    }
    res.boolean()?;
    let size = u32::try_from(start - res.0.len()).map_err(|e| e.to_string())?;
    let first_cookie = first_cookie.ok_or("READDIR returned no entry")?;
    Ok(Page {
        verifier,
        first_cookie,
        size,
    })
}

/// An fattr4 with attribute bitmap `mask` (one word per entry) and the value as XDR words.
fn fattr(mask: &[u32], value: &[u32]) -> Result<Call> {
    let mut call = ops(&[u32::try_from(mask.len()).map_err(|e| e.to_string())?]);
    call.words(mask);
    call.words(&[u32::try_from(value.len() * 4).map_err(|e| e.to_string())?]);
    call.words(value);
    Ok(call)
}

/// VERIFY or NVERIFY of one attribute (RFC 8881 §18.15, §18.31).
fn verify(op: u32, mask: &[u32], value: &[u32]) -> Result<Call> {
    Ok(then(ops(&[op]), &fattr(mask, value)?))
}

/// SETATTR with the anonymous stateid and one attribute.
fn setattr(mask: &[u32], value: &[u32]) -> Result<Call> {
    let mut call = ops(&[OP_SETATTR]);
    call.0.extend_from_slice(&[0; 16]);
    Ok(then(call, &fattr(mask, value)?))
}

/// The handle GETFH returned after `middle` (operations with no result body, except CREATE).
fn handle_after(sent: &Sent, middle: &[u32]) -> Result<Vec<u8>> {
    let mut res = super::evidence::compound_results(&sent.reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    for op in middle {
        res.op(*op)?;
        if *op == OP_CREATE {
            res.take(CHANGE_INFO)?;
            let words = usize::try_from(res.word()?).map_err(|e| e.to_string())?;
            res.take(words * 4)?;
        }
    }
    res.op(OP_GETFH)?;
    Ok(res.opaque(HANDLE_LIMIT)?.to_vec())
}

struct Walk<'r, 'a> {
    rec: &'r mut Recorder<'a>,
    session: Id,
    seq: u32,
}

impl Walk<'_, '_> {
    /// One COMPOUND: SEQUENCE then `parts`, each one operation.
    fn go(&mut self, step: &'static str, rows: Rows<'_>, parts: &[&Call]) -> Result<Sent> {
        self.seq += 1;
        let mut call = sequence(&self.session, self.seq, 0, false);
        for part in parts {
            call = then(call, part);
        }
        let count = u32::try_from(parts.len() + 1).map_err(|e| e.to_string())?;
        self.rec.call(step, rows, count, &call)
    }
}

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), "namespace", peer, build);
    let (client, first) = setup(&mut rec, nonce, &[])?;
    let session = open_session(&mut rec, client, first, &[])?;
    let mut w = Walk {
        rec: &mut rec,
        session,
        seq: 0,
    };
    let mut reclaim = ops(&[OP_RECLAIM_COMPLETE]);
    reclaim.words(&[0]);
    w.go("reclaim-complete", &[], &[&reclaim])?;
    let (root, getfh, lookupp) = (ops(&[OP_PUTROOTFH]), ops(&[OP_GETFH]), ops(&[OP_LOOKUPP]));
    let (savefh, restorefh) = (ops(&[OP_SAVEFH]), ops(&[OP_RESTOREFH]));

    // Handles of the seeded tree: pseudo-root, export, directory, file.
    let sent = w.go("walk-root", &[NF01], &[&root, &getfh])?;
    let root_fh = handle_after(&sent, &[OP_PUTROOTFH])?;
    let sent = w.go("walk-export", &[NL01], &[&root, &lookup("v000")?, &getfh])?;
    let export = handle_after(&sent, &[OP_PUTROOTFH, OP_LOOKUP])?;
    w.go("public", &[NF03, NF04], &[&ops(&[OP_PUTPUBFH]), &getfh])?;
    let sent = w.go(
        "walk-dir",
        &[NF05],
        &[&putfh(&export)?, &lookup("d000")?, &getfh],
    )?;
    let dir_fh = handle_after(&sent, &[22, OP_LOOKUP])?;
    let sent = w.go(
        "walk-file",
        &[NF15, NF12],
        &[&putfh(&dir_fh)?, &lookup("item")?, &getfh],
    )?;
    let file = handle_after(&sent, &[22, OP_LOOKUP])?;
    let (in_dir, in_file, in_export) = (putfh(&dir_fh)?, putfh(&file)?, putfh(&export)?);

    // RFC 8881 §15.1.2.5: no current or saved filehandle.
    w.go("nofh-getfh", &[NF16], &[&getfh])?;
    w.go("nofh-lookup", &[NF16], &[&lookup("v000")?])?;
    w.go("nofh-lookupp", &[NF16], &[&lookupp])?;
    w.go("nofh-getattr", &[NF16], &[&getattr(&[1])])?;
    w.go("nofh-readlink", &[NF16], &[&ops(&[OP_READLINK])])?;
    w.go("nofh-remove", &[NF16], &[&remove("item")?])?;
    w.go("nofh-savefh", &[NF23], &[&savefh])?;
    w.go("nofh-restorefh", &[NF26], &[&restorefh])?;

    // Handles that cannot be nfs_fh4 values.
    w.go(
        "put-oversize",
        &[NF07],
        &[&putfh(&[0xaa; OVERSIZE_HANDLE])?],
    )?;
    w.go(
        "put-short",
        &[NF08],
        &[&putfh(&[0xaa; SHORT_HANDLE])?, &getattr(&[1])],
    )?;

    // Upward and downward paths: nothing leaves the namespace.
    w.go("lookupp-root", &[NL21, NL26], &[&root, &lookupp])?;
    w.go("lookupp-export", &[NL23], &[&in_export, &lookupp, &getfh])?;
    w.go("lookupp-dir", &[NL20], &[&in_dir, &lookupp, &getfh])?;
    w.go("lookupp-file", &[NL22], &[&in_file, &lookupp])?;
    w.go("lookup-empty", &[NL03], &[&in_dir, &lookup("")?])?;
    w.go("lookup-dot", &[NL05], &[&in_dir, &lookup(".")?])?;
    w.go("lookup-dotdot", &[NL05], &[&in_dir, &lookup("..")?])?;
    let long = "a".repeat(LONG_NAME);
    w.go("lookup-long", &[NL07], &[&in_dir, &lookup(&long)?])?;
    w.go("lookup-missing", &[NL10], &[&in_dir, &lookup("ns-absent")?])?;
    w.go(
        "lookup-pseudo-missing",
        &[NL13],
        &[&root, &lookup("ns-absent")?],
    )?;
    w.go("lookup-in-file", &[NL09], &[&in_file, &lookup("x")?])?;
    w.go(
        "save-restore",
        &[NF20, NF24],
        &[&in_dir, &savefh, &root, &restorefh, &getfh],
    )?;
    w.go(
        "save-twice",
        &[NF22],
        &[
            &in_dir, &savefh, &in_export, &savefh, &in_file, &restorefh, &getfh,
        ],
    )?;

    // Attributes: required set, unsupported and set-only bits, fsid, filehandle, VERIFY and NVERIFY.
    w.go(
        "getattr-required",
        &[NA01],
        &[&in_dir, &getattr(&REQUIRED_WORDS)],
    )?;
    let unsupported = getattr(&[ATTR_TYPE | ATTR_CHANGE_SIZE | ATTR_ARCHIVE]);
    w.go("getattr-unsupported", &[NA02], &[&in_dir, &unsupported])?;
    w.go(
        "getattr-retains",
        &[NA04],
        &[&in_dir, &getattr(&[ATTR_TYPE]), &getfh],
    )?;
    let set_only = getattr(&[0, ATTR_TIME_ACCESS_SET_WORD1]);
    w.go("getattr-setonly", &[NA05], &[&in_dir, &set_only])?;
    w.go(
        "getattr-fsid-root",
        &[NA16],
        &[&root, &getattr(&[ATTR_FSID])],
    )?;
    w.go(
        "getattr-fsid-export",
        &[NA16],
        &[&in_export, &getattr(&[ATTR_FSID])],
    )?;
    w.go(
        "getattr-fh",
        &[NA19],
        &[&in_dir, &getattr(&[ATTR_FILEHANDLE]), &getfh],
    )?;
    let is_dir = [FTYPE_DIR];
    let is_reg = [FTYPE_REG];
    w.go(
        "nverify-same",
        &[NV01],
        &[&in_dir, &verify(OP_NVERIFY, &[ATTR_TYPE], &is_dir)?],
    )?;
    w.go(
        "nverify-differs",
        &[NV01],
        &[&in_dir, &verify(OP_NVERIFY, &[ATTR_TYPE], &is_reg)?],
    )?;
    w.go(
        "verify-same",
        &[NV01],
        &[&in_dir, &verify(OP_VERIFY, &[ATTR_TYPE], &is_dir)?],
    )?;
    w.go(
        "verify-differs",
        &[NV01],
        &[&in_dir, &verify(OP_VERIFY, &[ATTR_TYPE], &is_reg)?],
    )?;
    w.go(
        "setattr-getonly",
        &[NA06, NA09],
        &[&in_file, &setattr(&[ATTR_FILEID], &[0, 1])?],
    )?;
    w.go(
        "setattr-archive",
        &[NA07, NA09],
        &[&in_file, &setattr(&[ATTR_ARCHIVE], &[1])?],
    )?;
    let set_only = [0, ATTR_TIME_ACCESS_SET_WORD1];
    let server_time = [SET_TO_SERVER_TIME];
    w.go(
        "nverify-setonly",
        &[NV03],
        &[&in_dir, &verify(OP_NVERIFY, &set_only, &server_time)?],
    )?;
    w.go(
        "nverify-archive",
        &[NV04],
        &[&in_dir, &verify(OP_NVERIFY, &[ATTR_ARCHIVE], &[1])?],
    )?;
    let undefined_mode = [0o70000];
    for (step, op) in [
        ("verify-badmode", OP_VERIFY),
        ("nverify-badmode", OP_NVERIFY),
    ] {
        let call = verify(op, &[0, ATTR_MODE_WORD1], &undefined_mode)?;
        w.go(step, &[NV05], &[&in_dir, &call])?;
    }
    w.go("create-pseudo", &[NC13], &[&root, &create_dir("ns-x")?])?;
    w.go("rename-nosaved", &[NC39], &[&in_dir, &rename_of("a", "b")?])?;
    w.go("remove-in-file", &[NC53], &[&in_file, &remove("ns-x")?])?;
    w.go("remove-absent", &[NC53], &[&in_dir, &remove("ns-absent")?])?;

    // CREATE refusals, then a directory and symlinks (removed at the end).
    w.go("create-in-file", &[NC01], &[&in_file, &create_dir("ns-x")?])?;
    let regular = create_of(NF4REG, None, "ns-reg", &attrs_mode())?;
    w.go("create-reg", &[NC02], &[&in_dir, &regular])?;
    w.go("create-exist", &[NC03], &[&in_dir, &create_dir("item")?])?;
    let sent = w.go(
        "create-dir",
        &[NC04, NC05],
        &[&in_dir, &create_dir("ns-dir")?, &getfh],
    )?;
    let made = handle_after(&sent, &[22, OP_CREATE])?;
    let in_made = putfh(&made)?;
    w.go("create-inner", &[], &[&in_made, &create_dir("ns-inner")?])?;
    w.go("remove-nonempty", &[NC52], &[&in_dir, &remove("ns-dir")?])?;
    let sent = w.go(
        "create-abs",
        &[NR20],
        &[
            &in_dir,
            &create_symlink("ns-abs", ABSOLUTE_TARGET)?,
            &getfh,
            &ops(&[OP_READLINK]),
        ],
    )?;
    let link = handle_after(&sent, &[22, OP_CREATE])?;
    w.go(
        "create-up",
        &[NR20],
        &[
            &in_dir,
            &create_symlink("ns-up", CLIMBING_TARGET)?,
            &getfh,
            &ops(&[OP_READLINK]),
        ],
    )?;
    let readlink = ops(&[OP_READLINK]);
    w.go(
        "lookup-symlink",
        &[NL08, NL27],
        &[&in_dir, &lookup("ns-abs")?, &readlink],
    )?;
    w.go(
        "lookup-up-symlink",
        &[NL27],
        &[&in_dir, &lookup("ns-up")?, &readlink],
    )?;
    w.go(
        "lookup-in-symlink",
        &[NL09, NL27],
        &[&putfh(&link)?, &lookup("passwd")?],
    )?;
    w.go("readlink-file", &[NR21], &[&in_file, &readlink])?;
    w.go(
        "readlink-retains",
        &[NR22],
        &[&putfh(&link)?, &readlink, &getfh],
    )?;

    w.go(
        "link-dir",
        &[NC23],
        &[&in_dir, &savefh, &in_dir, &named(OP_LINK, b"ns-dl")?],
    )?;
    let sent = w.go(
        "create-par",
        &[NC30, NL24],
        &[&in_dir, &create_dir("ns-par")?, &getfh],
    )?;
    let par = handle_after(&sent, &[22, OP_CREATE])?;
    let in_par = putfh(&par)?;
    w.go("create-dir2", &[], &[&in_dir, &create_dir("ns-dir2")?])?;
    let onto = rename_of("ns-dir2", "ns-dir")?;
    w.go(
        "rename-onto-full-dir",
        &[NC31],
        &[&in_dir, &savefh, &in_dir, &onto],
    )?;
    let moved = rename_of("ns-dir", "ns-dir")?;
    w.go(
        "rename-move",
        &[NC30, NC34],
        &[&in_dir, &savefh, &in_par, &moved, &getfh],
    )?;
    let mode = [0, ATTR_MODE_WORD1];
    w.go(
        "setattr-mode",
        &[NA08],
        &[&in_par, &setattr(&mode, &[MODE_RWX_OWNER | 0o055])?],
    )?;
    w.go("lookupp-moved", &[NL24], &[&in_made, &lookupp, &getfh])?;

    // Hard link, rename of one file to its own other name, empty names.
    let newname = named(OP_LINK, b"ns-hard")?;
    w.go(
        "link-ok",
        &[NC20, NC22],
        &[&in_file, &savefh, &in_dir, &newname],
    )?;
    w.go(
        "lookup-hard",
        &[NF15],
        &[&in_dir, &lookup("ns-hard")?, &getfh],
    )?;
    w.go(
        "link-exist",
        &[NC21],
        &[&in_file, &savefh, &in_dir, &named(OP_LINK, b"data")?],
    )?;
    let same = rename_of("item", "ns-hard")?;
    w.go("rename-same", &[NC33], &[&in_dir, &savefh, &in_dir, &same])?;
    let empty = rename_of("", "ns-x")?;
    w.go("rename-empty", &[NC35], &[&in_dir, &savefh, &empty])?;
    let mut access = ops(&[OP_ACCESS]);
    access.words(&[ACCESS_ALL]);
    w.go("access-all", &[NR30], &[&in_file, &access])?;
    w.go("readdir-file", &[NR14], &[&in_file, &readdir(MAX_COUNT)])?;
    w.go(
        "readdir-toosmall",
        &[NR07],
        &[&in_dir, &readdir(TINY_COUNT)],
    )?;

    list_directory(&mut w, &root, &in_dir)?;
    scratch::run(&mut w, client, &in_dir)?;
    let in_link = putfh(&link)?;
    let known = more::Known {
        client,
        root_fh: &root_fh,
        root: &root,
        in_export: &in_export,
        in_dir: &in_dir,
        in_file: &in_file,
        in_link: &in_link,
    };
    more::run(&mut w, &known)?;

    // Remove all that was created; a removed directory's handle is stale.
    w.go("remove-hard", &[NC50], &[&in_dir, &remove("ns-hard")?])?;
    w.go("remove-abs", &[], &[&in_dir, &remove("ns-abs")?])?;
    w.go("remove-up", &[], &[&in_dir, &remove("ns-up")?])?;
    w.go("remove-inner", &[NC51], &[&in_made, &remove("ns-inner")?])?;
    w.go("remove-dir", &[], &[&in_par, &remove("ns-dir")?])?;
    w.go("remove-par", &[], &[&in_dir, &remove("ns-par")?])?;
    w.go("remove-dir2", &[], &[&in_dir, &remove("ns-dir2")?])?;
    w.go("stale-removed", &[NF10, NF09], &[&in_made, &getattr(&[1])])?;
    rec.finish(dir)
}

/// Rows that need a second export (the same tree on a second ext4 disk).
pub(crate) fn check_exports(
    streams: [(TcpStream, std::fs::File); 2],
    case: &'static str,
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    exports::run(streams, case, nonce, peer, build, dir)
}

/// Rows decided across a restart of the server.
pub(crate) fn check_restart(
    streams: (TcpStream, std::fs::File),
    case: &'static str,
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
    control: super::evidence::Control<'_>,
) -> Result<()> {
    restart::run(case, streams, nonce, peer, build, dir, control)
}

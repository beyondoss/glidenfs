//! Independent RFC 8881 tests, second wave (tests-lin2b lane), driven over
//! the COMPOUND wire format. Each expectation was written from the quoted RFC
//! sentence before the harness was read.
use super::*;
use std::os::unix::fs::MetadataExt;

const OP_CREATE: u32 = 6;
const OP_GETATTR: u32 = 9;
const OP_GETFH: u32 = 10;
const OP_LINK: u32 = 11;
const OP_LOOKUP: u32 = 15;
const OP_NVERIFY: u32 = 17;
const OP_PUTFH: u32 = 22;
const OP_PUTROOTFH: u32 = 24;
const OP_READDIR: u32 = 26;
const OP_REMOVE: u32 = 28;
const OP_SAVEFH: u32 = 32;
const OP_SETATTR: u32 = 34;
const OP_VERIFY: u32 = 37;
/// RFC 8881 §5.6 Table 4: attribute numbers.
const ATTR_CHANGE: u32 = 3;
const ATTR_MODE: u32 = 33;
/// RFC 8881 §3.2: createtype4 NF4DIR.
const NF4DIR: u32 = 2;
/// RFC 8881 §15.1: statuses these tests expect.
const STATUS_INVAL: u32 = 22;
const STATUS_BAD_COOKIE: u32 = 10003;
const STATUS_NOT_SAME: u32 = 10027;
/// RFC 8881 §6.2.4: the twelve defined mode bits.
const MODE4_DEFINED: u32 = 0xfff;
/// RFC 8881 §2.10.6.1 SEQUENCE, result: opcode, status and the 44 bytes of
/// sessionid, sequenceid, slotids and status flags that follow the status.
const SEQUENCE_RESULT: usize = 44;

fn bitmap_of(n: u32) -> Vec<u32> {
    let mut words = vec![0; (n / 32 + 1) as usize];
    if let Some(last) = words.last_mut() {
        *last = 1 << (n % 32);
    }
    words
}

/// A client with its own slot, sending one COMPOUND at a time.
pub(super) struct Wire<'a> {
    pub(super) f: &'a Fixture,
    pub(super) session: [u8; 16],
    pub(super) serial: u32,
}

/// One COMPOUND under construction: the operations after SEQUENCE.
#[derive(Default)]
pub(super) struct Request {
    pub(super) body: Output,
    pub(super) ops: u32,
}

impl Request {
    pub(super) fn op(&mut self, code: u32) -> &mut Self {
        self.ops += 1;
        self.body.word(code);
        self
    }
    /// PUTROOTFH, then LOOKUP of each name in turn.
    pub(super) fn at(&mut self, path: &[&[u8]]) -> Result<&mut Self> {
        self.op(OP_PUTROOTFH);
        for name in path {
            self.op(OP_LOOKUP);
            self.body.opaque(name)?;
        }
        Ok(self)
    }
    pub(super) fn fattr(&mut self, attr: u32, value: &[u8]) -> Result<()> {
        let words = bitmap_of(attr);
        self.body
            .word(u32::try_from(words.len()).map_err(|_| BAD_XDR)?);
        self.body.words(&words);
        Ok(self.body.opaque(value)?)
    }
    pub(super) fn getattr(&mut self, attr: u32) -> Result<&mut Self> {
        let words = bitmap_of(attr);
        self.op(OP_GETATTR)
            .body
            .word(u32::try_from(words.len()).map_err(|_| BAD_XDR)?);
        self.body.words(&words);
        Ok(self)
    }
    pub(super) fn named(&mut self, code: u32, name: &[u8]) -> Result<&mut Self> {
        self.op(code);
        self.body.opaque(name)?;
        Ok(self)
    }
    pub(super) fn setattr_mode(&mut self, mode: u32) -> Result<&mut Self> {
        self.op(OP_SETATTR);
        self.body.words(&[0; 4]); // anonymous stateid: no size is set
        self.fattr(ATTR_MODE, &mode.to_be_bytes())?;
        Ok(self)
    }
    pub(super) fn create_dir(&mut self, name: &[u8], mode: Option<u32>) -> Result<&mut Self> {
        self.op(OP_CREATE).body.word(NF4DIR);
        self.body.opaque(name)?;
        match mode {
            Some(m) => self.fattr(ATTR_MODE, &m.to_be_bytes())?,
            None => self.body.words(&[0, 0]),
        }
        Ok(self)
    }
    pub(super) fn readdir(&mut self, cookie: u64, verifier: u64) -> &mut Self {
        self.op(OP_READDIR);
        self.body.quad(cookie);
        self.body.quad(verifier);
        self.body.words(&[4096, 4096, 0]);
        self
    }
}

/// Results of one COMPOUND, after SEQUENCE.
pub(super) struct Reply {
    pub(super) status: u32,
    pub(super) rest: Vec<u8>,
}

impl Reply {
    pub(super) fn results(&self) -> Input<'_> {
        Input(&self.rest)
    }
    /// The next result must be `code` and OK; returns the reader after it.
    pub(super) fn ok(x: &mut Input<'_>, code: u32) -> Result<()> {
        assert_eq!(x.word()?, code, "result opcode");
        assert_eq!(x.word()?, 0, "operation {code} failed");
        Ok(())
    }
    pub(super) fn skip_path(x: &mut Input<'_>, names: usize) -> Result<()> {
        Self::ok(x, OP_PUTROOTFH)?;
        for _ in 0..names {
            Self::ok(x, OP_LOOKUP)?;
        }
        Ok(())
    }
    pub(super) fn getattr(x: &mut Input<'_>) -> Result<Vec<u8>> {
        Self::ok(x, OP_GETATTR)?;
        let n = x.word()?;
        for _ in 0..n {
            x.word()?;
        }
        Ok(x.opaque(usize::MAX)?.to_vec())
    }
    pub(super) fn cinfo(x: &mut Input<'_>) -> Result<(bool, u64, u64)> {
        Ok((x.word()? != 0, x.quad()?, x.quad()?))
    }
}

impl<'a> Wire<'a> {
    pub(super) fn new(f: &'a Fixture) -> Result<Self> {
        let (session, client) = f.sized_session(256, 8192, 65536)?;
        f.export.reclaim_completed(client)?;
        Ok(Self {
            f,
            session,
            serial: 1,
        })
    }
    /// A client whose channels carry `request` and `response` bytes.
    pub(super) fn sized(f: &'a Fixture, request: u32, response: u32) -> Result<Self> {
        let (session, client) = f.sized_session(256, request, response)?;
        f.export.reclaim_completed(client)?;
        Ok(Self {
            f,
            session,
            serial: 1,
        })
    }
    pub(super) fn send(&mut self, req: &Request) -> Result<Reply> {
        let mut x = Output::default();
        x.words(&[0, 1, 1 + req.ops, 53]);
        x.0.extend_from_slice(&self.session);
        x.words(&[self.serial, 0, 0, 0]);
        x.0.extend_from_slice(&req.body.0);
        self.serial += 1;
        let out = self.f.dispatch(&x)?;
        let mut r = Input(&out.0);
        r.take(28)?;
        let status = r.word()?;
        r.opaque(1024)?;
        r.word()?;
        r.take(SEQUENCE_RESULT)?;
        Ok(Reply {
            status,
            rest: r.0.to_vec(),
        })
    }
}

fn quad(bytes: &[u8]) -> Result<u64> {
    Ok(Input(bytes).quad()?)
}

// RFC 8881 §5.8.1.4: change is "a value created by the server that the client
// can use to determine if file data, directory contents, or attributes of the
// object have been modified." So after any modification of a file's
// attributes (SETATTR, a new hard link, an unlink of one name) the file's
// change differs from the value read just before, and after any modification
// of a directory's contents (CREATE, LINK, REMOVE) the directory's differs.
// All of it happens within microseconds, far inside one clock tick of any
// timestamp-backed counter.
#[test]
fn na_14a_change_advances_for_every_kind_of_modification_within_one_tick() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"x")?;
    let mut w = Wire::new(&f)?;
    let v: &[u8] = b"v000";
    for round in 0..16u32 {
        // (what changes, path of the observed object, the modification)
        type Act<'a> = dyn Fn(&mut Request) -> Result<()> + 'a;
        let steps: [(&str, &[&[u8]], &Act<'_>); 5] = [
            ("SETATTR mode", &[v, b"f"], &|r| {
                r.at(&[v, b"f"])?.setattr_mode(0o600 + (round & 1) * 0o44)?;
                Ok(())
            }),
            ("LINK (file link count)", &[v, b"f"], &|r| {
                r.at(&[v, b"f"])?.op(OP_SAVEFH);
                r.at(&[v])?.named(OP_LINK, b"g")?;
                Ok(())
            }),
            ("REMOVE of one name (file attributes)", &[v, b"f"], &|r| {
                r.at(&[v])?.named(OP_REMOVE, b"g")?;
                Ok(())
            }),
            ("CREATE (directory contents)", &[v], &|r| {
                r.at(&[v])?.create_dir(b"d", None)?;
                Ok(())
            }),
            ("REMOVE (directory contents)", &[v], &|r| {
                r.at(&[v])?.named(OP_REMOVE, b"d")?;
                Ok(())
            }),
        ];
        for (what, path, act) in steps {
            let mut req = Request::default();
            req.at(path)?.getattr(ATTR_CHANGE)?;
            act(&mut req)?;
            req.at(path)?.getattr(ATTR_CHANGE)?;
            let reply = w.send(&req)?;
            assert_eq!(reply.status, 0, "round {round}: {what}");
            let mut x = reply.results();
            Reply::skip_path(&mut x, path.len())?;
            let before = quad(&Reply::getattr(&mut x)?)?;
            // The modification's own results are not needed; the two GETATTRs
            // are the last two results, so read the final one from the tail.
            let tail = reply
                .rest
                .get(reply.rest.len().saturating_sub(28)..)
                .ok_or(BAD_XDR)?;
            let mut t = Input(tail);
            let after = quad(&Reply::getattr(&mut t)?)?;
            assert_ne!(before, after, "round {round}: {what} did not move change");
        }
    }
    Ok(())
}

// RFC 8881 §6.2.4: "A server MUST NOT return bits other than those defined
// above in a GETATTR or READDIR operation, and it MUST return NFS4ERR_INVAL
// if bits other than those defined above are set in a SETATTR, CREATE, OPEN,
// VERIFY, or NVERIFY operation." Defined bits are the twelve of 0xfff. All
// four non-OPEN operations refuse, and the refused CREATE leaves no object.
#[test]
fn na_12_undefined_mode_bits_are_inval_in_setattr_create_verify_nverify() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"x")?;
    let mode_before = fs::metadata(f.root.join("f"))?.mode() & 0o7777;
    let mut w = Wire::new(&f)?;
    let v: &[u8] = b"v000";
    for bad in [
        0x1000u32,
        0x8000_0000,
        0xffff_f000 | 0o644,
        0x1000 | MODE4_DEFINED,
    ] {
        let mut set = Request::default();
        set.at(&[v, b"f"])?.setattr_mode(bad)?;
        let mut verify = Request::default();
        verify.at(&[v, b"f"])?.op(OP_VERIFY);
        verify.fattr(ATTR_MODE, &bad.to_be_bytes())?;
        let mut nverify = Request::default();
        nverify.at(&[v, b"f"])?.op(OP_NVERIFY);
        nverify.fattr(ATTR_MODE, &bad.to_be_bytes())?;
        let mut create = Request::default();
        create.at(&[v])?.create_dir(b"nd", Some(bad))?;
        for (label, req) in [
            ("SETATTR", &set),
            ("VERIFY", &verify),
            ("NVERIFY", &nverify),
            ("CREATE", &create),
        ] {
            assert_eq!(w.send(req)?.status, STATUS_INVAL, "{label} {bad:#x}");
        }
        assert!(!f.root.join("nd").exists(), "refused CREATE made {bad:#x}");
    }
    // The refused SETATTRs never touched the file's own mode.
    assert_eq!(fs::metadata(f.root.join("f"))?.mode() & 0o7777, mode_before);
    Ok(())
}

/// (verifier, [(cookie, name)]) of a READDIR page.
type Listing = (u64, Vec<(u64, Vec<u8>)>);

fn readdir(
    w: &mut Wire<'_>,
    cookie: u64,
    verifier: u64,
) -> Result<std::result::Result<Listing, u32>> {
    let mut req = Request::default();
    req.at(&[b"v000"])?.readdir(cookie, verifier);
    let reply = w.send(&req)?;
    if reply.status != 0 {
        return Ok(Err(reply.status));
    }
    let mut x = reply.results();
    Reply::skip_path(&mut x, 1)?;
    Reply::ok(&mut x, OP_READDIR)?;
    let verifier = x.quad()?;
    let mut entries = Vec::new();
    while x.word()? == 1 {
        let cookie = x.quad()?;
        let name = x.opaque(usize::MAX)?.to_vec();
        let n = x.word()?;
        for _ in 0..n {
            x.word()?;
        }
        x.opaque(usize::MAX)?;
        entries.push((cookie, name));
    }
    Ok(Ok((verifier, entries)))
}

// RFC 8881 §18.23.3: "The request's cookieverf field should be set to 0 zero)
// when the request's cookie field is zero (first read of the directory)...
// If the server determines that the cookieverf is no longer valid for the
// directory, the error NFS4ERR_NOT_SAME must be returned." and "For READDIR
// arguments, cookie values of one and two SHOULD NOT be used, and for READDIR
// results, cookie values of zero, one, and two SHOULD NOT be returned."
// The RFC names no status for cookie 0 with a nonzero verifier or for cookies
// 1 and 2 as arguments: the server may serve a full listing or refuse with a
// listed READDIR status (NOT_SAME, BAD_COOKIE, INVAL); a partial listing, and
// handing out the reserved cookies, are never right.
#[test]
fn nr_03_04_readdir_cookie_zero_with_a_verifier_and_reserved_cookies() -> Result<()> {
    let f = Fixture::new()?;
    for n in ["a", "b", "c", "d"] {
        fs::write(f.root.join(n), b"x")?;
    }
    let mut w = Wire::new(&f)?;
    let allowed = [STATUS_NOT_SAME, STATUS_BAD_COOKIE, STATUS_INVAL];
    let (verifier, first) = readdir(&mut w, 0, 0)?.ok().ok_or(BAD_XDR)?;
    let mut names: Vec<_> = first.iter().map(|(_, n)| n.clone()).collect();
    names.sort();
    assert_eq!(names, [b"a", b"b", b"c", b"d"].map(|n| n.to_vec()));
    assert!(
        first.iter().all(|(c, _)| *c > 2),
        "reserved cookie returned"
    );
    for v in [verifier, verifier ^ 1, 1, u64::MAX] {
        match readdir(&mut w, 0, v)? {
            Ok((_, list)) => {
                let mut got: Vec<_> = list.iter().map(|(_, n)| n.clone()).collect();
                got.sort();
                assert_eq!(got, names, "cookie 0, verifier {v:#x}: partial listing");
            }
            Err(s) => assert!(allowed.contains(&s), "cookie 0, verifier {v:#x}: {s}"),
        }
    }
    for cookie in [1u64, 2] {
        match readdir(&mut w, cookie, verifier)? {
            Ok((_, list)) => {
                for (c, n) in &list {
                    assert!(names.contains(n), "cookie {cookie}: invented entry {n:?}");
                    assert!(*c > 2, "reserved cookie {c} returned");
                }
            }
            Err(s) => assert!(allowed.contains(&s), "cookie {cookie}: {s}"),
        }
    }
    Ok(())
}

// RFC 8881 §3.3.8: change_info4 is used with CREATE, LINK, OPEN, REMOVE and
// RENAME "to let the client know the value of the change attribute for the
// directory in which the target file system object resides". §10.8.1: when
// the values are atomic, "the client can simply compare the after value of
// the change attribute from one operation on a directory with the before
// value on the subsequent operation modifying that directory. When these are
// equal, the client is assured that no other client is modifying the
// directory"; §18.9.3: "the server will indicate if the before and after
// change attributes were obtained atomically with respect to the link
// creation." For a serialized CREATE, LINK, REMOVE sequence: after differs
// from before, and (when flagged atomic) before is the change GETATTR reported
// last, after is what GETATTR reports next, so each before equals the
// previous after.
#[test]
fn nc_04_change_info_chains_and_matches_getattr_when_flagged_atomic() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"x")?;
    let mut w = Wire::new(&f)?;
    let v: &[u8] = b"v000";
    let dir_change = |w: &mut Wire<'_>| -> Result<u64> {
        let mut req = Request::default();
        req.at(&[v])?.getattr(ATTR_CHANGE)?;
        let reply = w.send(&req)?;
        let mut x = reply.results();
        Reply::skip_path(&mut x, 1)?;
        quad(&Reply::getattr(&mut x)?)
    };
    let mut previous = dir_change(&mut w)?;
    for label in ["CREATE", "LINK", "REMOVE"] {
        let mut req = Request::default();
        match label {
            "CREATE" => {
                req.at(&[v])?.create_dir(b"d", None)?;
            }
            "LINK" => {
                req.at(&[v, b"f"])?.op(OP_SAVEFH);
                req.at(&[v])?.named(OP_LINK, b"g")?;
            }
            _ => {
                req.at(&[v])?.named(OP_REMOVE, b"g")?;
            }
        }
        let reply = w.send(&req)?;
        assert_eq!(reply.status, 0, "{label}");
        let mut x = reply.results();
        let code = match label {
            "CREATE" => OP_CREATE,
            "LINK" => OP_LINK,
            _ => OP_REMOVE,
        };
        if label == "LINK" {
            Reply::skip_path(&mut x, 2)?;
            Reply::ok(&mut x, OP_SAVEFH)?;
            Reply::skip_path(&mut x, 1)?;
        } else {
            Reply::skip_path(&mut x, 1)?;
        }
        Reply::ok(&mut x, code)?;
        let (atomic, before, after) = Reply::cinfo(&mut x)?;
        assert_ne!(before, after, "{label}: directory change did not move");
        let seen = dir_change(&mut w)?;
        if atomic {
            assert_eq!(
                before, previous,
                "{label}: before is not the previous after"
            );
            assert_eq!(after, seen, "{label}: after is not the directory's change");
        }
        previous = seen;
    }
    Ok(())
}

// RFC 8881 §18.9.3: "The existing file and the target directory must reside
// within the same file system on the server." and §15.1.2.7: a filehandle for
// an object this server does not have is NFS4ERR_STALE. A client holding
// another export's handle cannot make it the saved handle: PUTFH refuses it,
// the COMPOUND stops, and no name for the other export's data appears here.
#[test]
fn nl_28_link_of_another_exports_file_creates_nothing_in_either_export() -> Result<()> {
    let f = Fixture::new()?;
    let other = Fixture::new()?;
    fs::write(other.root.join("f"), b"payload")?;
    let mut other_wire = Wire::new(&other)?;
    let mut fetch = Request::default();
    fetch.at(&[b"v000", b"f"])?.op(OP_GETFH);
    let fetched = other_wire.send(&fetch)?;
    let mut x = fetched.results();
    Reply::skip_path(&mut x, 2)?;
    Reply::ok(&mut x, OP_GETFH)?;
    let foreign = x.opaque(usize::MAX)?.to_vec();
    let mut w = Wire::new(&f)?;
    let mut req = Request::default();
    req.op(OP_PUTFH).body.opaque(&foreign)?;
    req.op(OP_SAVEFH);
    req.at(&[b"v000"])?.named(OP_LINK, b"stolen")?;
    let reply = w.send(&req)?;
    assert_ne!(reply.status, 0, "COMPOUND with a foreign handle succeeded");
    assert!(!f.root.join("stolen").exists());
    assert_eq!(fs::metadata(other.root.join("f"))?.nlink(), 1);
    Ok(())
}

use crate::seam;
use crate::status::{NOENT, STALE};

const OP_LOOKUPP: u32 = 16;
const OP_SECINFO_NO_NAME: u32 = 52;
/// RFC 8881 §18.45.1: secinfo_style4 SECINFO_STYLE4_PARENT.
const SECINFO_STYLE4_PARENT: u32 = 1;

/// A scratch tree beside the export: `out/secret` is outside the export, and
/// `dest` is the export's own parent directory. Removed on drop.
struct Beside {
    out: PathBuf,
    moved_to_parent: PathBuf,
}

impl Drop for Beside {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.out);
        let _ = fs::remove_dir_all(&self.moved_to_parent);
    }
}

// NL-25. RFC 8881 §18.14.3 (LOOKUPP): "If there is no parent directory, an
// NFS4ERR_NOENT error must be returned." RFC 8881 §15.1.2.7: NFS4ERR_STALE is
// "A current or saved filehandle value ... refers to an object that no longer
// exists" in this file system. The host renames a directory out of the export
// (first to a sibling tree, then to the export's own parent) after PUTFH
// resolved it and before the next operation of the same COMPOUND. LOOKUPP and
// SECINFO_NO_NAME(PARENT) then have no parent inside the export and must
// answer NOENT or STALE, the COMPOUND must stop there (no later GETFH runs),
// and nothing outside the export is touched. The move happens between
// operations through the `crate::seam` hook, the only way to hit this window.
#[test]
fn nl_25_parent_of_a_directory_moved_out_mid_compound_is_noent_or_stale() -> Result<()> {
    let tag = u64::from_be_bytes(random()?);
    for (round, to_export_parent) in [false, true].into_iter().enumerate() {
        for code in [OP_LOOKUPP, OP_SECINFO_NO_NAME] {
            let f = Fixture::new()?;
            let tmp = f.root.parent().ok_or(BAD_XDR)?.to_path_buf();
            let beside = Beside {
                out: tmp.join(format!("glidenfs-nl25-out-{tag:x}-{round}-{code}")),
                moved_to_parent: tmp.join(format!("glidenfs-nl25-kid-{tag:x}-{round}-{code}")),
            };
            fs::create_dir_all(&beside.out)?;
            fs::write(beside.out.join("secret"), b"secret")?;
            fs::create_dir_all(f.root.join("a/kid"))?;
            let mut w = Wire::new(&f)?;
            let mut fetch = Request::default();
            fetch.at(&[b"v000", b"a", b"kid"])?.op(OP_GETFH);
            let fetched = w.send(&fetch)?;
            let mut x = fetched.results();
            Reply::skip_path(&mut x, 3)?;
            Reply::ok(&mut x, OP_GETFH)?;
            let kid = x.opaque(usize::MAX)?.to_vec();

            let (from, to) = (
                f.root.join("a/kid"),
                if to_export_parent {
                    beside.moved_to_parent.clone()
                } else {
                    beside.out.join("kid")
                },
            );
            // Operation 1 (0-based; SEQUENCE is 0) is PUTFH.
            let _armed = seam::arm(1, move || {
                let _ = fs::rename(from, to);
            });
            let mut req = Request::default();
            req.op(OP_PUTFH).body.opaque(&kid)?;
            req.op(code);
            if code == OP_SECINFO_NO_NAME {
                req.body.word(SECINFO_STYLE4_PARENT);
            }
            req.op(OP_GETFH);
            let reply = w.send(&req)?;
            assert!(
                !f.root.join("a/kid").exists(),
                "round {round} op {code}: the host move did not happen"
            );
            assert!(
                [NOENT.0, STALE.0].contains(&reply.status),
                "round {round} op {code}: want NOENT or STALE, got {}",
                reply.status
            );
            // PUTFH ok, then the refused op; GETFH never ran.
            let mut r = reply.results();
            Reply::ok(&mut r, OP_PUTFH)?;
            assert_eq!(r.word()?, code, "round {round}: refused op");
            assert_eq!(r.word()?, reply.status);
            assert!(
                r.0.is_empty(),
                "round {round} op {code}: ran past the error"
            );
            assert_eq!(fs::read(beside.out.join("secret"))?, b"secret");
            assert_eq!(
                fs::read_dir(&beside.out)?.count(),
                1 + usize::from(!to_export_parent)
            );
        }
    }
    Ok(())
}

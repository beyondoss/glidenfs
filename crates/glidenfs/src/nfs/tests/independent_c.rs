//! Independent RFC 8881 tests, third wave (tests-lin2c lane), driven over the
//! COMPOUND wire format. Each expectation was written from the quoted RFC
//! sentence before the production code for that behaviour was read.
use super::independent_b::{Reply, Request, Wire};
use super::*;
use crate::volume::ext4::Ext4;
use std::os::unix::fs::MetadataExt;
use std::process::Command;

const OP_GETFH: u32 = 10;
const OP_LOOKUPP: u32 = 16;
const OP_NVERIFY: u32 = 17;
const OP_PUTFH: u32 = 22;
const OP_PUTPUBFH: u32 = 23;
const OP_READ: u32 = 25;
const OP_RENAME: u32 = 29;
const OP_SAVEFH: u32 = 32;
const OP_SETATTR: u32 = 34;
const OP_VERIFY: u32 = 37;
const OP_WRITE: u32 = 38;
const OP_GETATTR: u32 = 9;
const OP_ILLEGAL: u32 = 10044;
/// RFC 8881 §5.6 Table 4/5: attribute numbers used below.
const ATTR_SUPPORTED: u32 = 0;
const ATTR_MAXREAD: u32 = 30;
const ATTR_MAXWRITE: u32 = 31;
const ATTR_OWNER: u32 = 36;
const ATTR_OWNER_GROUP: u32 = 37;
/// RFC 8881 §15.1: statuses these tests expect.
const STATUS_ACCESS: u32 = 13;
const STATUS_STALE: u32 = 70;
const STATUS_BADHANDLE: u32 = 10001;
const STATUS_SAME: u32 = 10009;
const STATUS_MOVED: u32 = 10019;
const STATUS_NOT_SAME: u32 = 10027;
const STATUS_BADXDR: u32 = 10036;
const STATUS_BADOWNER: u32 = 10039;
const STATUS_BADCHAR: u32 = 10040;
const STATUS_INVAL: u32 = 22;
/// RFC 8881 §14.2.1: NFS4_FHSIZE.
const NFS4_FHSIZE: usize = 128;
const V: &[u8] = b"v000";

fn getfh(w: &mut Wire<'_>, path: &[&[u8]]) -> Result<Vec<u8>> {
    let mut req = Request::default();
    req.at(path)?.op(OP_GETFH);
    let reply = w.send(&req)?;
    assert_eq!(reply.status, 0, "GETFH {path:?}");
    let mut x = reply.results();
    Reply::skip_path(&mut x, path.len())?;
    Reply::ok(&mut x, OP_GETFH)?;
    Ok(x.opaque(usize::MAX)?.to_vec())
}

/// PUTFH `fh`, then `op`'s opcode; the COMPOUND status.
fn putfh_then(w: &mut Wire<'_>, fh: &[u8], op: u32) -> Result<u32> {
    let mut req = Request::default();
    req.op(OP_PUTFH).body.opaque(fh)?;
    req.op(op);
    if op == OP_GETATTR {
        req.body.words(&[1, 1 << 1]);
    }
    Ok(w.send(&req)?.status)
}

/// (returned bitmap words, value bytes) of a GETATTR result.
fn attrs(x: &mut Input<'_>) -> Result<(Vec<u32>, Vec<u8>)> {
    Reply::ok(x, OP_GETATTR)?;
    let n = x.word()?;
    let mut map = Vec::new();
    for _ in 0..n {
        map.push(x.word()?);
    }
    Ok((map, x.opaque(usize::MAX)?.to_vec()))
}

fn has(map: &[u32], bit: u32) -> bool {
    map.get((bit / 32) as usize)
        .is_some_and(|w| w & (1 << (bit % 32)) != 0)
}

fn getattr_bits(req: &mut Request, bits: &[u32]) -> Result<()> {
    let mut words = vec![0u32; bits.iter().max().map_or(1, |m| (m / 32 + 1) as usize)];
    for b in bits {
        if let Some(w) = words.get_mut((b / 32) as usize) {
            *w |= 1 << (b % 32);
        }
    }
    req.op(OP_GETATTR)
        .body
        .word(u32::try_from(words.len()).map_err(|_| BAD_XDR)?);
    req.body.words(&words);
    Ok(())
}

fn getattr_of(w: &mut Wire<'_>, path: &[&[u8]], bits: &[u32]) -> Result<(Vec<u32>, Vec<u8>)> {
    let mut req = Request::default();
    req.at(path)?;
    getattr_bits(&mut req, bits)?;
    let reply = w.send(&req)?;
    assert_eq!(reply.status, 0, "GETATTR {bits:?} of {path:?}");
    let mut x = reply.results();
    Reply::skip_path(&mut x, path.len())?;
    attrs(&mut x)
}

// RFC 8881 §18.20.3: "The public filehandle and the root filehandle
// (represented by the PUTROOTFH operation) SHOULD be equivalent. If the public
// and root filehandles are not equivalent, then the directory corresponding to
// the public filehandle MUST be a descendant of the directory corresponding to
// the root filehandle." The handle PUTPUBFH sets is the root's, or the root is
// reachable from it by LOOKUPP.
#[test]
fn nf_04_the_public_filehandle_is_the_root_or_a_descendant_of_it() -> Result<()> {
    let f = Fixture::new()?;
    let mut w = Wire::new(&f)?;
    let root = getfh(&mut w, &[])?;
    let mut req = Request::default();
    req.op(OP_PUTPUBFH).op(OP_GETFH);
    let reply = w.send(&req)?;
    assert_eq!(reply.status, 0);
    let mut x = reply.results();
    Reply::ok(&mut x, OP_PUTPUBFH)?;
    Reply::ok(&mut x, OP_GETFH)?;
    let mut current = x.opaque(usize::MAX)?.to_vec();
    let mut steps = 0;
    while current != root {
        assert!(steps < 8, "the public filehandle does not lead to the root");
        let mut up = Request::default();
        up.op(OP_PUTFH).body.opaque(&current)?;
        up.op(OP_LOOKUPP).op(OP_GETFH);
        let reply = w.send(&up)?;
        assert_eq!(reply.status, 0, "LOOKUPP from the public filehandle");
        let mut x = reply.results();
        Reply::ok(&mut x, OP_PUTFH)?;
        Reply::ok(&mut x, OP_LOOKUPP)?;
        Reply::ok(&mut x, OP_GETFH)?;
        current = x.opaque(usize::MAX)?.to_vec();
        steps += 1;
    }
    Ok(())
}

// RFC 8881 §15.1.2.1: "NFS4ERR_BADHANDLE: The filehandle failed internal
// consistency checks." and §15.1.2.7 NFS4ERR_STALE "The filehandle ... no
// longer exists". §4.2.1: handles are opaque to the client, so a handle the
// server never issued (a real one with any byte changed, or one longer than
// NFS4_FHSIZE = 128, §14.2.1) cannot be used: PUTFH or the operation after it
// answers BADHANDLE or STALE (BADXDR for the over-long one, which does not
// decode, §14.2.1), never OK.
#[test]
fn nf_08_a_handle_the_server_never_issued_is_never_accepted() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"x")?;
    let mut w = Wire::new(&f)?;
    let good = getfh(&mut w, &[V, b"f"])?;
    assert_eq!(putfh_then(&mut w, &good, OP_GETATTR)?, 0, "control");
    let refusal = [STATUS_BADHANDLE, STATUS_STALE];
    for i in 0..good.len() {
        for flip in [0x01u8, 0x80] {
            let mut bad = good.clone();
            if let Some(b) = bad.get_mut(i) {
                *b ^= flip;
            }
            let s = putfh_then(&mut w, &bad, OP_GETATTR)?;
            assert!(refusal.contains(&s), "byte {i} ^ {flip:#x}: status {s}");
        }
    }
    for len in [1usize, NFS4_FHSIZE + 1, 4 * NFS4_FHSIZE] {
        let Ok(s) = putfh_then(&mut w, &vec![0x5a; len], OP_GETATTR) else {
            assert!(len > NFS4_FHSIZE, "an in-range length failed to decode");
            continue; // an RPC-level decode error (§14.2.1)
        };
        assert!(
            [STATUS_BADHANDLE, STATUS_STALE, STATUS_BADXDR].contains(&s),
            "length {len}: status {s}"
        );
    }
    Ok(())
}

// RFC 8881 §4.2.1: "If two filehandles from the same server are equal, they
// MUST refer to the same file." Also, a handle given for an object is
// "persistent" (§4.2.1, FH4_PERSISTENT): asking again returns the same bytes.
// Over three hundred names (files, directories, hard links) every pair of
// equal handles is one backing object.
#[test]
fn nf_12_equal_handles_refer_to_the_same_file() -> Result<()> {
    let f = Fixture::new()?;
    let mut names: Vec<String> = Vec::new();
    for i in 0..200u8 {
        fs::write(f.root.join(format!("f{i}")), [i])?;
        names.push(format!("f{i}"));
    }
    for i in 0..60 {
        fs::hard_link(f.root.join(format!("f{i}")), f.root.join(format!("l{i}")))?;
        names.push(format!("l{i}"));
    }
    for i in 0..60 {
        fs::create_dir(f.root.join(format!("d{i}")))?;
        names.push(format!("d{i}"));
    }
    let mut w = Wire::new(&f)?;
    let mut seen: std::collections::HashMap<Vec<u8>, (u64, u64)> = Default::default();
    for name in &names {
        let fh = getfh(&mut w, &[V, name.as_bytes()])?;
        assert_eq!(fh, getfh(&mut w, &[V, name.as_bytes()])?, "{name} changed");
        let meta = fs::metadata(f.root.join(name))?;
        let object = (meta.dev(), meta.ino());
        if let Some(previous) = seen.insert(fh, object) {
            assert_eq!(previous, object, "{name}: equal handles, different files");
        }
    }
    Ok(())
}

// RFC 8881 §4.2.1: a handle "is the same for the life of the object" on the
// server that issued it, and §15.1.2.7: a handle for an object this server
// does not have is NFS4ERR_STALE (or BADHANDLE if it fails the consistency
// checks, §15.1.2.1). A client holding another export's handles (a file, a
// directory, the export directory) cannot use any of them here: no operation
// after PUTFH succeeds, and the control handle of this export still works.
#[test]
fn nf_30_another_exports_handles_never_resolve() -> Result<()> {
    let f = Fixture::new()?;
    let other = Fixture::new()?;
    fs::write(f.root.join("f"), b"mine")?;
    fs::write(other.root.join("f"), b"theirs")?;
    fs::create_dir(other.root.join("d"))?;
    let mut mine = Wire::new(&f)?;
    let mut theirs = Wire::new(&other)?;
    let control = getfh(&mut mine, &[V, b"f"])?;
    assert_eq!(putfh_then(&mut mine, &control, OP_GETATTR)?, 0);
    for path in [&[V, b"f"][..], &[V, b"d"], &[V]] {
        let foreign = getfh(&mut theirs, path)?;
        for op in [OP_GETATTR, OP_GETFH, OP_LOOKUPP, OP_SAVEFH] {
            let s = putfh_then(&mut mine, &foreign, op)?;
            assert!(
                [STATUS_STALE, STATUS_BADHANDLE].contains(&s),
                "{path:?} op {op}: status {s}"
            );
        }
    }
    Ok(())
}

// RFC 8881 §18.13.3 (LOOKUP): "NFS4ERR_ACCESS ... the current filehandle is a
// directory and the user lacks search permission" (§15.2 LOOKUP error list
// carries NFS4ERR_ACCESS). A directory without search permission for anybody
// answers ACCESS for an existing name, and NOENT is not leaked either.
#[test]
fn nl_10_lookup_in_a_search_denied_directory_is_access() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new()?;
    let d = f.root.join("d");
    fs::create_dir(&d)?;
    fs::write(d.join("f"), b"x")?;
    let mut w = Wire::new(&f)?;
    fs::set_permissions(&d, fs::Permissions::from_mode(0o000))?;
    let mut req = Request::default();
    req.at(&[V, b"d"])?.named(15, b"f")?;
    let found = w.send(&req)?.status;
    let mut req = Request::default();
    req.at(&[V, b"d"])?.named(15, b"missing")?;
    let missing = w.send(&req)?.status;
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755))?;
    assert_eq!(found, STATUS_ACCESS, "existing name");
    assert_eq!(missing, STATUS_ACCESS, "absent name must not be told apart");
    Ok(())
}

fn string_attr(s: &[u8]) -> Result<Vec<u8>> {
    let mut out = Output::default();
    out.opaque(s)?;
    Ok(out.0)
}

fn setattr_attr(w: &mut Wire<'_>, path: &[&[u8]], attr: u32, value: &[u8]) -> Result<u32> {
    let mut req = Request::default();
    req.at(path)?.op(OP_SETATTR);
    req.body.words(&[0; 4]);
    req.fattr(attr, value)?;
    Ok(w.send(&req)?.status)
}

// RFC 8881 §5.9: "Servers that do not provide support for all possible
// values of the owner and owner_group attributes SHOULD return an error
// (NFS4ERR_BADOWNER) when a string is presented that has no translation ...
// When a server does accept an owner or owner_group value as valid on a
// SETATTR ..., it is promising to return that same string when a query is
// made for that owner." So an unknowable principal is either BADOWNER or
// accepted and then reported back verbatim (never silently mapped to another
// id), and the string GETATTR returned for the file is accepted back.
#[test]
fn na_11_unmappable_owner_strings_are_badowner_and_returned_ones_round_trip() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"x")?;
    let before = fs::metadata(f.root.join("f"))?;
    let mut w = Wire::new(&f)?;
    for attr in [ATTR_OWNER, ATTR_OWNER_GROUP] {
        let (_, value) = getattr_of(&mut w, &[V, b"f"], &[attr])?;
        let mut x = Input(&value);
        let name = x.opaque(usize::MAX)?.to_vec();
        assert_eq!(
            setattr_attr(&mut w, &[V, b"f"], attr, &value)?,
            0,
            "{attr}: the string GETATTR returned ({name:?}) is refused"
        );
        let bad = string_attr(b"no-such-principal@nowhere.invalid")?;
        let s = setattr_attr(&mut w, &[V, b"f"], attr, &bad)?;
        if s == 0 {
            let (_, kept) = getattr_of(&mut w, &[V, b"f"], &[attr])?;
            assert_eq!(kept, bad, "attr {attr}: accepted but reported differently");
        } else {
            assert_eq!(s, STATUS_BADOWNER, "attr {attr}");
            let after = fs::metadata(f.root.join("f"))?;
            assert_eq!((before.uid(), before.gid()), (after.uid(), after.gid()));
        }
    }
    Ok(())
}

// RFC 8881 §5.8.2.20 maxread: "Maximum amount of data the READ operation will
// return for this object." §5.8.2.21 maxwrite: "Maximum amount of data the
// WRITE operation will accept for this object." A client sizing a request by
// those attributes, on a channel that can carry it, is served in full: a WRITE
// of maxwrite bytes is accepted completely and a READ of maxread bytes of a
// file that long returns that many bytes.
#[test]
fn na_22_a_request_of_the_advertised_maximum_size_is_served() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"")?;
    let mut w = Wire::sized(&f, 69_632, 69_632)?;
    let (map, value) = getattr_of(&mut w, &[V, b"f"], &[ATTR_MAXREAD, ATTR_MAXWRITE])?;
    assert!(has(&map, ATTR_MAXREAD) && has(&map, ATTR_MAXWRITE));
    let mut x = Input(&value);
    let (maxread, maxwrite) = (x.quad()?, x.quad()?);
    assert!(maxread > 0 && maxwrite > 0);
    let write = usize::try_from(maxwrite).map_err(|_| BAD_XDR)?;
    let read = usize::try_from(maxread).map_err(|_| BAD_XDR)?;
    let data: Vec<u8> = (0..write.max(read))
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let mut req = Request::default();
    req.at(&[V, b"f"])?.op(OP_WRITE);
    req.body.words(&[0; 4]);
    req.body.quad(0);
    req.body.word(2); // FILE_SYNC4
    req.body.opaque(data.get(..write).ok_or(BAD_XDR)?)?;
    let reply = w.send(&req)?;
    assert_eq!(reply.status, 0, "WRITE of maxwrite bytes");
    let mut x = reply.results();
    Reply::skip_path(&mut x, 2)?;
    Reply::ok(&mut x, OP_WRITE)?;
    assert_eq!(usize::try_from(x.word()?).map_err(|_| BAD_XDR)?, write);
    if read > write {
        fs::write(f.root.join("f"), &data)?;
    }
    let mut req = Request::default();
    req.at(&[V, b"f"])?.op(OP_READ);
    req.body.words(&[0; 4]);
    req.body.quad(0);
    req.body.word(u32::try_from(read).map_err(|_| BAD_XDR)?);
    let reply = w.send(&req)?;
    assert_eq!(reply.status, 0, "READ of maxread bytes");
    let mut x = reply.results();
    Reply::skip_path(&mut x, 2)?;
    Reply::ok(&mut x, OP_READ)?;
    x.word()?; // eof
    assert_eq!(x.opaque(usize::MAX)?, data.get(..read).ok_or(BAD_XDR)?);
    Ok(())
}

// RFC 8881 §5.8.1.1: supported_attrs is "The bit vector which would retrieve
// all mandatory and recommended attributes that are supported for this
// object", and §18.7.3: attributes that are not supported are not returned.
// So for every object (the pseudo-root, the export directory, a file, a
// directory) a GETATTR of every attribute number returns OK, nothing outside
// supported_attrs, and every attribute mandatory in §5.6 Table 3 (supported_attrs,
// type, fh_expire_type, change, size, link_support, symlink_support,
// named_attr, fsid, unique_handles, lease_time, rdattr_error, filehandle).
// fs_locations (24), fs_status (61), change_policy (60) and fs_locations_info
// (67) are optional: whatever the answer, the server never needs MOVED (§11.2:
// a server without migration "never" returns it) for these requests.
#[test]
fn na_27_ms01_every_attribute_returned_is_one_supported_attrs_names() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"x")?;
    fs::create_dir(f.root.join("d"))?;
    let mut w = Wire::new(&f)?;
    // Write-only attributes (§5.6 Table 4, "W"): time_access_set 48,
    // time_modify_set 54, layout_hint 63, retention_set 70, retentevt_set 72,
    // mode_set_masked 74.
    let write_only = [48, 54, 63, 70, 72, 74];
    let readable: Vec<u32> = (0..=84).filter(|b| !write_only.contains(b)).collect();
    let mandatory = [0u32, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 19];
    for path in [&[][..], &[V], &[V, b"f"], &[V, b"d"]] {
        let (_, supported) = getattr_of(&mut w, path, &[ATTR_SUPPORTED])?;
        let mut x = Input(&supported);
        let n = x.word()?;
        let mut support = Vec::new();
        for _ in 0..n {
            support.push(x.word()?);
        }
        for bit in mandatory {
            assert!(has(&support, bit), "{path:?}: mandatory {bit} unsupported");
        }
        let mut req = Request::default();
        req.at(path)?;
        getattr_bits(&mut req, &readable)?;
        let reply = w.send(&req)?;
        for &bit in &readable {
            let mut one = Request::default();
            one.at(path)?;
            getattr_bits(&mut one, &[bit])?;
            assert_eq!(w.send(&one)?.status, 0, "{path:?} attribute {bit}");
        }
        assert_eq!(reply.status, 0, "{path:?}");
        let mut x = reply.results();
        Reply::skip_path(&mut x, path.len())?;
        let (returned, _) = attrs(&mut x)?;
        for &bit in &readable {
            if has(&returned, bit) {
                assert!(
                    has(&support, bit),
                    "{path:?}: {bit} returned, not supported"
                );
            }
        }
        for bit in mandatory {
            assert!(has(&returned, bit), "{path:?}: mandatory {bit} missing");
        }
        for bit in [24, 60, 61, 67] {
            let (returned, _) = getattr_of(&mut w, path, &[bit])?;
            assert!(!has(&returned, bit) || has(&support, bit), "{path:?} {bit}");
        }
    }
    // No namespace operation reports MOVED on this single-namespace server.
    let mut req = Request::default();
    req.at(&[V, b"d"])?.op(OP_LOOKUPP);
    assert_ne!(w.send(&req)?.status, STATUS_MOVED);
    Ok(())
}

// RFC 8881 §18.26.3 (RENAME): the operation must keep the namespace a tree.
// §15.2 lists no dedicated status for moving a directory under itself; the
// RFC-level requirement is that the operation does not succeed and the tree
// is untouched: "a" stays where it was, no "a2" appears beneath "a/b".
#[test]
fn nc_37_renaming_a_directory_into_its_own_subtree_is_refused_and_changes_nothing() -> Result<()> {
    let f = Fixture::new()?;
    fs::create_dir_all(f.root.join("a/b"))?;
    let mut w = Wire::new(&f)?;
    for target in [&[V, b"a"][..], &[V, b"a", b"b"]] {
        let mut req = Request::default();
        req.at(&[V])?.op(OP_SAVEFH);
        req.at(target)?.op(OP_RENAME);
        req.body.opaque(b"a")?;
        req.body.opaque(b"a2")?;
        let s = w.send(&req)?.status;
        assert_ne!(s, 0, "renamed a directory into itself via {target:?}");
        assert!(f.root.join("a/b").is_dir() && !f.root.join("a2").exists());
        assert!(!f.root.join("a/a2").exists() && !f.root.join("a/b/a2").exists());
    }
    Ok(())
}

/// VERIFY or NVERIFY of `attr` with `value` on the test file.
fn verify_with(w: &mut Wire<'_>, op: u32, attr: u32, value: &[u8]) -> Result<u32> {
    let mut req = Request::default();
    req.at(&[V, b"f"])?.op(op);
    req.fattr(attr, value)?;
    Ok(w.send(&req)?.status)
}

// RFC 8881 §18.31.3 (VERIFY): "The VERIFY operation is used to verify that
// attributes have the value ... compared with the attribute's current value:
// NFS4ERR_NOT_SAME if the attributes differ"; §18.15.3 (NVERIFY): "NFS4ERR_SAME
// if the values are the same, OK if they differ". For every attribute type
// the file has (type, change, size, fsid, fileid, mode, numlinks, owner,
// owner_group, space_used and the three times), its own current value is
// SAME, and the value with any one content byte changed is not the same: a
// differing value never reads OK in VERIFY, and NVERIFY of it is OK
// (NV-08: owner strings are compared as the strings GETATTR reports).
#[test]
fn nv_07_08_verify_and_nverify_compare_every_attribute_value_byte_for_byte() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("f"), b"payload")?;
    let mut w = Wire::new(&f)?;
    let attrs_under_test = [1u32, 3, 4, 8, 20, 33, 35, 36, 37, 45, 47, 52, 53];
    for attr in attrs_under_test {
        let (map, value) = getattr_of(&mut w, &[V, b"f"], &[attr])?;
        assert!(has(&map, attr), "attribute {attr} not returned");
        assert_eq!(
            verify_with(&mut w, OP_VERIFY, attr, &value)?,
            0,
            "{attr} VERIFY same"
        );
        assert_eq!(
            verify_with(&mut w, OP_NVERIFY, attr, &value)?,
            STATUS_SAME,
            "{attr} NVERIFY same"
        );
        let strings = attr == ATTR_OWNER || attr == ATTR_OWNER_GROUP;
        let content = if strings {
            4..4 + Input(&value).word()? as usize
        } else {
            0..value.len()
        };
        for i in content {
            for flip in [0x01u8, 0x80] {
                if strings && flip == 0x80 {
                    continue; // a non-ASCII byte is a different question (UTF-8)
                }
                let mut other = value.clone();
                if let Some(b) = other.get_mut(i) {
                    *b ^= flip;
                }
                let v = verify_with(&mut w, OP_VERIFY, attr, &other)?;
                assert!(
                    [STATUS_NOT_SAME, STATUS_INVAL, STATUS_BADOWNER].contains(&v),
                    "attr {attr} byte {i} ^ {flip:#x}: VERIFY status {v}"
                );
                if v == STATUS_NOT_SAME {
                    assert_eq!(
                        verify_with(&mut w, OP_NVERIFY, attr, &other)?,
                        0,
                        "attr {attr} byte {i}: NVERIFY of a different value"
                    );
                }
            }
        }
    }
    Ok(())
}

/// One COMPOUND with `tag`; (compound status, echoed tag, result count).
fn tagged(w: &mut Wire<'_>, tag: &[u8]) -> Result<(u32, Vec<u8>, u32)> {
    let mut x = Output::default();
    x.opaque(tag)?;
    x.words(&[1, 1, 53]);
    x.0.extend_from_slice(&w.session);
    x.words(&[w.serial, 0, 0, 0]);
    w.serial += 1;
    let out = w.f.dispatch(&x)?;
    let mut r = Input(&out.0);
    r.take(28)?;
    let status = r.word()?;
    let echoed = r.opaque(usize::MAX)?.to_vec();
    Ok((status, echoed, r.word()?))
}

// RFC 8881 §16.2.3: "tag ... The tag is returned unchanged in the reply" and
// §16.2.3 (Table 15): "NFS4ERR_BADCHAR: tag has a character the replier does
// not support". Any valid UTF-8 tag, including multi-byte characters and the
// 1024-byte size every common client stays within, is served and echoed byte
// for byte; a tag that is not UTF-8 is either served and echoed or refused
// BADCHAR/INVAL, never silently altered.
#[test]
fn rc_11_15_tags_are_echoed_or_refused_with_badchar() -> Result<()> {
    let f = Fixture::new()?;
    let mut w = Wire::new(&f)?;
    let long = vec![b'x'; 1024];
    for tag in [
        &b""[..],
        b"plain",
        "h\u{e9}llo \u{2713} \u{1f600}".as_bytes(),
        &long,
    ] {
        let (status, echoed, count) = tagged(&mut w, tag)?;
        assert_eq!((status, count), (0, 1), "tag {tag:?}");
        assert_eq!(echoed, tag, "tag not echoed");
    }
    let (status, echoed, _) = tagged(&mut w, &[0xff, 0xfe, b'a'])?;
    assert!(
        status == STATUS_BADCHAR || status == STATUS_INVAL || echoed == [0xff, 0xfe, b'a'],
        "status {status}, echoed {echoed:?}"
    );
    Ok(())
}

// RFC 8881 §15.1.3.4 (NFS4ERR_OP_ILLEGAL): "An illegal operation value has
// been used in the COMPOUND: the server returns a result for it with resop
// OP_ILLEGAL and status NFS4ERR_OP_ILLEGAL", and the COMPOUND stops there
// (§16.2.3: "the server ... stops at the first operation that fails"; results
// of the operations before it are kept). The RFC permits instead an RPC-level
// XDR error before parsing (an Err from the dispatcher).
#[test]
fn il_06_an_illegal_opcode_stops_the_compound_with_op_illegal() -> Result<()> {
    let f = Fixture::new()?;
    let mut w = Wire::new(&f)?;
    for op in [0u32, 1, 59, 1000, u32::MAX] {
        let mut req = Request::default();
        req.op(24).op(op).op(OP_GETFH);
        let mut x = Output::default();
        x.words(&[0, 1, 1 + req.ops, 53]);
        x.0.extend_from_slice(&w.session);
        x.words(&[w.serial, 0, 0, 0]);
        w.serial += 1;
        x.0.extend_from_slice(&req.body.0);
        let Ok(out) = f.dispatch(&x) else { continue };
        let mut r = Input(&out.0);
        r.take(28)?;
        assert_eq!(r.word()?, OP_ILLEGAL, "COMPOUND status for opcode {op}");
        r.opaque(1024)?;
        assert_eq!(r.word()?, 3, "SEQUENCE, PUTROOTFH, the illegal op: no more");
        r.take(44)?;
        Reply::ok(&mut r, 24)?;
        assert_eq!(r.word()?, OP_ILLEGAL, "resop of opcode {op}");
        assert_eq!(r.word()?, OP_ILLEGAL, "status of opcode {op}");
        assert!(r.0.is_empty(), "results after the illegal operation");
    }
    Ok(())
}

/// Clears the append-only attribute again so the fixture can be removed.
pub(super) struct Appendable(std::path::PathBuf);

impl Appendable {
    pub(super) fn set(path: std::path::PathBuf) -> Result<Self> {
        let status = Command::new("sudo")
            .args(["-n", "chattr", "+a"])
            .arg(&path)
            .status()?;
        assert!(status.success(), "chattr +a {path:?}");
        Ok(Self(path))
    }
}

impl Drop for Appendable {
    fn drop(&mut self) {
        let _ = Command::new("sudo")
            .args(["-n", "chattr", "-a"])
            .arg(&self.0)
            .status();
    }
}

// RFC 8881 §18.1.3: "ACCESS4_MODIFY  Rewrite existing file data or modify
// existing directory entries. ACCESS4_EXTEND  Write new data or add directory
// entries. ACCESS4_DELETE  Delete an existing directory entry." and "The reply's
// access field MUST NOT contain more values than the supported field", "the
// 'access' represents the access rights available to the user for the
// filehandle provided". On a file the file system holds append-only
// (chattr +a), the rights available are the ones that work: rewriting existing
// data and deleting the file fail. So ACCESS must not offer MODIFY or DELETE,
// the refused operations leave the file as it was.
#[test]
fn nr_35_access_on_an_append_only_file_offers_neither_modify_nor_delete() -> Result<()> {
    const READ: u32 = 1;
    const MODIFY: u32 = 4;
    const EXTEND: u32 = 8;
    const DELETE: u32 = 16;
    let ext4 = Ext4::new()?;
    let f = Fixture {
        root: ext4.export(),
        export: Export {
            sessions: Sessions::new()?,
            volume: ext4.attach()?,
        },
    };
    fs::write(f.root.join("f"), b"abc")?;
    let _append_only = Appendable::set(f.root.join("f"))?;
    let mut w = Wire::new(&f)?;
    let mut req = Request::default();
    req.at(&[V, b"f"])?.op(3);
    req.body.word(READ | MODIFY | EXTEND | DELETE);
    let reply = w.send(&req)?;
    assert_eq!(reply.status, 0, "ACCESS");
    let mut x = reply.results();
    Reply::skip_path(&mut x, 2)?;
    Reply::ok(&mut x, 3)?;
    let (supported, access) = (x.word()?, x.word()?);
    assert_eq!(access & !supported, 0, "access beyond supported");
    let write = |w: &mut Wire<'_>, offset: u64| -> Result<u32> {
        let mut req = Request::default();
        req.at(&[V, b"f"])?.op(OP_WRITE);
        req.body.words(&[0; 4]);
        req.body.quad(offset);
        req.body.word(2);
        req.body.opaque(b"Z")?;
        Ok(w.send(&req)?.status)
    };
    assert_ne!(
        write(&mut w, 0)?,
        0,
        "rewrote existing data of an append-only file"
    );
    let mut req = Request::default();
    req.at(&[V])?.named(28, b"f")?;
    assert_ne!(w.send(&req)?.status, 0, "removed an append-only file");
    assert_eq!(fs::read(f.root.join("f"))?, b"abc");
    // What still works on an append-only file is offered: reading it and
    // appending to it. MODIFY (rewrite) and DELETE are the two it refuses.
    assert_eq!(supported & (READ | MODIFY | EXTEND), READ | MODIFY | EXTEND);
    assert_eq!(access & (READ | MODIFY | EXTEND | DELETE), READ | EXTEND);
    Ok(())
}

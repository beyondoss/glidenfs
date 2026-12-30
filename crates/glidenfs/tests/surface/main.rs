//! Wire tests for ACCESS (RFC 8881 §18.1), READDIR paging (§18.23) and SETATTR/CREATE
//! attribute results (§18.30, §18.4). Each expectation comes from the RFC
//! sentences quoted above its test; they target cargo-mutants survivors of
//! the server and namespace code.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![allow(
    missing_docs,
    dead_code,
    clippy::indexing_slicing,
    reason = "test client over the shared wire helpers"
)]

#[path = "../lock_rfc/ops.rs"]
mod ops;
#[path = "../properties/wire.rs"]
mod wire;

use std::os::unix::fs::PermissionsExt;
use wire::{Client, Dec, Enc, Res, nfs};

const READ: u32 = 1;
const LOOKUP: u32 = 2;
const MODIFY: u32 = 4;
const EXTEND: u32 = 8;
const DELETE: u32 = 16;
const EXECUTE: u32 = 32;

/// ACCESS (op 3) on `fh`: the status, then `supported` and `access`.
fn access(c: &mut Client, fh: &[u8], mask: u32) -> Res<(u32, u32, u32)> {
    let mut args = Enc::default();
    args.word(mask);
    let (status, body) = wire_exec(c, fh, nfs::ACCESS, &args)?;
    if status != nfs::OK {
        return Ok((status, 0, 0));
    }
    let mut d = Dec(&body);
    Ok((status, d.word()?, d.word()?))
}

fn wire_exec(c: &mut Client, fh: &[u8], op: u32, args: &Enc) -> Res<(u32, Vec<u8>)> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH).opaque(fh).word(op).append(args);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    let put = d.op(nfs::PUTFH)?;
    if put != nfs::OK {
        return Ok((put, Vec::new()));
    }
    let status = d.op(op)?;
    Ok((status, d.0.to_vec()))
}

fn chmod(path: &std::path::Path, mode: u32) -> Res<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}

// RFC 8881 §18.1.3: "ACCESS4_READ ... ACCESS4_LOOKUP (directories only),
// ACCESS4_MODIFY, ACCESS4_EXTEND, ACCESS4_DELETE (directories only),
// ACCESS4_EXECUTE (files only)". "supported" holds the bits the server can
// evaluate for this object; "access" the bits the caller may use. The
// permission bits of the object decide: a read bit grants READ, a search
// bit LOOKUP or EXECUTE, a write bit MODIFY/EXTEND (and DELETE on a
// directory, which also needs search permission to be usable).
#[test]
fn access_on_a_directory_follows_its_permission_bits() -> Res<()> {
    let mut c = Client::new(2)?;
    let dir = c.dir.clone();
    let host = c.host_dir();
    let all = READ | LOOKUP | MODIFY | EXTEND | DELETE;
    for (mode, expected) in [
        (0o700, all),
        (0o500, READ | LOOKUP),
        (0o300, LOOKUP | MODIFY | EXTEND | DELETE),
        (0o600, READ),
        (0o100, LOOKUP),
        (0o200, 0),
        (0o000, 0),
    ] {
        chmod(&host, mode)?;
        assert_eq!(
            access(&mut c, &dir, all | EXECUTE)?,
            (nfs::OK, all, expected),
            "directory mode {mode:o}"
        );
    }
    // Directory updates need search permission: MODIFY alone is granted
    // with it and refused without it.
    let writes = MODIFY | EXTEND | DELETE;
    for (mode, expected) in [(0o300, writes), (0o200, 0), (0o700, writes), (0o100, 0)] {
        chmod(&host, mode)?;
        assert_eq!(
            access(&mut c, &dir, writes)?,
            (nfs::OK, writes, expected),
            "writes only, directory mode {mode:o}"
        );
    }
    chmod(&host, 0o755)?;
    // Only the bits asked for are answered.
    assert_eq!(access(&mut c, &dir, LOOKUP)?, (nfs::OK, LOOKUP, LOOKUP));
    assert_eq!(access(&mut c, &dir, 0)?, (nfs::OK, 0, 0));
    // A bit RFC 8881 §18.1.3 does not define is NFS4ERR_INVAL.
    assert_eq!(access(&mut c, &dir, 64)?.0, nfs::INVAL);
    Ok(())
}

// RFC 8881 §18.1.3 as above, for a regular file: LOOKUP and DELETE apply to
// directories only; EXECUTE is independent of read and write.
#[test]
fn access_on_a_file_follows_its_permission_bits() -> Res<()> {
    let mut c = Client::new(2)?;
    let open = c.open(1, 0, b"access-file", wire::How::Create(b"f"))?;
    assert_eq!(c.close(&open)?, nfs::OK);
    let file = c.host_dir().join("f");
    let supported = READ | MODIFY | EXTEND | EXECUTE;
    for (mode, expected) in [
        (0o700, supported),
        (0o600, READ | MODIFY | EXTEND),
        (0o400, READ),
        (0o200, MODIFY | EXTEND),
        (0o100, EXECUTE),
        (0o500, READ | EXECUTE),
        (0o300, MODIFY | EXTEND | EXECUTE),
        (0o000, 0),
    ] {
        chmod(&file, mode)?;
        assert_eq!(
            access(&mut c, &open.fh, 0x3f)?,
            (nfs::OK, supported, expected),
            "file mode {mode:o}"
        );
    }
    Ok(())
}

// RFC 8881 §4.1: the root of the pseudo-filesystem (PUTROOTFH) is a read-only
// directory that holds only the exports: it can be looked up and read, never
// modified, so ACCESS reports the directory bits supported and READ and
// LOOKUP granted.
#[test]
fn access_on_the_pseudo_root_grants_read_and_lookup_only() -> Res<()> {
    let mut c = Client::new(2)?;
    let mut ops = Enc::default();
    ops.word(nfs::PUTROOTFH).words(&[nfs::ACCESS, 0x1f]);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTROOTFH)?;
    d.ok(nfs::ACCESS)?;
    assert_eq!(
        (d.word()?, d.word()?),
        (READ | LOOKUP | MODIFY | EXTEND | DELETE, READ | LOOKUP)
    );
    Ok(())
}

const BAD_COOKIE: u32 = 10003;
const NOT_SAME: u32 = 10027;
const TOOSMALL: u32 = 10005;

/// One READDIR page: the cookie verifier, the entries (cookie, name), eof.
struct Page {
    verifier: u64,
    entries: Vec<(u64, Vec<u8>)>,
    eof: bool,
}

/// READDIR (op 26) of `fh` without attributes (RFC 8881 §18.23): `Err(status)`
/// inside the Ok when the operation failed.
fn readdir(
    c: &mut Client,
    fh: &[u8],
    cookie: u64,
    verifier: u64,
    max: u32,
) -> Res<Result<Page, u32>> {
    let mut args = Enc::default();
    args.quad(cookie).quad(verifier).words(&[max, max, 0]);
    let (status, body) = wire_exec(c, fh, nfs::READDIR, &args)?;
    if status != nfs::OK {
        return Ok(Err(status));
    }
    let mut d = Dec(&body);
    let verifier = d.quad()?;
    let mut entries = Vec::new();
    while d.boolean()? {
        let cookie = d.quad()?;
        let name = d.opaque(255)?.to_vec();
        d.bitmap()?;
        d.opaque(1 << 16)?;
        entries.push((cookie, name));
    }
    let eof = d.boolean()?;
    Ok(Ok(Page {
        verifier,
        entries,
        eof,
    }))
}

/// Create and close an empty file in the client's directory over the wire,
/// so the server's change attribute moves (a host-side write is not seen).
fn wire_create(c: &mut Client, name: &[u8]) -> Res<()> {
    let open = c.open(1, 0, name, wire::How::Create(name))?;
    assert_eq!(c.close(&open)?, nfs::OK);
    Ok(())
}

/// A directory of the client's with `n` empty files `f0..`.
fn populated(n: usize) -> Res<Client> {
    let c = Client::new(2)?;
    for i in 0..n {
        std::fs::write(c.host_dir().join(format!("f{i}")), b"").map_err(|e| e.to_string())?;
    }
    Ok(c)
}

/// Every page of `fh` with room for about two entries, in order.
fn pages(c: &mut Client, fh: &[u8], max: u32) -> Res<Vec<Page>> {
    let mut out = Vec::new();
    let (mut cookie, mut verifier) = (0, 0);
    loop {
        let page = readdir(c, fh, cookie, verifier, max)?.map_err(|s| format!("READDIR {s}"))?;
        let last = page.entries.last().map(|e| e.0);
        let done = page.eof;
        verifier = page.verifier;
        out.push(page);
        if done {
            return Ok(out);
        }
        cookie = last.ok_or("an incomplete page with no entry")?;
    }
}

// RFC 8881 §18.23.3: "The cookie ... a value that the server uses to resume
// the listing"; "if the directory is not modified ... READDIR with a cookie
// returned by a previous call resumes after that entry", so reading a
// directory in small pages returns every entry exactly once, each page's
// cookies increase, and only the last page reports eof.
#[test]
fn readdir_in_small_pages_lists_every_entry_once() -> Res<()> {
    let mut c = populated(9)?;
    let dir = c.dir.clone();
    let whole = readdir(&mut c, &dir, 0, 0, 8192)?.map_err(|s| format!("{s}"))?;
    assert!(whole.eof);
    let names: Vec<_> = whole.entries.iter().map(|e| e.1.clone()).collect();
    assert_eq!(names.len(), 9);
    let paged = pages(&mut c, &dir, 90)?;
    assert!(paged.len() > 3, "{} pages", paged.len());
    let seen: Vec<_> = paged
        .iter()
        .flat_map(|p| p.entries.iter().map(|e| e.1.clone()))
        .collect();
    assert_eq!(seen, names);
    let cookies: Vec<_> = paged
        .iter()
        .flat_map(|p| p.entries.iter().map(|e| e.0))
        .collect();
    assert!(cookies.windows(2).all(|w| w[0] < w[1]), "{cookies:?}");
    assert!(paged.iter().rev().skip(1).all(|p| !p.eof));
    // The same pages again, resumed from the cursor the server kept.
    let again = pages(&mut c, &dir, 90)?;
    let seen_again: Vec<_> = again
        .iter()
        .flat_map(|p| p.entries.iter().map(|e| e.1.clone()))
        .collect();
    assert_eq!(seen_again, names);
    Ok(())
}

// RFC 8881 §18.23.3: "NFS4ERR_BAD_COOKIE: The cookie ... is not valid";
// cookies 1 and 2 are reserved (§18.23.3: "cookie values of 1 and 2 ... are
// reserved"). The cookie of the last entry resumes at the end of the
// directory: no entries, eof. A cookie past every directory position was never
// issued.
#[test]
fn readdir_cookie_at_the_end_is_empty_and_beyond_it_is_bad() -> Res<()> {
    let mut c = populated(4)?;
    let dir = c.dir.clone();
    let whole = readdir(&mut c, &dir, 0, 0, 8192)?.map_err(|s| format!("{s}"))?;
    let last = whole.entries.last().ok_or("empty")?.0;
    let at_end = readdir(&mut c, &dir, last, whole.verifier, 8192)?.map_err(|s| format!("{s}"))?;
    assert!(at_end.entries.is_empty() && at_end.eof);
    for cookie in [1, 2, u64::MAX] {
        assert_eq!(
            readdir(&mut c, &dir, cookie, whole.verifier, 8192)?.err(),
            Some(BAD_COOKIE),
            "cookie {cookie}"
        );
    }
    // A reply that cannot hold one entry is NFS4ERR_TOOSMALL.
    assert_eq!(readdir(&mut c, &dir, 0, 0, 15)?.err(), Some(TOOSMALL));
    Ok(())
}

// RFC 8881 §18.23.3: "the cookie value SHOULD NOT change if the directory is
// modified" and §18.23.4: a server "SHOULD make every effort to avoid" a
// cookie it cannot continue from. So a listing continued across changes returns
// every entry that is there throughout exactly once, and no entry twice. The
// client removes each name a page held before asking for the next one (`rm
// -r`), while other names are created and renamed.
#[test]
fn a_listing_continues_across_removes_creates_and_renames() -> Res<()> {
    for n in [30, 1000] {
        let mut c = populated(n)?;
        let (dir, host) = (c.dir.clone(), c.host_dir());
        let mut seen = std::collections::BTreeMap::<Vec<u8>, usize>::new();
        let mut renamed = std::collections::BTreeSet::new();
        let (mut cookie, mut verifier) = (0, 0);
        for round in 0.. {
            assert!(round <= 2 * n, "listing of {n} does not end");
            let page = readdir(&mut c, &dir, cookie, verifier, 512)?
                .map_err(|s| format!("{n} names, page {round}: READDIR status {s}"))?;
            verifier = page.verifier;
            for (next, name) in &page.entries {
                cookie = *next;
                *seen.entry(name.clone()).or_default() += 1;
                let mut args = Enc::default();
                args.opaque(name);
                assert_eq!(wire_exec(&mut c, &dir, nfs::REMOVE, &args)?.0, nfs::OK);
            }
            if page.eof {
                break;
            }
            wire_create(&mut c, format!("new{round}").as_bytes())?;
            let other = (0..n)
                .rev()
                .map(|i| format!("f{i}"))
                .find(|f| !seen.contains_key(f.as_bytes()) && host.join(f).exists());
            if let Some(other) = other {
                std::fs::rename(host.join(&other), host.join(format!("ren{round}")))
                    .map_err(|e| e.to_string())?;
                renamed.insert(other.into_bytes());
            }
        }
        assert!(seen.values().all(|&times| times == 1), "{n}: {seen:?}");
        let missed: Vec<_> = (0..n)
            .map(|i| format!("f{i}").into_bytes())
            .filter(|f| !renamed.contains(f) && !seen.contains_key(f))
            .collect();
        assert!(missed.is_empty(), "{n} names, never listed: {missed:?}");
    }
    Ok(())
}

// RFC 8881 §18.23.3: the client uses the cookie "for subsequent READDIR
// operations so that it may continue reading a directory"; it names a place in
// the directory, not a state of one client. Another client continues from it,
// also after the entry it was returned with is gone.
#[test]
fn a_cookie_continues_for_a_second_client_after_its_entry_is_removed() -> Res<()> {
    let mut a = populated(9)?;
    let mut b = Client::new(2)?;
    let dir = a.dir.clone();
    let whole = readdir(&mut a, &dir, 0, 0, 8192)?.map_err(|s| format!("{s}"))?;
    let first = readdir(&mut a, &dir, 0, 0, 90)?.map_err(|s| format!("{s}"))?;
    let (cookie, last) = first.entries.last().cloned().ok_or("empty")?;
    let mut args = Enc::default();
    args.opaque(&last);
    assert_eq!(wire_exec(&mut a, &dir, nfs::REMOVE, &args)?.0, nfs::OK);
    let rest =
        readdir(&mut b, &dir, cookie, first.verifier, 8192)?.map_err(|s| format!("status {s}"))?;
    assert!(rest.eof);
    let names = |p: &Page| p.entries.iter().map(|e| e.1.clone()).collect::<Vec<_>>();
    assert_eq!(names(&rest), names(&whole)[first.entries.len()..]);
    // A verifier this server never returned for the directory is refused.
    assert_eq!(
        readdir(&mut b, &dir, cookie, first.verifier ^ 1, 8192)?.err(),
        Some(NOT_SAME)
    );
    Ok(())
}

const ATTRNOTSUPP: u32 = 10032;
const BADTYPE: u32 = 10007;
const PERM: u32 = 1;

/// A zero `stateid4`: SETATTR's "anonymous" stateid (RFC 8881 §8.2.3).
fn anonymous(args: &mut Enc) {
    args.word(0).fixed(&[0; 12]);
}

/// SETATTR (op 34) with a stateid, a bitmap and an attribute list.
fn setattr(c: &mut Client, fh: &[u8], bits: &[u32], list: &[u8]) -> Res<(u32, Vec<u32>)> {
    let mut args = Enc::default();
    anonymous(&mut args);
    args.bitmap(bits).opaque(list);
    let (status, body) = wire_exec(c, fh, nfs::SETATTR, &args)?;
    Ok((status, Dec(&body).bitmap()?))
}

/// GETATTR (op 9) of the attributes `bits`: the raw attribute list.
fn getattr(c: &mut Client, fh: &[u8], bits: &[u32]) -> Res<Vec<u8>> {
    let mut args = Enc::default();
    args.bitmap(bits);
    let (status, body) = wire_exec(c, fh, nfs::GETATTR, &args)?;
    assert_eq!(status, nfs::OK);
    let mut d = Dec(&body);
    d.bitmap()?;
    Ok(d.opaque(1 << 16)?.to_vec())
}

/// CREATE (op 6) of `kind` named `name` in the client's directory, then
/// GETFH: the new object's handle, or the CREATE status.
fn create(
    c: &mut Client,
    kind: u32,
    link: &[u8],
    name: &[u8],
    attrs: (&[u32], &[u8]),
) -> Res<Result<Vec<u8>, u32>> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(&c.dir)
        .word(nfs::CREATE)
        .word(kind);
    if kind == 5 {
        ops.opaque(link);
    }
    if kind == 3 || kind == 4 {
        ops.words(&[0, 0]); // specdata4
    }
    ops.opaque(name).bitmap(attrs.0).opaque(attrs.1);
    ops.word(nfs::GETFH);
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    let status = d.op(nfs::CREATE)?;
    if status != nfs::OK {
        return Ok(Err(status));
    }
    d.take(20)?;
    d.bitmap()?;
    d.ok(nfs::GETFH)?;
    Ok(Ok(d.opaque(128)?.to_vec()))
}

const TIME_MODIFY_SET: u32 = 1 << (54 - 32);
const OWNER_GROUP: u32 = 1 << (37 - 32);
const OWNER: u32 = 1 << (36 - 32);
const MODE: u32 = 1 << (33 - 32);

fn mode_of(c: &mut Client, fh: &[u8]) -> Res<u32> {
    let list = getattr(c, fh, &[0, MODE])?;
    Dec(&list).word()
}

// RFC 8881 §5.8.2.38 (owner_group) and §5.8.2.33 (owner): "a UTF-8 string"
// naming the group or user, here the decimal id the server itself reports.
// §18.30.3: "attrsset ... the attributes that were set": setting the file's
// own owner and group to themselves succeeds and both are listed.
#[test]
fn setattr_owner_and_group_to_ones_own_are_set_and_reported() -> Res<()> {
    let mut c = Client::new(2)?;
    let open = c.open(1, 0, b"own", wire::How::Create(b"f"))?;
    assert_eq!(c.close(&open)?, nfs::OK);
    let uid = rustix::process::geteuid().as_raw().to_string();
    let gid = rustix::process::getegid().as_raw().to_string();
    let mut list = Enc::default();
    list.opaque(gid.as_bytes());
    assert_eq!(
        setattr(&mut c, &open.fh, &[0, OWNER_GROUP], &list.0)?,
        (nfs::OK, vec![0, OWNER_GROUP])
    );
    let mut list = Enc::default();
    list.opaque(uid.as_bytes());
    assert_eq!(
        setattr(&mut c, &open.fh, &[0, OWNER], &list.0)?,
        (nfs::OK, vec![0, OWNER])
    );
    // Giving the file to another user is not something this server does
    // unprivileged: the request is refused with NFS4ERR_PERM.
    let mut list = Enc::default();
    list.opaque(b"4242");
    assert_eq!(setattr(&mut c, &open.fh, &[0, OWNER], &list.0)?.0, PERM);
    Ok(())
}

// RFC 8881 §18.4.3: CREATE makes a "symbolic link (NF4LNK), FIFO (NF4FIFO),
// socket (NF4SOCK)" with the createattrs; the objects of NF4BLK/NF4CHR are
// refused here with NFS4ERR_BADTYPE (§15.2 CREATE). §18.30: SETATTR of
// times applies to any object type; mode on a symbolic link is not
// settable (NFS4ERR_ATTRNOTSUPP, §5.8.2.30 mode "for objects other than
// symbolic links").
#[test]
fn special_files_take_times_and_report_their_type() -> Res<()> {
    let mut c = Client::new(2)?;
    let mut server_time = Enc::default();
    server_time.word(0);
    for (kind, name, expected_type) in
        [(7u32, &b"fifo"[..], 7u32), (6, b"sock", 6), (5, b"link", 5)]
    {
        let fh = create(&mut c, kind, b"target", name, (&[], &[]))?
            .map_err(|s| format!("CREATE {kind}: {s}"))?;
        let ty = getattr(&mut c, &fh, &[1 << 1])?;
        assert_eq!(Dec(&ty).word()?, expected_type, "type of {name:?}");
        assert_eq!(
            setattr(&mut c, &fh, &[0, TIME_MODIFY_SET], &server_time.0)?,
            (nfs::OK, vec![0, TIME_MODIFY_SET]),
            "times of {name:?}"
        );
    }
    let link = create(&mut c, 5, b"target", b"link2", (&[], &[]))?.map_err(|s| s.to_string())?;
    let mut mode = Enc::default();
    mode.word(0o600);
    assert_eq!(setattr(&mut c, &link, &[0, MODE], &mode.0)?.0, ATTRNOTSUPP);
    assert_eq!(
        create(&mut c, 3, b"", b"blk", (&[], &[]))?.err(),
        Some(BADTYPE)
    );
    Ok(())
}

// RFC 8881 §5.8.2.30 mode: "the mode ... bits of the object"; §18.4.3 the
// createattrs mode is applied to the new object whatever the server
// process's umask is, and a new directory in a setgid directory keeps the
// set-group-ID bit it inherits (§6.2.4: "MODE4_SGID").
#[test]
fn created_objects_carry_the_requested_mode_whatever_the_umask() -> Res<()> {
    static UMASK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = UMASK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut c = Client::new(2)?;
    let mut mode = Enc::default();
    mode.word(0o777);
    #[allow(clippy::disallowed_methods, reason = "this process's own test")]
    let previous = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let made = [
        create(&mut c, 2, b"", b"dir", (&[0, MODE], &mode.0)),
        create(&mut c, 7, b"", b"fifo", (&[0, MODE], &mode.0)),
        create(&mut c, 6, b"", b"sock", (&[0, MODE], &mode.0)),
    ];
    #[allow(clippy::disallowed_methods, reason = "this process's own test")]
    rustix::process::umask(previous);
    for made in made {
        let fh = made?.map_err(|s| format!("CREATE: {s}"))?;
        assert_eq!(mode_of(&mut c, &fh)?, 0o777);
    }
    // A setgid parent: the child directory inherits the bit.
    chmod(&c.host_dir(), 0o2755)?;
    let mut mode = Enc::default();
    mode.word(0o750);
    let fh =
        create(&mut c, 2, b"", b"inherit", (&[0, MODE], &mode.0))?.map_err(|s| s.to_string())?;
    assert_eq!(mode_of(&mut c, &fh)?, 0o2750);
    chmod(&c.host_dir(), 0o755)?;
    Ok(())
}

// RFC 8881 §5.8.1.4 / §18.23.3: READDIR's per-entry attributes are the
// entry's own attributes: the change attribute of an entry in the reply is
// the one GETATTR returns for that object, after the object has changed.
#[test]
fn readdir_entry_change_attribute_matches_getattr() -> Res<()> {
    let mut c = Client::new(2)?;
    let open = c.open(2, 0, b"chg", wire::How::Create(b"f"))?;
    let mut write = Enc::default();
    anonymous_write(&mut write, open.id);
    assert_eq!(wire_exec(&mut c, &open.fh, nfs::WRITE, &write)?.0, nfs::OK);
    assert_eq!(c.close(&open)?, nfs::OK);
    let change = getattr(&mut c, &open.fh, &[1 << 3])?;
    let mut args = Enc::default();
    args.quad(0).quad(0).words(&[8192, 8192]).bitmap(&[1 << 3]);
    let dir = c.dir.clone();
    let (status, body) = wire_exec(&mut c, &dir, nfs::READDIR, &args)?;
    assert_eq!(status, nfs::OK);
    let mut d = Dec(&body);
    d.quad()?;
    assert!(d.boolean()?);
    d.quad()?;
    assert_eq!(d.opaque(255)?, b"f");
    assert_eq!(d.bitmap()?, vec![1 << 3]);
    assert_eq!(d.opaque(64)?, change.as_slice());
    Ok(())
}

fn anonymous_write(args: &mut Enc, id: wire::StateId) {
    args.stateid(id).quad(0).word(2).opaque(b"data");
}

// RFC 8881 §5.8.2.14 fs_charset_cap / §14.4: "FSCHARSET_CAP4_CONTAINS_NON_UTF8"
// (1) is advertised by a server whose names are bytes.
#[test]
fn getattr_fs_charset_cap_says_names_may_be_non_utf8() -> Res<()> {
    let mut c = Client::new(2)?;
    let dir = c.dir.clone();
    let list = getattr(&mut c, &dir, &[0, 0, 1 << (76 - 64)])?;
    assert_eq!(Dec(&list).word()?, 1);
    Ok(())
}

/// READDIR of `fh` on `c`, with `max` as both counts, from the start:
/// the status and the reply bytes after it.
fn readdir_raw(c: &mut Client, fh: &[u8], max: u32, attrs: &[u32]) -> Res<(u32, Vec<u8>)> {
    let mut args = Enc::default();
    args.quad(0).quad(0).words(&[max, max]).bitmap(attrs);
    wire_exec(c, fh, nfs::READDIR, &args)
}

// RFC 8881 §18.23.3: "maxcount ... the maximum number of bytes ... includes
// the XDR overhead of the reply"; "If the server cannot return even one entry
// within maxcount, NFS4ERR_TOOSMALL". So the smallest maxcount that returns
// the one entry of a directory is exactly the size of the READDIR4resok the
// server sends with a large maxcount, and one byte fewer is TOOSMALL. An
// empty directory needs only the verifier, the end of the list and eof: 16.
#[test]
fn readdir_maxcount_is_exact_to_the_byte() -> Res<()> {
    let mut c = populated(1)?;
    let dir = c.dir.clone();
    let (status, body) = readdir_raw(&mut c, &dir, 8192, &[])?;
    assert_eq!(status, nfs::OK);
    let exact = u32::try_from(body.len()).map_err(|e| e.to_string())?;
    assert_eq!(readdir_raw(&mut c, &dir, exact, &[])?.1, body);
    // A failed READDIR (§15.2) answers with its status alone: no verifier or
    // half-written list follows it.
    for short in [exact - 4, exact - 1] {
        assert_eq!(readdir_raw(&mut c, &dir, short, &[])?, (TOOSMALL, vec![]));
    }
    let empty = Client::new(2)?;
    let mut e = empty;
    let dir = e.dir.clone();
    let (status, body) = readdir_raw(&mut e, &dir, 16, &[])?;
    assert_eq!((status, body.len()), (nfs::OK, 16));
    assert_eq!(readdir_raw(&mut e, &dir, 15, &[])?.0, TOOSMALL);
    Ok(())
}

// RFC 8881 §2.10.6.4 / §15.1.1.3: a reply larger than the session's
// ca_maxresponsesize is never sent, and one of exactly that size
// is. READDIR, which pages (§18.23.3), fills a reply to the limit: the
// listing of a directory is the size R on a session that allows 1 MiB; a
// session limited to R gets it whole, one limited to R - 4 (one XDR word
// less) gets a shorter page that is not the end.
#[test]
fn a_reply_of_exactly_the_response_limit_is_sent_and_one_word_more_is_not() -> Res<()> {
    // Many entries: CREATE_SESSION refuses a response limit below a floor.
    const FILES: usize = 60;
    let read = |c: &mut Client| -> Res<(usize, u32, bool)> {
        let dir = c.dir.clone();
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&dir);
        ops.words(&[nfs::READDIR, 0, 0, 0, 0, 8192, 8192, 0]);
        let done = c.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        let status = d.op(nfs::READDIR)?;
        if status != nfs::OK {
            return Ok((done.raw.len(), status, false));
        }
        d.quad()?;
        while d.boolean()? {
            d.quad()?;
            d.opaque(255)?;
            d.bitmap()?;
            d.opaque(1 << 16)?;
        }
        Ok((done.raw.len(), status, d.boolean()?))
    };
    let mut probe = populated(FILES)?;
    let (size, status, eof) = read(&mut probe)?;
    assert_eq!((status, eof), (nfs::OK, true));
    for (limit, fits) in [(size, true), (size - 4, false)] {
        let mut c = Client::with_limits(
            2,
            wire::ReplyLimits {
                response: u32::try_from(limit).map_err(|e| e.to_string())?,
                cached: u32::try_from(limit).map_err(|e| e.to_string())?,
            },
        )?;
        for i in 0..FILES {
            std::fs::write(c.host_dir().join(format!("f{i}")), b"").map_err(|e| e.to_string())?;
        }
        let (sent, status, eof) = read(&mut c)?;
        assert_eq!(status, nfs::OK);
        assert!(sent <= limit, "{sent} bytes over a limit of {limit}");
        assert_eq!(eof, fits, "limit {limit} of a reply of {size}");
    }
    Ok(())
}

// RFC 8881 §18.23.3 and §4.1: the pseudo-filesystem root lists the exports
// it holds ("v000") with cookie 3; the cookie of that entry resumes at the
// end (no entries, eof); a cookie it never issued is NFS4ERR_BAD_COOKIE.
#[test]
fn the_pseudo_root_lists_its_export_once_and_resumes_at_the_end() -> Res<()> {
    let mut c = Client::new(2)?;
    let list = |c: &mut Client, cookie: u64| -> Res<(u32, Vec<u8>)> {
        let mut ops = Enc::default();
        ops.word(nfs::PUTROOTFH);
        ops.word(nfs::READDIR)
            .quad(cookie)
            .quad(0)
            .words(&[8192, 8192, 0]);
        let done = c.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTROOTFH)?;
        let status = d.op(nfs::READDIR)?;
        Ok((status, d.0.to_vec()))
    };
    let (status, body) = list(&mut c, 0)?;
    assert_eq!(status, nfs::OK);
    let mut d = Dec(&body);
    d.quad()?;
    assert!(d.boolean()?);
    assert_eq!(d.quad()?, 3);
    assert_eq!(d.opaque(255)?, b"v000");
    d.bitmap()?;
    d.opaque(1 << 16)?;
    assert!(!d.boolean()?);
    assert!(d.boolean()?);
    let (status, body) = list(&mut c, 3)?;
    assert_eq!(status, nfs::OK);
    let mut d = Dec(&body);
    d.quad()?;
    assert!(!d.boolean()?, "an entry after the last");
    assert!(d.boolean()?);
    assert_eq!(list(&mut c, 4)?.0, BAD_COOKIE);
    assert_eq!(list(&mut c, 9)?.0, BAD_COOKIE);
    Ok(())
}

// RFC 8881 §5.8.2.9 fsid: the pseudo-filesystem root has an fsid of its own,
// distinct from that of the export below it (§4.1: "a distinct fsid").
#[test]
fn the_pseudo_root_and_the_export_have_different_fsids() -> Res<()> {
    let mut c = Client::new(2)?;
    let dir = c.dir.clone();
    let real = getattr(&mut c, &dir, &[1 << 8])?;
    let mut ops = Enc::default();
    ops.word(nfs::PUTROOTFH)
        .word(nfs::GETATTR)
        .bitmap(&[1 << 8]);
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTROOTFH)?;
    d.ok(nfs::GETATTR)?;
    d.bitmap()?;
    let pseudo = d.opaque(64)?.to_vec();
    assert_ne!(real, pseudo);
    Ok(())
}

// RFC 8881 §2.10.6.4: a reply larger than the session's ca_maxresponsesize
// "NFS4ERR_REP_TOO_BIG", and one that fits is sent whole. §18.10.3: LOCK's
// NFS4ERR_DENIED reply carries the conflicting owner, so it can be the
// operation that overflows: a reply of exactly the limit is the denial, one
// word over is REP_TOO_BIG.
#[test]
fn a_denial_that_overflows_the_response_limit_is_rep_too_big() -> Res<()> {
    use ops::{WRITE_LT, lock_new, open_fh};
    let mut a = Client::new(2)?;
    let held = a.open(3, 0, b"holder", wire::How::Create(b"f"))?;
    let fh = held.fh.clone();
    let owner = [b'o'; 1000];
    ops::granted(lock_new(&mut a, &fh, held.id, (WRITE_LT, 0, 10), &owner))?;
    let deny = |c: &mut Client, open: wire::StateId| -> Res<(usize, u32)> {
        let mut args = Enc::default();
        args.words(&[WRITE_LT, 0]).quad(0).quad(10);
        args.word(1)
            .word(0)
            .stateid(open)
            .word(0)
            .quad(c.clientid)
            .opaque(b"rival");
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH)
            .opaque(&fh)
            .word(nfs::LOCK)
            .append(&args);
        // Uncached: a reply too big for the slot would be TOO_BIG_TO_CACHE.
        let next = c.seq[0] + 1;
        let done = c.call(0, (next, 0, 0, false), &ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        Ok((done.raw.len(), d.op(nfs::LOCK)?))
    };
    let mut probe = Client::new(2)?;
    let open = open_fh(&mut probe, &fh, b"probe")?;
    let (size, status) = deny(&mut probe, open)?;
    assert_eq!(status, nfs::DENIED);
    for (limit, status) in [(size, nfs::DENIED), (size - 4, nfs::REP_TOO_BIG)] {
        let limit = u32::try_from(limit).map_err(|e| e.to_string())?;
        let mut c = Client::with_limits(
            2,
            wire::ReplyLimits {
                response: limit,
                cached: limit,
            },
        )?;
        let open = open_fh(&mut c, &fh, b"rival-open")?;
        let (sent, got) = deny(&mut c, open)?;
        assert_eq!(got, status, "limit {limit} of a denial of {size}");
        assert!(
            sent <= limit as usize,
            "{sent} bytes over a limit of {limit}"
        );
    }
    Ok(())
}

const SEQUENCE_POS: u32 = 10064;
const NOT_ONLY_OP: u32 = 10081;
const NOFILEHANDLE: u32 = 10020;

// RFC 8881 §18.35.3: EXCHANGE_ID may follow SEQUENCE; a repeat of the
// client's own owner and verifier (the "update"/idempotent case, §18.35.4
// case 2) returns the same client ID.
#[test]
fn exchange_id_after_sequence_returns_the_same_client() -> Res<()> {
    let mut c = Client::with_owner(2, b"surface-exchange-after-sequence")?;
    let mut ops = Enc::default();
    ops.word(nfs::EXCHANGE_ID)
        .quad(c.exchange_verifier)
        .opaque(b"surface-exchange-after-sequence")
        .words(&[0, 0, 0]);
    let done = c.run(&ops, 1)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::EXCHANGE_ID)?;
    assert_eq!(d.quad()?, c.clientid);
    Ok(())
}

// RFC 8881 §18.46.3 and §2.10.6.2: SEQUENCE "MUST appear as the first
// operation of a COMPOUND"; elsewhere it is NFS4ERR_SEQUENCE_POS. §18.34.3:
// BIND_CONN_TO_SESSION "MUST be the only operation" of its COMPOUND, so after
// SEQUENCE it is NFS4ERR_NOT_ONLY_OP.
#[test]
fn session_operations_out_of_place_are_refused() -> Res<()> {
    let mut c = Client::new(2)?;
    let mut ops = Enc::default();
    ops.append(&c.sequence_op(1, 0, 0, false));
    let again = c.call(0, (c.seq[0] + 1, 0, 0, false), &ops, 1)?;
    let mut d = Dec(&again.rest);
    assert_eq!(d.op(nfs::SEQUENCE)?, SEQUENCE_POS);
    let mut ops = Enc::default();
    ops.word(41).fixed(&c.session).words(&[3, 0]);
    let done = c.run(&ops, 1)?;
    assert_eq!(Dec(&done.rest).op(41)?, NOT_ONLY_OP);
    Ok(())
}

// RFC 8881 §18.37.3: a DESTROY_SESSION of the session its COMPOUND's
// SEQUENCE used "MUST be the final operation": followed by another operation
// it is NFS4ERR_NOT_ONLY_OP and the session lives; as the final operation
// it destroys the session.
#[test]
fn destroying_the_sequence_session_must_be_the_final_operation() -> Res<()> {
    let mut c = Client::new(2)?;
    let mut ops = Enc::default();
    ops.word(nfs::DESTROY_SESSION)
        .fixed(&c.session)
        .word(nfs::PUTROOTFH);
    let done = c.run(&ops, 2)?;
    assert_eq!(Dec(&done.rest).op(nfs::DESTROY_SESSION)?, NOT_ONLY_OP);
    let mut ops = Enc::default();
    ops.word(nfs::PUTROOTFH);
    assert_eq!(Dec(&c.run(&ops, 1)?.rest).op(nfs::PUTROOTFH)?, nfs::OK);
    let mut ops = Enc::default();
    ops.word(nfs::DESTROY_SESSION).fixed(&c.session);
    assert_eq!(
        Dec(&c.run(&ops, 1)?.rest).op(nfs::DESTROY_SESSION)?,
        nfs::OK
    );
    Ok(())
}

// RFC 8881 §15.2 and §16.2.3: a failed operation's result is its status and,
// for an operation whose result has a body in the failure case, that body.
// SETATTR4res is `status, attrsset` in every case (§18.30.1): a failure still
// carries an empty bitmap. GETFH4res (§18.8.1) has no body on failure.
#[test]
fn a_failed_operation_carries_exactly_the_body_its_result_type_has() -> Res<()> {
    let mut c = Client::new(2)?;
    let mut ops = Enc::default();
    ops.word(nfs::GETFH);
    let done = c.run(&ops, 1)?;
    let mut d = Dec(&done.rest);
    assert_eq!(d.op(nfs::GETFH)?, NOFILEHANDLE);
    d.end()?;
    let mut ops = Enc::default();
    ops.word(nfs::SETATTR);
    anonymous(&mut ops);
    ops.bitmap(&[]).opaque(b"");
    let done = c.run(&ops, 1)?;
    let mut d = Dec(&done.rest);
    assert_eq!(d.op(nfs::SETATTR)?, NOFILEHANDLE);
    assert_eq!(d.bitmap()?, Vec::<u32>::new());
    d.end()?;
    Ok(())
}

// RFC 8881 §18.4.3 / §5.8.2.33: the createattrs of CREATE may name the owner
// and group; this server's objects belong to the identity it runs as, so
// asking for another owner or group is NFS4ERR_PERM and asking for one's
// own succeeds with the attribute reported as set.
#[test]
fn create_with_a_foreign_owner_or_group_is_perm() -> Res<()> {
    let mut c = Client::new(2)?;
    let own_uid = rustix::process::geteuid().as_raw().to_string();
    let own_gid = rustix::process::getegid().as_raw().to_string();
    let string = |s: &str| {
        let mut e = Enc::default();
        e.opaque(s.as_bytes());
        e.0
    };
    for (made, (bit, own, foreign, name)) in [
        (OWNER, &own_uid, "4242", &b"o"[..]),
        (OWNER_GROUP, &own_gid, "4242", b"g"),
    ]
    .into_iter()
    .enumerate()
    {
        let attrs = [0, bit];
        let refused = create(
            &mut c,
            2,
            b"",
            &[name, b"-no"].concat(),
            (&attrs, &string(foreign)),
        )?;
        assert_eq!(refused.err(), Some(PERM), "foreign {name:?}");
        // Refused before anything is made: no half-created object is left.
        let left = std::fs::read_dir(c.host_dir())
            .map_err(|e| e.to_string())?
            .count();
        assert_eq!(left, made, "a refused CREATE left an object behind");
        assert!(
            create(
                &mut c,
                2,
                b"",
                &[name, b"-yes"].concat(),
                (&attrs, &string(own))
            )?
            .is_ok(),
            "own {name:?}"
        );
    }
    Ok(())
}

/// RENAME (op 29) of `name` from directory `from` to directory `to`.
fn rename(c: &mut Client, from: &[u8], to: &[u8], name: &[u8]) -> Res<u32> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH).opaque(from).word(32);
    ops.word(nfs::PUTFH).opaque(to);
    ops.word(29).opaque(name).opaque(name);
    let done = c.run(&ops, 4)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.ok(32)?;
    d.ok(nfs::PUTFH)?;
    d.op(29)
}

// RFC 8881 §18.26.3: RENAME is atomic with respect to the two directories,
// and the server "MUST NOT" leave the clients waiting on each other: renames
// in opposite directions between the same two directories, issued at once by
// two clients, all complete (a server that takes the directories' locks in
// the order of the call, not a fixed order, deadlocks as ABBA).
#[test]
fn renames_in_opposite_directions_between_two_directories_never_deadlock() -> Res<()> {
    let mut a = Client::new(2)?;
    // `a` owns the directories and outlives both workers (dropping a client
    // removes its directory).
    let (w1, w2) = (Client::new(2)?, Client::new(2)?);
    let d1 = create(&mut a, 2, b"", b"d1", (&[], &[]))?.map_err(|s| s.to_string())?;
    let d2 = create(&mut a, 2, b"", b"d2", (&[], &[]))?.map_err(|s| s.to_string())?;
    std::fs::write(a.host_dir().join("d1/x"), b"").map_err(|e| e.to_string())?;
    std::fs::write(a.host_dir().join("d2/y"), b"").map_err(|e| e.to_string())?;
    let (done, finished) = std::sync::mpsc::channel();
    let spawn = |mut c: Client,
                 from: Vec<u8>,
                 to: Vec<u8>,
                 name: &'static [u8],
                 places: [std::path::PathBuf; 2],
                 done: std::sync::mpsc::Sender<Res<()>>| {
        std::thread::spawn(move || {
            let mut run = || -> Res<()> {
                for round in 0..300 {
                    for (src, dst, at, was) in [
                        (&from, &to, &places[1], &places[0]),
                        (&to, &from, &places[0], &places[1]),
                    ] {
                        let status = rename(&mut c, src, dst, name)?;
                        if status != nfs::OK {
                            return Err(format!(
                                "round {round}: rename of {name:?}: status {status}"
                            ));
                        }
                        let file = String::from_utf8_lossy(name).into_owned();
                        if !at.join(&file).exists() || was.join(&file).exists() {
                            return Err(format!("round {round}: {name:?} did not move"));
                        }
                    }
                }
                Ok(())
            };
            let _ = done.send(run());
        });
    };
    let (p1, p2) = (a.host_dir().join("d1"), a.host_dir().join("d2"));
    spawn(
        w1,
        d1.clone(),
        d2.clone(),
        b"x",
        [p1.clone(), p2.clone()],
        done.clone(),
    );
    spawn(w2, d2, d1, b"y", [p2, p1], done);
    for _ in 0..2 {
        finished
            .recv_timeout(std::time::Duration::from_secs(60))
            .map_err(|_| "renames did not finish: deadlock".to_string())??;
    }
    drop(a);
    Ok(())
}

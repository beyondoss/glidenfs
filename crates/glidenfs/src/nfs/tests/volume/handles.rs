//! Handles, LOOKUPP, LINK, READDIR continuation and EXCLUSIVE retries through
//! COMPOUND (RFC 8881 §4.2, §18.9, §18.16, §18.23). Every expectation is
//! quoted from RFC 8881 at the test.
use super::escape::Escape;
use super::namespace::{named, raw, readdir_all};
use super::state_rows::{ACCESS_READ, NOCREATE_NULL};
use super::*;
use crate::status::PERM;
use crate::status::{ACCESS, EXIST, NO_FH, NOENT, NOT_SAME, NOTDIR, STALE, SYMLINK, WRONG_TYPE};
use std::io;
use std::os::unix::fs::MetadataExt;

const OP_GETFH: u32 = 10;
const OP_LINK: u32 = 11;
const OP_LOOKUP: u32 = 15;
const OP_LOOKUPP: u32 = 16;
const OP_PUTROOTFH: u32 = 24;
const OP_READLINK: u32 = 27;
const OP_REMOVE: u32 = 28;
const OP_RENAME: u32 = 29;
const OP_SAVEFH: u32 = 32;
const OP_SECINFO_NO_NAME: u32 = 52;
/// RFC 8881 §18.45.1: SECINFO_STYLE4_PARENT.
const STYLE_PARENT: u32 = 1;
/// nfs_fh4 is opaque<128> (RFC 8881 §2.2).
const FHSIZE: usize = 128;

/// The filehandle at `path` below the export.
fn fh_at(f: &Fixture, p: &mut Peer, path: &[&[u8]]) -> Result<Vec<u8>> {
    let lookups = path
        .iter()
        .map(|part| named(OP_LOOKUP, part))
        .collect::<Result<Vec<_>>>()?;
    let getfh = raw(OP_GETFH, &[]);
    let mut ops: Vec<&Output> = lookups.iter().collect();
    ops.push(&getfh);
    let reply = f.at_all(p, Place::Root, &ops)?;
    assert_eq!(reply.status, 0, "GETFH at {path:?}");
    // Each LOOKUP result is its opcode and status; GETFH's follows.
    let mut x = Input(reply.results.get(8 * path.len() + 8..).ok_or(BAD_XDR)?);
    Ok(x.opaque(FHSIZE)?.to_vec())
}

/// The filehandles of the GETFH results in `results`, up to the first failure.
fn handles_in(results: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut x = Input(results);
    let mut found = Vec::new();
    while x.0.len() >= 8 {
        let (op, status) = (x.word()?, x.word()?);
        if status != 0 {
            break;
        }
        if op == OP_GETFH {
            found.push(x.opaque(FHSIZE)?.to_vec());
        }
    }
    Ok(found)
}

/// The COMPOUND status of `ops` after PUTFH of `fh`.
fn by_handle(f: &Fixture, p: &mut Peer, fh: &[u8], ops: &[&Output]) -> Result<Reply> {
    f.at_all(p, Place::Handle(fh), ops)
}

fn secinfo_parent() -> Output {
    let mut a = Output::default();
    a.words(&[OP_SECINFO_NO_NAME, STYLE_PARENT]);
    a
}

// RFC 8881 §18.14.3: "LOOKUPP assigns the current filehandle to be the parent
// of the current filehandle"; it fails with NFS4ERR_NOENT "if the current
// filehandle is the root of the file system". §4.2.2 (a handle names its
// object, wherever the object is renamed to). §18.45.3: SECINFO_NO_NAME of a
// non-directory is NFS4ERR_NOTDIR, and "On success, the current filehandle is
// consumed" (NFS4ERR_NOFILEHANDLE for a following GETFH). §18.14.3: a symlink
// current filehandle is NFS4ERR_SYMLINK (§15.2).
#[test]
fn parent_follows_rename_and_stops_at_export_root() -> Result<()> {
    let e = Escape::new()?;
    let (f, root) = (&e.f, &e.f.root);
    fs::create_dir_all(root.join("a/kid"))?;
    fs::create_dir(root.join("b"))?;
    symlink_to(root, "link", "a/kid")?;
    let mut p = f.caller(true)?;
    let (kid, b) = (
        fh_at(f, &mut p, &[b"a", b"kid"])?,
        fh_at(f, &mut p, &[b"b"])?,
    );
    let export = f.handle_of(&mut p, b"")?;
    let mut getfh = Output::default();
    getfh.word(OP_GETFH);
    let pseudo = Input(&f.at(&mut p, Place::Pseudo, &getfh)?.body)
        .opaque(FHSIZE)?
        .to_vec();
    let got = f
        .at(&mut p, Place::Child(b"link"), &raw(OP_LOOKUPP, &[]))?
        .status;
    assert_eq!(got, SYMLINK.0, "LOOKUPP of a symlink");
    let got = f
        .at(&mut p, Place::Child(b"link"), &secinfo_parent())?
        .status;
    assert_eq!(got, NOTDIR.0, "SECINFO_NO_NAME of a symlink");
    fs::rename(root.join("a/kid"), root.join("b/kid"))?;
    let save = raw(OP_SAVEFH, &[]);
    let consumed = by_handle(f, &mut p, &kid, &[&save, &secinfo_parent(), &getfh])?;
    assert_eq!(consumed.status, NO_FH.0, "GETFH after SECINFO_NO_NAME");
    let up = raw(OP_LOOKUPP, &[]);
    let ops = [&up, &getfh, &up, &getfh, &up, &getfh, &up];
    let walk = by_handle(f, &mut p, &kid, &ops)?;
    assert_eq!(walk.status, NOENT.0, "LOOKUPP of the pseudo-root");
    assert_eq!(handles_in(&walk.results)?, [b, export, pseudo]);
    Ok(())
}

/// A symlink `name` to `target` in the export.
fn symlink_to(root: &std::path::Path, name: &str, target: &str) -> Result<()> {
    std::os::unix::fs::symlink(target, root.join(name))?;
    Ok(())
}

// RFC 8881 §4.2.2: an object no longer in the export is NFS4ERR_STALE. A
// directory moved out of the export has a parent outside it: LOOKUPP and
// SECINFO_NO_NAME(parent) must refuse (§15.2 lists no way to name an outside
// object), never hand out a handle to it; moving it back under the export
// restores the parent; a directory moved to the export's own parent has the
// export's parent for its parent, which LOOKUPP refuses too.
#[test]
fn lookupp_after_directory_leaves_the_export_never_reaches_outside() -> Result<()> {
    let e = Escape::new()?;
    let (f, root) = (&e.f, &e.f.root);
    fs::create_dir_all(root.join("a/kid"))?;
    let mut p = f.caller(true)?;
    let kid = fh_at(f, &mut p, &[b"a", b"kid"])?;
    let export = f.handle_of(&mut p, b"")?;
    // Host side: move the pinned directory out of the export.
    fs::rename(root.join("a/kid"), e.outside.join("kid"))?;
    let up = raw(OP_LOOKUPP, &[]);
    for _ in 0..2 {
        let got = by_handle(f, &mut p, &kid, &[&up])?.status;
        assert_ne!(got, 0, "LOOKUPP escaped the export");
        let got = by_handle(f, &mut p, &kid, &[&secinfo_parent()])?.status;
        assert_ne!(got, 0, "SECINFO_NO_NAME parent escaped");
    }
    // Moving the whole directory under a pinned export directory is
    // legitimate and must follow the new parent.
    fs::rename(e.outside.join("kid"), root.join("kid"))?;
    let mut getfh = Output::default();
    getfh.word(OP_GETFH);
    let walk = by_handle(f, &mut p, &kid, &[&up, &getfh])?;
    assert_eq!(walk.status, 0, "LOOKUPP after the move back");
    assert_eq!(handles_in(&walk.results)?, [export]);
    // A directory moved to the export's own parent.
    fs::create_dir(root.join("d"))?;
    let d = fh_at(f, &mut p, &[b"d"])?;
    fs::rename(root.join("d"), e.base.join("d"))?;
    assert_ne!(by_handle(f, &mut p, &d, &[&up])?.status, 0, "LOOKUPP of d");
    Ok(())
}

// Invariant: no filehandle reaches an object outside its export (RFC 8881
// 4.2.2: an object no longer in the export is NFS4ERR_STALE).
#[test]
fn a_held_handle_whose_directory_left_the_export_is_stale() -> Result<()> {
    let e = Escape::new()?;
    let (f, root) = (&e.f, &e.f.root);
    fs::create_dir_all(root.join("a/kid"))?;
    fs::write(root.join("a/kid/child"), b"in")?;
    fs::write(root.join("a/file"), b"in")?;
    let mut p = f.caller(true)?;
    let kid = fh_at(f, &mut p, &[b"a", b"kid"])?;
    let file = fh_at(f, &mut p, &[b"a", b"file"])?;
    let child = named(OP_LOOKUP, b"child")?;
    let mut getfh = Output::default();
    getfh.word(OP_GETFH);
    // Both handles resolve while inside the export.
    assert_eq!(by_handle(f, &mut p, &kid, &[&child])?.status, 0);
    assert_eq!(by_handle(f, &mut p, &file, &[&getfh])?.status, 0);
    // Host side: the directory and the file leave the export.
    fs::rename(root.join("a/kid"), e.outside.join("kid"))?;
    fs::rename(root.join("a/file"), e.outside.join("file"))?;
    for h in [&kid, &file] {
        assert_eq!(by_handle(f, &mut p, h, &[&getfh])?.status, STALE.0);
    }
    // A directory moved within the export keeps working.
    fs::rename(e.outside.join("kid"), root.join("kid"))?;
    assert_eq!(by_handle(f, &mut p, &kid, &[&child])?.status, 0);
    fs::create_dir(root.join("d1"))?;
    let d = fh_at(f, &mut p, &[b"d1"])?;
    fs::rename(root.join("d1"), root.join("a/d2"))?;
    assert_eq!(by_handle(f, &mut p, &d, &[&getfh])?.status, 0);
    Ok(())
}

// RFC 8881 §18.16.3: "If the file being opened is a symbolic link, the error
// NFS4ERR_SYMLINK is returned": an OPEN of a planted symlink is refused, and
// the target outside the export is not opened.
#[test]
fn open_through_a_planted_symlink_is_refused() -> Result<()> {
    let e = Escape::new()?;
    e.plant("s", &e.outside.join("secret"))?;
    let mut p = e.f.caller(true)?;
    let open = open_named(ACCESS_READ, 0, b"o", NOCREATE_NULL, b"s")?;
    assert_eq!(e.f.at(&mut p, Place::Root, &open)?.status, SYMLINK.0);
    e.untouched()
}

// RFC 8881 §18.13.4: LOOKUP "If the current filehandle supplied is not a
// directory but a symbolic link, the error NFS4ERR_SYMLINK is returned"; §18.13.3
// and §15.2: any other non-directory is NFS4ERR_NOTDIR. §18.9.3: LINK into a
// symlink as the target directory is refused the same way, and makes no name.
#[test]
fn lookup_and_link_on_a_non_directory_current_handle() -> Result<()> {
    let e = Escape::new()?;
    e.plant("l", &e.outside)?;
    fs::write(e.f.root.join("f"), b"x")?;
    let mut p = e.f.caller(true)?;
    for (object, status) in [(&b"l"[..], SYMLINK), (b"f", NOTDIR)] {
        let got = through_first(&e.f, &mut p, object, &named(OP_LOOKUP, b"x")?)?;
        assert_eq!(got, status.0, "LOOKUP in {object:?}");
    }
    // LINK: source regular file saved, destination directory is a symlink.
    let (save, putrootfh) = (raw(OP_SAVEFH, &[]), raw(OP_PUTROOTFH, &[]));
    let (export, in_l) = (named(OP_LOOKUP, b"v000")?, named(OP_LOOKUP, b"l")?);
    let link = named(OP_LINK, b"x")?;
    let ops = [&save, &putrootfh, &export, &in_l, &link];
    let got = e.f.at_all(&mut p, Place::Child(b"f"), &ops)?.status;
    assert_eq!(got, SYMLINK.0, "LINK into a symlink");
    assert!(!e.outside.join("x").exists());
    Ok(())
}

fn through_first(f: &Fixture, p: &mut Peer, first: &[u8], op: &Output) -> Result<u32> {
    Ok(f.at(p, Place::Child(first), op)?.status)
}

/// fh_expire_type (attribute 2) of the export root.
fn fh_expire_type(f: &Fixture, p: &mut Peer) -> Result<u32> {
    let mut a = Output::default();
    a.words(&[OP_GETATTR, 1, 1 << 2]);
    let reply = f.at(p, Place::Root, &a)?;
    assert_eq!(reply.status, 0, "GETATTR fh_expire_type");
    let mut x = Input(&reply.body);
    x.word()?;
    x.word()?;
    Input(x.opaque(4)?).word()
}

// RFC 8881 §4.2.2: persistent handles survive a restart; §4.2.3 volatile
// ones may expire at any time. Only a recovery export keeps its ids
// across restarts, so only it may advertise FH4_PERSISTENT (0); the plain
// export's handles are FH4_VOLATILE_ANY (4.2.3: bit 1, value 2).
#[test]
fn fh_expire_type_describes_the_handles_the_export_really_gives() -> Result<()> {
    const FH4_PERSISTENT: u32 = 0;
    const FH4_VOLATILE_ANY: u32 = 2;
    let e = Escape::new()?;
    let mut p = e.f.caller(true)?;
    assert_eq!(
        fh_expire_type(&e.f, &mut p)?,
        FH4_VOLATILE_ANY,
        "plain export"
    );
    let ext4 = crate::volume::ext4::Ext4::new()?;
    let persistent = Fixture {
        root: e.base.join("scratch"),
        export: Export {
            sessions: Sessions::new()?,
            volume: ext4.attach()?,
        },
    };
    let mut q = persistent.caller(true)?;
    assert_eq!(
        fh_expire_type(&persistent, &mut q)?,
        FH4_PERSISTENT,
        "recovery export"
    );
    Ok(())
}

// RFC 8881 §14.4 and §5.8.2.11. Names are bytes. The departure from
// "UTF-8 only" is declared with FSCHARSET_CAP4_CONTAINS_NON_UTF8.
#[test]
fn non_utf8_names_round_trip_and_fs_charset_cap_declares_them() -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    const CONTAINS_NON_UTF8: u32 = 1;
    let e = Escape::new()?;
    let raw_name: &[u8] = b"\xff\xfe-latin1-\xe9";
    fs::write(e.f.root.join(std::ffi::OsStr::from_bytes(raw_name)), b"x")?;
    let mut p = e.f.caller_sized(true, 8192, 4096)?;
    let mut cap = Output::default();
    cap.words(&[OP_GETATTR, 3, 0, 0, 1 << 12]); // fs_charset_cap, attribute 76
    let reply = e.f.at(&mut p, Place::Root, &cap)?;
    assert_eq!(reply.status, 0);
    let mut x = Input(&reply.body);
    for _ in 0..x.word()? {
        x.word()?;
    }
    assert_eq!(Input(x.opaque(4)?).word()?, CONTAINS_NON_UTF8);
    // LOOKUP by the same bytes finds the file, and READDIR returns them unchanged.
    let got = through_first(&e.f, &mut p, raw_name, &raw(OP_GETFH, &[]))?;
    assert_eq!(got, 0, "LOOKUP of a non-UTF-8 name");
    let list = e.f.at(&mut p, Place::Root, &readdir_all(4096, 4096))?;
    assert!(list.body.windows(raw_name.len()).any(|w| w == raw_name));
    Ok(())
}

type Page = (u64, Vec<(u64, Vec<u8>)>, bool);

/// One READDIR page of at most 160 bytes: (verifier, [(cookie, name)], eof).
fn page(
    f: &Fixture,
    p: &mut Peer,
    cookie: u64,
    verifier: u64,
) -> Result<std::result::Result<Page, u32>> {
    let mut a = Output::default();
    a.word(26);
    a.quad(cookie);
    a.quad(verifier);
    a.words(&[4096, 160, 0]);
    let reply = f.at(p, Place::Root, &a)?;
    if reply.status != 0 {
        return Ok(Err(reply.status));
    }
    let mut x = Input(&reply.body);
    let verifier = x.quad()?;
    let mut entries = Vec::new();
    while x.word()? == 1 {
        let cookie = x.quad()?;
        let name = x.opaque(255)?.to_vec();
        x.take(8)?; // empty attribute bitmap and value
        entries.push((cookie, name));
    }
    Ok(Ok((verifier, entries, x.word()? == 1)))
}

// RFC 8881 §18.23.3: the cookie SHOULD NOT change when the directory is
// modified. Continuing with the last issued cookie after an unrelated
// mutation (here: removing an entry already returned) must return every
// remaining entry exactly once, not NFS4ERR_NOT_SAME.
#[test]
fn readdir_continuation_survives_an_unrelated_mutation() -> Result<()> {
    continuation_survives_a_removal()
}

// The same, on a directory whose entries all report offset 0 (a hashed
// directory can issue it): 0 is an offset, not "unknown", so the last issued
// cookie still continues after the removal. Nothing in §18.23.3 lets an offset
// value decide whether a "SHOULD NOT" invalidation happens.
#[test]
fn readdir_continuation_survives_a_mutation_when_offsets_are_zero() -> Result<()> {
    let _zero = crate::volume::zero_offsets::arm();
    continuation_survives_a_removal()
}

fn continuation_survives_a_removal() -> Result<()> {
    let e = Escape::new()?;
    let names: Vec<Vec<u8>> = (0..40)
        .map(|i| format!("entry-{i:03}").into_bytes())
        .collect();
    for n in &names {
        fs::write(
            e.f.root.join(std::str::from_utf8(n).map_err(|_| BAD_XDR)?),
            b"",
        )?;
    }
    let mut p = e.f.caller_sized(true, 8192, 4096)?;
    let (mut cookie, mut verifier) = (0, 0);
    let mut seen = Vec::new();
    for pages in 0.. {
        assert!(pages < 100, "listing does not terminate");
        let (next, entries, eof) = page(&e.f, &mut p, cookie, verifier)?.map_err(Status)?;
        verifier = next;
        seen.extend(entries.iter().map(|(_, n)| n.clone()));
        if eof {
            break;
        }
        cookie = entries.last().ok_or(BAD_XDR)?.0;
        // Unrelated to the continuation: an entry the client already holds.
        let first = &entries.first().ok_or(BAD_XDR)?.1;
        let removed = e.f.at(&mut p, Place::Root, &named(OP_REMOVE, first)?)?;
        assert_eq!(removed.status, 0, "REMOVE");
    }
    seen.sort();
    assert_eq!(seen, names);
    Ok(())
}

// RFC 8881 §18.23.3: a cookie whose anchor entry is gone no longer continues
// the listing: "NFS4ERR_NOT_SAME" (§15.1.1.? cookieverf mismatch), and a
// cookie the server never issued is refused the same way once the verifier is
// stale.
#[test]
fn readdir_continuation_after_its_anchor_vanishes_is_not_same() -> Result<()> {
    let e = Escape::new()?;
    for i in 0..40 {
        fs::write(e.f.root.join(format!("entry-{i:03}")), b"")?;
    }
    let mut p = e.f.caller_sized(true, 8192, 4096)?;
    let (verifier, entries, eof) = page(&e.f, &mut p, 0, 0)?.map_err(Status)?;
    assert!(!eof);
    let (cookie, last) = entries.last().ok_or(BAD_XDR)?.clone();
    let removed = e.f.at(&mut p, Place::Root, &named(OP_REMOVE, &last)?)?;
    assert_eq!(removed.status, 0, "REMOVE");
    assert_eq!(
        page(&e.f, &mut p, cookie, verifier)?.err(),
        Some(NOT_SAME.0)
    );
    assert_eq!(
        page(&e.f, &mut p, cookie + 1, verifier)?.err(),
        Some(NOT_SAME.0)
    );
    Ok(())
}

// RFC 8881 §18.24.3: READLINK of a non-symlink is NFS4ERR_WRONG_TYPE
// (§15.2), for a file, a directory and the pseudo-root alike.
#[test]
fn readlink_of_a_non_symlink_is_wrong_type() -> Result<()> {
    let e = Escape::new()?;
    fs::write(e.f.root.join("f"), b"x")?;
    fs::create_dir(e.f.root.join("d"))?;
    let mut p = e.f.caller(true)?;
    let readlink = raw(OP_READLINK, &[]);
    assert_eq!(
        e.f.at(&mut p, Place::Pseudo, &readlink)?.status,
        WRONG_TYPE.0
    );
    for object in [b"f", b"d"] {
        let got = through_first(&e.f, &mut p, object, &readlink)?;
        assert_eq!(got, WRONG_TYPE.0);
    }
    Ok(())
}

// RFC 8881 §18.9: only a directory cannot be the source of a LINK.
#[test]
fn link_of_a_fifo_makes_a_second_name_for_the_same_object() -> Result<()> {
    let e = Escape::new()?;
    let status = std::process::Command::new("mkfifo")
        .arg(e.f.root.join("p"))
        .status()?;
    assert!(status.success(), "mkfifo");
    let mut p = e.f.caller(true)?;
    let (save, putrootfh) = (raw(OP_SAVEFH, &[]), raw(OP_PUTROOTFH, &[]));
    let (export, link) = (named(OP_LOOKUP, b"v000")?, named(OP_LINK, b"p2")?);
    let ops = [&save, &putrootfh, &export, &link];
    let got = e.f.at_all(&mut p, Place::Child(b"p"), &ops)?.status;
    assert_eq!(got, 0, "LINK of a fifo");
    let (a, b) = (
        fs::metadata(e.f.root.join("p"))?,
        fs::metadata(e.f.root.join("p2"))?,
    );
    assert_eq!((a.ino(), a.nlink()), (b.ino(), 2));
    Ok(())
}

// RFC 8881 §5.8.1.4 and §10.2: the change attribute "is guaranteed to change
// for each update to the file"; for a directory, each entry change. Thirty-two
// rapid writes and renames, faster than a file system clock tick, each
// advance it.
#[test]
fn rapid_mutations_advance_change_even_within_one_clock_tick() -> Result<()> {
    let e = Escape::new()?;
    fs::write(e.f.root.join("a"), b"1")?;
    let mut p = e.f.caller(true)?;
    let file = fh_at(&e.f, &mut p, &[b"a"])?;
    let change = |p: &mut Peer, place: Place<'_>| -> Result<u64> {
        let reply = e.f.at(p, place, &getattr_change())?;
        assert_eq!(reply.status, 0, "GETATTR change");
        change_of(&reply)
    };
    let save = raw(OP_SAVEFH, &[]);
    let mut names: [&[u8]; 2] = [b"a", b"b"];
    for i in 0..32 {
        let before = change(&mut p, Place::Handle(&file))?;
        let data = write(ANONYMOUS, 0, 0, &[i])?;
        assert_eq!(
            e.f.at(&mut p, Place::Handle(&file), &data)?.status,
            0,
            "WRITE"
        );
        assert_ne!(
            before,
            change(&mut p, Place::Handle(&file))?,
            "file, round {i}"
        );
        let before = change(&mut p, Place::Root)?;
        let mut rename = Output::default();
        rename.word(OP_RENAME);
        for name in names {
            rename.opaque(name)?;
        }
        let renamed = e.f.at_all(&mut p, Place::Root, &[&save, &rename])?;
        assert_eq!(renamed.status, 0, "RENAME");
        assert_ne!(before, change(&mut p, Place::Root)?, "directory, round {i}");
        names.reverse();
    }
    Ok(())
}

// RFC 8881 §4.2.2: a handle "is stale or invalid when the file system object
// is removed", which is when its last link goes; while any link remains, in
// particular after a rename that replaces another name, it still names the
// object.
#[test]
fn unlinked_handle_expires_after_last_link() -> Result<()> {
    let e = Escape::new()?;
    let root = &e.f.root;
    fs::write(root.join("one"), b"hello")?;
    fs::hard_link(root.join("one"), root.join("two"))?;
    fs::write(root.join("new"), b"other")?;
    let mut p = e.f.caller(true)?;
    let object = fh_at(&e.f, &mut p, &[b"one"])?;
    let mut getfh = Output::default();
    getfh.word(OP_GETFH);
    let alive =
        |p: &mut Peer| -> Result<u32> { Ok(by_handle(&e.f, p, &object, &[&getfh])?.status) };
    let save = raw(OP_SAVEFH, &[]);
    for src in [b"two".as_slice(), b"new"] {
        // First rename is an alias. The second replaces one link.
        let mut rename = Output::default();
        rename.word(OP_RENAME);
        rename.opaque(src)?;
        rename.opaque(b"one")?;
        let renamed = e.f.at_all(&mut p, Place::Root, &[&save, &rename])?;
        assert_eq!(renamed.status, 0, "RENAME {src:?}");
        assert_eq!(alive(&mut p)?, 0, "after renaming {src:?}");
    }
    let removed = e.f.at(&mut p, Place::Root, &named(OP_REMOVE, b"one")?)?;
    assert_eq!(removed.status, 0);
    assert_eq!(alive(&mut p)?, 0, "one link remains");
    let removed = e.f.at(&mut p, Place::Root, &named(OP_REMOVE, b"two")?)?;
    assert_eq!(removed.status, 0);
    assert_eq!(alive(&mut p)?, STALE.0, "the last link is gone");
    Ok(())
}

/// A client with a session on a fresh `Volume` over `root`: a restart.
fn restarted(e: &Escape, name: &str) -> Result<(Fixture, Peer)> {
    let f = Fixture {
        root: e.base.join(name),
        export: Export {
            sessions: Sessions::new()?,
            volume: Volume::new(&e.f.root)?,
        },
    };
    let p = f.caller(true)?;
    Ok((f, p))
}

/// OPEN of "item" for `access` with createhow `how` (0 UNCHECKED4, 1
/// GUARDED4, 2 EXCLUSIVE4, 3 EXCLUSIVE4_1): the verifier, and the size and
/// mode attributes, as the mode needs them.
fn create_item(access: u32, how: u32, verifier: u64, size: u64) -> Result<Output> {
    let mut a = Output::default();
    a.words(&[OP_OPEN, 0, access, 0]);
    a.quad(0);
    a.opaque(b"owner")?;
    a.words(&[1, how]);
    if how >= 2 {
        a.quad(verifier);
    }
    if how != 2 {
        // createattrs: size (attribute 4) and mode (attribute 33).
        a.words(&[2, 16, 2, 12]);
        a.quad(size);
        a.word(0o600);
    }
    a.word(0); // CLAIM_NULL
    a.opaque(b"item")?;
    Ok(a)
}

/// One OPEN of "item" against a server that has just restarted.
fn trial(e: &Escape, access: u32, how: u32, verifier: u64, size: u64) -> Result<u32> {
    let (f, mut p) = restarted(e, "restart")?;
    Ok(f.at(
        &mut p,
        Place::Root,
        &create_item(access, how, verifier, size)?,
    )?
    .status)
}

// RFC 8881 §18.16.3: "If the server finds an existing file ... EXCLUSIVE4:
// the file's verifier is compared to the one in the request; if they match,
// the file was created by this request (a retry) and the OPEN succeeds. If
// not, NFS4ERR_EXIST." The verifier is stored in the file's attributes, so a
// retry succeeds after a server restart and does not truncate the data: here
// the file is write-only (mode 0200) by the time of the retry, so the retry
// must not need read access; a different verifier is EXIST.
#[test]
fn exclusive_retry_after_revoking_read_and_reopening_volume() -> Result<()> {
    const WRITE_ONLY_ACCESS: u32 = 2;
    for how in [2, 3] {
        let e = Escape::new()?;
        assert_eq!(trial(&e, WRITE_ONLY_ACCESS, how, 88, 0)?, 0);
        let path = e.f.root.join("item");
        fs::write(&path, b"do not truncate")?;
        let file = fs::File::open(&path)?;
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o200))?;
        assert_eq!(
            trial(&e, WRITE_ONLY_ACCESS, how, 88, 0)?,
            0,
            "retry, how {how}"
        );
        assert_eq!(
            trial(&e, WRITE_ONLY_ACCESS, how, 89, 0)?,
            EXIST.0,
            "other verifier"
        );
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o200);
        if !rustix::process::geteuid().is_root() {
            assert_eq!(trial(&e, ACCESS_READ, how, 88, 0)?, ACCESS.0);
        }
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        assert_eq!(fs::read(&path)?, b"do not truncate");
    }
    Ok(())
}

// RFC 8881 §18.16.3, as above: the retry of an EXCLUSIVE open after a restart
// succeeds with the same verifier and EXIST with another; GUARDED4 of an
// existing file is EXIST; UNCHECKED4 of an existing file opens it, and "a
// size of zero in createattrs truncates it" (a non-zero size does not).
#[test]
fn exclusive_retry_after_reopening_volume() -> Result<()> {
    const BOTH: u32 = 3;
    const GUARDED: u32 = 1;
    const UNCHECKED: u32 = 0;
    for how in [2, 3] {
        let e = Escape::new()?;
        assert_eq!(trial(&e, BOTH, how, 88, 0)?, 0);
        fs::write(e.f.root.join("item"), b"original bytes")?;
        assert_eq!(trial(&e, BOTH, how, 88, 0)?, 0, "retry, how {how}");
        assert_eq!(trial(&e, BOTH, how, 89, 0)?, EXIST.0);
        assert_eq!(trial(&e, BOTH, GUARDED, 0, 0)?, EXIST.0);
        assert_eq!(trial(&e, BOTH, UNCHECKED, 0, 7)?, 0);
        assert_eq!(fs::read(e.f.root.join("item"))?, b"original bytes");
        assert_eq!(trial(&e, BOTH, UNCHECKED, 0, 0)?, 0);
        assert_eq!(fs::metadata(e.f.root.join("item"))?.len(), 0);
    }
    Ok(())
}

/// FILE_SYNC4 (RFC 8881 §18.32.1).
const FILE_SYNC: u32 = 2;

// RFC 8881 §18.32.3, row W-02: "If the count is zero, the WRITE will succeed
// and return a count of zero subject to permissions checking." And §15.2 lists
// NFS4ERR_ACCESS for WRITE. A zero-length WRITE of a file the server's own user
// may not write fails with ACCESS, the same file made writable then succeeds
// with count zero.
#[test]
fn a_zero_length_write_is_subject_to_permissions_checking() -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    crate::volume::unprivileged::run(
        "nfs::tests::volume::handles::a_zero_length_write_is_subject_to_permissions_checking",
        || {
            let body = || -> Result<()> {
                let f = Fixture::new()?;
                fs::write(f.root.join("f"), b"")?;
                let mut p = f.caller(true)?;
                for (mode, want) in [(0o444, ACCESS.0), (0o644, 0)] {
                    fs::set_permissions(f.root.join("f"), fs::Permissions::from_mode(mode))?;
                    let op = write(ANONYMOUS, 0, FILE_SYNC, b"")?;
                    let reply = f.at(&mut p, Place::Child(b"f"), &op)?;
                    assert_eq!(reply.status, want, "mode {mode:o}");
                    if want == 0 {
                        assert_eq!(Input(&reply.body).word()?, 0, "count");
                    }
                }
                Ok(())
            };
            body().map_err(|e| io::Error::other(format!("{e:?}")))
        },
    )
}

/// A file `f` in the export owned by uid 1111 and gid 37 (never this process).
fn foreign_file(f: &Fixture) -> Result<(u32, u32)> {
    const UID: u32 = 1111;
    const GID: u32 = 37;
    fs::write(f.root.join("f"), b"")?;
    let owner = format!("{UID}:{GID}");
    let path = f.root.join("f");
    let mut chown = if rustix::process::geteuid().is_root() {
        std::process::Command::new("chown")
    } else {
        let mut sudo = std::process::Command::new("sudo");
        sudo.args(["-n", "chown"]);
        sudo
    };
    let done = chown.arg(&owner).arg(&path).status()?;
    assert!(done.success(), "chown {owner}");
    Ok((UID, GID))
}

/// SETATTR of the owner (attribute 36) alone, to `owner`.
fn set_owner(owner: &str) -> Result<Output> {
    let mut a = Output::default();
    a.words(&[OP_SETATTR, 0, 0, 0, 0, 2, 0, 1 << 4]);
    a.opaque(&opaque_value(owner.as_bytes())?)?;
    Ok(a)
}

fn opaque_value(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut v = Output::default();
    v.opaque(bytes)?;
    Ok(v.0)
}

// Linux ext4 and tmpfs validate SEEK_SET against the regular file
// offset limit without growing the inode or allocating any data.
// RFC 8881 §18.30.4: SETATTR owner equal to the current owner SHOULD
// succeed even when the server does not own the file; a change is PERM.
#[test]
fn setting_the_current_owner_on_a_foreign_file_is_a_no_op() -> Result<()> {
    let f = Fixture::new()?;
    let (uid, _) = foreign_file(&f)?;
    let mut p = f.caller(true)?;
    let same = f.at(&mut p, Place::Child(b"f"), &set_owner(&uid.to_string())?)?;
    assert_eq!(same.status, 0, "owner set to the current owner");
    let other = f.at(
        &mut p,
        Place::Child(b"f"),
        &set_owner(&(uid + 1).to_string())?,
    )?;
    assert_eq!(other.status, PERM.0, "owner changed");
    Ok(())
}

// RFC 8881 §4.2.2: an object no longer in the export is NFS4ERR_STALE, however
// its new path compares with the export's. A sibling directory whose name is
// as long as the export's, so that the byte where the export's path ends is a
// slash in both, is still outside it.
#[test]
fn a_handle_moved_to_a_sibling_the_length_of_the_export_name_is_stale() -> Result<()> {
    let e = Escape::new()?;
    let (f, root) = (&e.f, &e.f.root);
    // `export` and `exp0rt`: the same length, a different name.
    let sibling = e.base.join("exp0rt");
    fs::create_dir(&sibling)?;
    fs::create_dir_all(root.join("a/kid"))?;
    fs::write(root.join("a/file"), b"in")?;
    let mut p = f.caller(true)?;
    let kid = fh_at(f, &mut p, &[b"a", b"kid"])?;
    let file = fh_at(f, &mut p, &[b"a", b"file"])?;
    let mut getfh = Output::default();
    getfh.word(OP_GETFH);
    fs::rename(root.join("a/kid"), sibling.join("kid"))?;
    fs::rename(root.join("a/file"), sibling.join("file"))?;
    for h in [&kid, &file] {
        assert_eq!(by_handle(f, &mut p, h, &[&getfh])?.status, STALE.0);
    }
    Ok(())
}

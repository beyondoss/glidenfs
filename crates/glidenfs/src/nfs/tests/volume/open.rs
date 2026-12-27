//! OPEN, OPEN_DOWNGRADE and CLOSE through COMPOUND (RFC 8881 §18.2, §18.16,
//! §18.18).
use super::*;
use crate::status::{
    BAD_STATE, BAD_XDR as BADXDR, GRACE, INVAL, ISDIR, NO_FH, NO_GRACE, NOTDIR, SYMLINK, WRONG_TYPE,
};

fn item(f: &Fixture) -> Result<()> {
    fs::write(f.root.join("item"), b"keep")?;
    Ok(())
}

// 18.16.3: CLAIM_NULL and CLAIM_FH are ordinary opens, so they get GRACE until
// the client's RECLAIM_COMPLETE; CLAIM_PREVIOUS has no role without a grace
// period (NO_GRACE, 15.1.9.3); the CUR delegation claims are valid in grace
// and designate a delegation that was never granted (BAD_STATEID, in the OPEN
// error list); the PREV delegation claims are optional, refused with NO_GRACE
// (not NOTSUPP, which 15.2 omits from OPEN) once the GRACE gate has passed;
// open_claim_type4 values above 6 do not decode; a create must carry a name,
// which CLAIM_FH and CLAIM_PREVIOUS lack (INVAL).
#[test]
fn open_claim_types_follow_18_16_3() -> Result<()> {
    let stateid = [0, 0, 0, 0];
    let with = |head: &[u32], tail: &[u32]| [head, tail].concat();
    const NULL: &[u32] = &[0, 0]; // OPEN4_NOCREATE, CLAIM_NULL (name follows)
    const CREATE: &[u32] = &[1, 1, 0, 0, 0]; // GUARDED, no attrs, CLAIM_NULL
    // (label, open-how and claim words, name, on the file, status before and
    // after the client's RECLAIM_COMPLETE)
    type Claim<'a> = (&'a str, Vec<u32>, &'a [u8], bool, u32, u32);
    let table: Vec<Claim> = vec![
        ("NULL", with(NULL, &[]), b"item", false, GRACE.0, 0),
        ("FH", with(CLAIM_FH, &[]), b"", true, GRACE.0, 0),
        (
            "create NULL",
            with(CREATE, &[]),
            b"fresh",
            false,
            GRACE.0,
            0,
        ),
        (
            "create FH",
            vec![1, 1, 0, 0, 4],
            b"",
            true,
            GRACE.0,
            INVAL.0,
        ),
        ("PREVIOUS", vec![0, 1, 0], b"", true, NO_GRACE.0, NO_GRACE.0),
        (
            "create PREVIOUS",
            vec![1, 1, 0, 0, 1, 0],
            b"",
            true,
            NO_GRACE.0,
            NO_GRACE.0,
        ),
        (
            "DELEGATE_CUR",
            with(&[0, 2], &stateid),
            b"item",
            false,
            BAD_STATE.0,
            BAD_STATE.0,
        ),
        (
            "DELEG_CUR_FH",
            with(&[0, 5], &stateid),
            b"",
            true,
            BAD_STATE.0,
            BAD_STATE.0,
        ),
        (
            "DELEGATE_PREV",
            vec![0, 3],
            b"item",
            false,
            GRACE.0,
            NO_GRACE.0,
        ),
        ("DELEG_PREV_FH", vec![0, 6], b"", true, GRACE.0, NO_GRACE.0),
        ("claim 7", vec![0, 7], b"", true, BADXDR.0, BADXDR.0),
    ];
    for (label, tail, name, on_file, before, after) in table {
        for (complete, want) in [(false, before), (true, after)] {
            let f = Fixture::new()?;
            item(&f)?;
            let mut p = f.caller(complete)?;
            let place = if on_file {
                Place::Child(b"item")
            } else {
                Place::Root
            };
            let open = open_named(3, 0, b"owner", &tail, name)?;
            let got = f.at(&mut p, place, &open)?.status;
            assert_eq!(got, want, "{label}, RECLAIM_COMPLETE {complete}");
        }
    }
    Ok(())
}

// 18.16.4 and 9.7: share_access & ~WANT_MASK MUST be READ, WRITE or BOTH and
// share_deny one of the four deny values, else INVAL; 18.18.3 requires the
// same of OPEN_DOWNGRADE (want bits are ignored there).
#[test]
fn share_values_outside_the_defined_set_are_inval() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let mut p = f.caller(true)?;
    for access in [0, 4, 5, 6, 7, 0x100, 0x104] {
        let got = f.on(&mut p, b"item", &open_fh(access, 0, b"a")?)?.status;
        assert_eq!(got, INVAL.0, "OPEN access {access:#x}");
    }
    for deny in [4, 5, 6, 7, 8, 0x100, u32::MAX] {
        let got = f.on(&mut p, b"item", &open_fh(3, deny, b"a")?)?.status;
        assert_eq!(got, INVAL.0, "OPEN deny {deny:#x}");
    }
    let id = f
        .expect(&mut p, b"item", &open_fh(3, 0, b"b")?, 0, "OPEN")?
        .stateid()?;
    for (access, deny, want) in [
        (0, 0, INVAL.0),
        (4, 0, INVAL.0),
        (7, 0, INVAL.0),
        (1, 4, INVAL.0),
        (1, 8, INVAL.0),
        (0x100, 0, INVAL.0), // want bits only: no access
        (3 | 0x100, 0, 0),   // want bits are ignored: a no-op downgrade
    ] {
        let got = f.on(&mut p, b"item", &downgrade(id, access, deny))?.status;
        assert_eq!(got, want, "OPEN_DOWNGRADE access {access:#x} deny {deny}");
    }
    Ok(())
}

// 18.16.3 "the server MUST ignore the clientid in open_owner4 and derive it
// from the session"; seqid "MAY be any value and the server MUST ignore it"
// for OPEN (18.16.3), CLOSE (18.2.3) and OPEN_DOWNGRADE (18.18.3). The stateid
// belongs to the session's client (8.2.4), and CLOSE leaves no state.
#[test]
fn seqid_and_the_owners_clientid_are_ignored() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut p, mut other) = (f.caller(true)?, f.caller(true)?);
    let open = open_with(0x7fff_ffff, 3, 0, 0xdead_beef, b"o", CLAIM_FH, b"")?;
    let id = f.expect(&mut p, b"item", &open, 0, "OPEN")?.stateid()?;
    let tested = |f: &Fixture, who: &mut Peer| -> Result<u32> {
        let r = f.expect(who, b"item", &test_stateid(&[id])?, 0, "TEST_STATEID")?;
        r.words().get(1).copied().ok_or(BAD_XDR)
    };
    assert_eq!(tested(&f, &mut p)?, 0);
    assert_eq!(
        tested(&f, &mut other)?,
        BAD_STATE.0,
        "not the foreign clientid's"
    );
    let id = f
        .expect(
            &mut p,
            b"item",
            &downgrade_seq(55, id, 3, 0),
            0,
            "OPEN_DOWNGRADE",
        )?
        .stateid()?;
    f.expect(&mut p, b"item", &close_seq(99, id), 0, "CLOSE")?;
    let gone = f.expect(&mut p, b"item", &test_stateid(&[id])?, 0, "TEST_STATEID")?;
    assert_eq!(gone.words().get(1).copied(), Some(BAD_STATE.0));
    Ok(())
}

// 18.18.3: the new share_access and share_deny "MUST be" a combination of
// those the client has granted through OPENs. "The bits in share_access
// SHOULD equal the union of the share_access bits ... specified for some
// subset of the OPENs in effect for the current open-owner on the current
// file." After OPEN(READ) and OPEN(WRITE) of one owner, READ alone and WRITE
// alone are such subsets (ST-D05); a request that adds access or deny no OPEN
// asked for SHOULD draw INVAL, and after a downgrade to WRITE alone READ is
// no longer granted separately. "It is not possible for the OPEN_DOWNGRADE
// request to be denied", so SHARE_DENIED never occurs.
#[test]
fn st_d05_downgrade_only_to_a_combination_in_effect() -> Result<()> {
    for (to_access, then_read) in [(1, None), (2, Some(1))] {
        let f = Fixture::new()?;
        item(&f)?;
        let mut p = f.caller(true)?;
        f.expect(&mut p, b"item", &open_fh(1, 0, b"o")?, 0, "OPEN READ")?;
        let id = f
            .expect(&mut p, b"item", &open_fh(2, 0, b"o")?, 0, "OPEN WRITE")?
            .stateid()?;
        let got = f.on(&mut p, b"item", &downgrade(id, to_access, 0))?;
        assert_eq!(got.status, 0, "downgrade to {to_access} of READ and WRITE");
        if let Some(read) = then_read {
            let id = got.stateid()?;
            let again = f.on(&mut p, b"item", &downgrade(id, read, 0))?.status;
            assert_eq!(
                again, INVAL.0,
                "READ was not granted separately after the WRITE downgrade"
            );
        }
    }
    for (access, deny) in [(2, 0), (3, 0), (1, 3), (1, 1), (1, 2)] {
        let f = Fixture::new()?;
        item(&f)?;
        let mut p = f.caller(true)?;
        let id = f
            .expect(&mut p, b"item", &open_fh(1, 0, b"o")?, 0, "OPEN")?
            .stateid()?;
        let got = f.on(&mut p, b"item", &downgrade(id, access, deny))?.status;
        assert_eq!(got, INVAL.0, "access {access} deny {deny}");
    }
    Ok(())
}

// 18.16.3: an UNCHECKED4 create of an existing file with size 0 truncates it.
// Pinned observation, not an RFC rule: truncating through an OPEN whose
// share_access lacks WRITE is refused (INVAL, from ftruncate on a read-only
// descriptor) and leaves the bytes; the RFC does not name the error, so the row
// is marked for a Linux nfsd comparison.
#[test]
fn a_truncating_open_without_write_access_leaves_the_file_alone() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let mut p = f.caller(true)?;
    // UNCHECKED4, attrs: bitmap [size], 8 bytes of 0, CLAIM_NULL.
    let truncate = [1, 0, 1, 16, 8, 0, 0, 0];
    let read_only = open_named(1, 0, b"o", &truncate, b"item")?;
    f.expect(&mut p, b"", &read_only, INVAL.0, "OPEN READ with size 0")?;
    assert_eq!(fs::read(f.root.join("item"))?, b"keep");
    let both = open_named(3, 0, b"o", &truncate, b"item")?;
    let opened = f.expect(&mut p, b"", &both, 0, "OPEN BOTH with size 0")?;
    assert_eq!(fs::read(f.root.join("item"))?, b"");
    // 18.16.2: the reply's attrset names the attribute the server applied:
    // stateid (4 words), change_info (5), rflags, then the bitmap4 [size].
    assert_eq!(
        opened.words().get(10..12),
        Some(&[1, 1 << 4][..]),
        "attrset"
    );
    Ok(())
}

// 18.2.4: CLOSE returns the invalid special stateid (seqid NFS4_UINT32_MAX,
// other zero) and keeps the current filehandle (16.2); 18.2.3: it frees byte-
// range locks the server MAY free; CLOSE without a filehandle is NOFILEHANDLE;
// the closed stateid is BAD_STATEID afterwards.
#[test]
fn close_returns_the_invalid_stateid_frees_locks_and_keeps_the_filehandle() -> Result<()> {
    let f = Fixture::new()?;
    item(&f)?;
    let (mut a, mut b) = (f.caller(true)?, f.caller(true)?);
    let id = f
        .expect(&mut a, b"item", &open_fh(3, 0, b"o")?, 0, "OPEN")?
        .stateid()?;
    let held = f
        .expect(
            &mut a,
            b"item",
            &lock_new(id, b"holder", WRITE_LT, 0, 0, 5)?,
            0,
            "LOCK",
        )?
        .stateid()?;
    let mut getfh = Output::default();
    getfh.word(10);
    let closed = f.at_all(&mut a, Place::Child(b"item"), &[&close(id), &getfh])?;
    assert_eq!(closed.status, 0, "the current filehandle survives CLOSE");
    assert_eq!(
        closed.words().get(..4),
        Some(&[u32::MAX, 0, 0, 0][..]),
        "CLOSE returns the invalid stateid"
    );
    // The lock went with the open: its stateid is gone and another client
    // can lock the range.
    let tested = f.expect(&mut a, b"item", &test_stateid(&[held])?, 0, "TEST_STATEID")?;
    assert_eq!(tested.words(), [1, BAD_STATE.0]);
    f.expect(&mut a, b"item", &close(id), BAD_STATE.0, "second CLOSE")?;
    let other = f
        .expect(&mut b, b"item", &open_fh(3, 0, b"p")?, 0, "OPEN")?
        .stateid()?;
    let theirs = lock_new(other, b"theirs", WRITE_LT, 0, 0, 5)?;
    f.expect(&mut b, b"item", &theirs, 0, "LOCK by another client")?;
    f.at(&mut a, Place::Nothing, &close(id))
        .map(|r| assert_eq!(r.status, NO_FH.0))?;
    Ok(())
}

// 18.16.4: a symlink component is SYMLINK, a directory ISDIR, any other
// non-regular object WRONG_TYPE; a current filehandle that is not a directory
// for CLAIM_NULL is NOTDIR.
#[test]
fn open_of_a_non_regular_object_gets_its_specific_type_error() -> Result<()> {
    const NULL: &[u32] = &[0, 0]; // OPEN4_NOCREATE, CLAIM_NULL (name follows)
    let f = Fixture::new()?;
    item(&f)?;
    fs::create_dir(f.root.join("dir"))?;
    std::os::unix::fs::symlink("item", f.root.join("link"))?;
    assert!(
        std::process::Command::new("mkfifo")
            .arg(f.root.join("fifo"))
            .status()?
            .success()
    );
    let mut p = f.caller(true)?;
    for (name, want) in [
        (&b"link"[..], SYMLINK.0),
        (b"dir", ISDIR.0),
        (b"fifo", WRONG_TYPE.0),
    ] {
        let by_name = open_named(1, 0, b"o", NULL, name)?;
        assert_eq!(
            f.at(&mut p, Place::Root, &by_name)?.status,
            want,
            "CLAIM_NULL {name:?}"
        );
        let by_fh = open_fh(1, 0, b"o")?;
        assert_eq!(
            f.at(&mut p, Place::Child(name), &by_fh)?.status,
            want,
            "CLAIM_FH {name:?}"
        );
    }
    let as_dir = open_named(1, 0, b"o", NULL, b"item")?;
    assert_eq!(
        f.at(&mut p, Place::Child(b"item"), &as_dir)?.status,
        NOTDIR.0,
        "file as directory"
    );
    Ok(())
}

/// OPEN4_CREATE `how` (0 UNCHECKED4, 1 GUARDED4) of `name` for `access`, with
/// the mode (attribute 33) and nothing else.
fn create_with_mode(how: u32, access: u32, mode: u32, name: &[u8]) -> Result<Output> {
    open_named(access, 0, b"o", &[1, how, 2, 0, 2, 4, mode, 0], name)
}

// RFC 8881 §6.2.4 defines MODE4_SUID (0x800) and MODE4_SGID (0x400), and
// §18.4.3: "The createattrs field ... " gives the attributes of the new object,
// whatever its type. In a set-group-id folder the host gives the folder's group
// to every object made there; a member of that group keeps the bits it asks
// (LTP mknod05, parity with nfsd); a folder has only the SGID it inherits.
#[test]
fn every_create_kind_keeps_the_mode_asked_and_takes_the_setgid_folders_group() -> std::io::Result<()>
{
    const MEMBER_OF: u32 = 4242;
    const MODE: u32 = 0o6750;
    crate::volume::unprivileged::run_in_groups(
        "nfs::tests::volume::open::every_create_kind_keeps_the_mode_asked_and_takes_the_setgid_folders_group",
        &[MEMBER_OF],
        || {
            creates_in_a_setgid_folder(MEMBER_OF, MODE)
                .map_err(|e| std::io::Error::other(format!("{e:?}")))
        },
    )
}

/// CREATE of `name` of type `kind` (and a symlink's `target`) with the mode,
/// or with no attribute for a symlink.
fn create_object(kind: u32, name: &[u8], mode: u32) -> Result<Output> {
    let mut create = Output::default();
    create.words(&[6, kind]); // CREATE
    if kind == 5 {
        create.opaque(b"target")?;
    }
    create.opaque(name)?;
    if kind == 5 {
        create.words(&[0, 0]);
    } else {
        create.words(&[2, 0, 1 << 1, 4, mode]);
    }
    Ok(create)
}

/// One create of every kind with the mode, by the name it makes: NF4DIR,
/// NF4LNK, NF4SOCK, NF4FIFO; then OPEN's creates, one call (UNCHECKED4,
/// GUARDED4) and staged (EXCLUSIVE4_1).
fn create_every_kind(mode: u32) -> Result<[(&'static str, Output); 7]> {
    Ok([
        ("dir", create_object(2, b"dir", mode)?),
        ("link", create_object(5, b"link", mode)?),
        ("sock", create_object(6, b"sock", mode)?),
        ("fifo", create_object(7, b"fifo", mode)?),
        ("unchecked", create_with_mode(0, 2, mode, b"unchecked")?),
        ("guarded", create_with_mode(1, 2, mode, b"guarded")?),
        (
            "exclusive",
            open_named(2, 0, b"o", &[1, 3, 0, 7, 2, 0, 2, 4, mode, 0], b"exclusive")?,
        ),
    ])
}

// RFC 8881 §6.2.4 defines MODE4_SGID; the kernel's rules for it are the
// export's, as with Linux nfsd, which passes the mode to the create and sets
// none after it (`nfsd_create_setattr`: "Mode has already been set by file
// creation"). For a folder, mkdir(2): "(mode & ~umask & 01777)", and "if the
// directory containing the new file has the set-group-ID bit ... the new
// directory will also have the S_ISGID bit set" (`vfs_mkdir` masks the mode to
// S_IRWXUGO|S_ISVTX; `inode_init_owner`: "Directories are special, and always
// inherit S_ISGID"). So the SGID asked never makes a folder setgid, and a
// setgid parent makes it so whoever creates it. For what is not a folder the
// SGID asked is dropped only in a setgid folder for a caller outside its group
// (`mode_strip_sgid`, audit 10 L10-3). The server runs with umask 0, so this
// runs in a child of its own that has it.
#[test]
fn every_create_kind_takes_setgid_as_linux_does() -> std::io::Result<()> {
    crate::volume::unprivileged::run(
        "nfs::tests::volume::open::every_create_kind_takes_setgid_as_linux_does",
        || {
            rustix::process::umask(rustix::fs::Mode::empty());
            creates_outside_a_setgid_folders_group()
                .and_then(|()| creates_in_a_plain_folder())
                .map_err(|e| std::io::Error::other(format!("{e:?}")))
        },
    )
}

/// The folder's group is made root's, of which the test process is no member.
fn creates_outside_a_setgid_folders_group() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new()?;
    // Before the group changes: a chmod by one outside it would drop the bit.
    fs::set_permissions(&f.root, fs::Permissions::from_mode(0o2777))?;
    let chgrp = std::process::Command::new("sudo")
        .args(["-n", "chgrp", "0"])
        .arg(&f.root)
        .status()?;
    assert!(chgrp.success(), "sudo chgrp 0 failed");
    creates_end_as(&f, 0, 0o2750, 0o2750, 0o750)
}

fn creates_in_a_plain_folder() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new()?;
    fs::set_permissions(&f.root, fs::Permissions::from_mode(0o777))?;
    let own = rustix::process::getegid().as_raw();
    creates_end_as(&f, own, 0o2750, 0o750, 0o2750)
}

/// Create every kind with `asked` in the export's root: each has `group`, the
/// folder the mode `folder` and the others `other`.
fn creates_end_as(f: &Fixture, group: u32, asked: u32, folder: u32, other: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let mut p = f.caller(true)?;
    for (name, create) in create_every_kind(asked)? {
        f.expect(&mut p, b"", &create, 0, name)?;
        let made = fs::symlink_metadata(f.root.join(name))?;
        assert_eq!(made.gid(), group, "{name}: group");
        // A symbolic link has no mode of its own.
        if !made.is_symlink() {
            let mode = if name == "dir" { folder } else { other };
            assert_eq!(made.mode() & 0o7777, mode, "{name}: mode");
        }
    }
    Ok(())
}

fn creates_in_a_setgid_folder(group: u32, mode: u32) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
    let f = Fixture::new()?;
    assert_ne!(rustix::process::getegid().as_raw(), group);
    chown(&f.root, None, Some(group))?;
    fs::set_permissions(&f.root, fs::Permissions::from_mode(0o2775))?;
    let mut p = f.caller(true)?;
    for (name, create) in create_every_kind(mode)? {
        f.expect(&mut p, b"", &create, 0, name)?;
        let made = fs::symlink_metadata(f.root.join(name))?;
        assert_eq!(made.gid(), group, "{name}: group");
        // A symbolic link has no mode of its own.
        if !made.is_symlink() {
            // A folder has no set-ID bit but the SGID it inherits (mkdir(2)).
            let expected = if name == "dir" {
                mode & 0o1777 | 0o2000
            } else {
                mode
            };
            assert_eq!(made.mode() & 0o7777, expected, "{name}: mode");
        }
    }
    Ok(())
}

// Parity with a local file system (and Linux nfsd, which sets no mode after it
// creates): mkdir(2) "if the directory containing the new file has the
// set-group-ID bit ... the new directory will also have the S_ISGID bit set",
// and open(2) and mknod(2) keep an S_ISGID without S_IXGRP. A caller outside
// the folder's group keeps that bit on every create, with a default ACL or
// without: the server's own fix-up of the mode must not take it. Each object is
// compared with what the same caller's system call makes beside it.
#[test]
fn a_create_keeps_the_setgid_a_local_create_keeps() -> std::io::Result<()> {
    crate::volume::unprivileged::run(
        "nfs::tests::volume::open::a_create_keeps_the_setgid_a_local_create_keeps",
        || {
            rustix::process::umask(rustix::fs::Mode::empty());
            creates_beside_local_ones(false)
                .and_then(|()| creates_beside_local_ones(true))
                .map_err(|e| std::io::Error::other(format!("{e:?}")))
        },
    )
}

/// Create every kind in a setgid folder of root's group, of which the test
/// process is no member, and the same with system calls.
fn creates_beside_local_ones(default_acl: bool) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    const ASKED: u32 = 0o2640;
    let f = Fixture::new()?;
    // Before the group changes: a chmod by one outside it would drop the bit.
    fs::set_permissions(&f.root, fs::Permissions::from_mode(0o2777))?;
    if default_acl {
        rustix::fs::setxattr(
            &f.root,
            "system.posix_acl_default",
            &closing_default_acl(),
            rustix::fs::XattrFlags::empty(),
        )?;
    }
    let chgrp = std::process::Command::new("sudo")
        .args(["-n", "chgrp", "0"])
        .arg(&f.root)
        .status()?;
    assert!(chgrp.success(), "sudo chgrp 0 failed");
    let mut p = f.caller(true)?;
    for (name, create) in create_every_kind(ASKED)? {
        // A symbolic link has no mode of its own.
        if name == "link" {
            continue;
        }
        f.expect(&mut p, b"", &create, 0, name)?;
        let local = f.root.join(format!("local-{name}"));
        make_locally(name, &local, ASKED)?;
        let made = fs::symlink_metadata(f.root.join(name))?;
        let like = fs::symlink_metadata(&local)?;
        assert_eq!(
            (made.mode(), made.gid()),
            (like.mode(), like.gid()),
            "{name}, default ACL {default_acl}: mode and group"
        );
        assert_eq!(like.mode() & 0o2000, 0o2000, "{name}: local setgid");
    }
    Ok(())
}

/// The system call that makes what [`create_every_kind`] calls `name`.
fn make_locally(name: &str, path: &std::path::Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let special = match name {
        "dir" => return Ok(fs::DirBuilder::new().mode(mode).create(path)?),
        "sock" => rustix::fs::FileType::Socket,
        "fifo" => rustix::fs::FileType::Fifo,
        _ => {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(path)?;
            return Ok(());
        }
    };
    let mode = rustix::fs::Mode::from_bits_truncate(mode);
    rustix::fs::mknodat(rustix::fs::CWD, path, special, mode, 0)?;
    Ok(())
}

// RFC 8881 §18.16.3: the createattrs are those of the new file. A file made by
// one create call has the mode asked, set-ID bits included, whatever the mode
// says of the access being opened: the OPEN that made it writes through it.
// A default ACL of the folder narrows nothing (as for nfsd, which sets the
// mode after it creates).
#[test]
fn a_plain_create_ends_with_the_mode_asked() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    for (n, (how, access, mode)) in [(0, 2, 0o444), (1, 3, 0o4750), (0, 1, 0o644)]
        .into_iter()
        .enumerate()
    {
        let name = format!("f{n}");
        let create = create_with_mode(how, access, mode, name.as_bytes())?;
        let id = f
            .expect(&mut p, b"", &create, 0, "OPEN CREATE")?
            .stateid()?;
        let shown = fs::metadata(f.root.join(&name))?.permissions().mode();
        assert_eq!(shown & 0o7777, mode, "{name}");
        if access & 2 != 0 {
            let write = write(id, 0, 2, b"data")?;
            f.expect(&mut p, name.as_bytes(), &write, 0, "WRITE")?;
            assert_eq!(fs::read(f.root.join(&name))?, b"data", "{name}");
        }
    }
    rustix::fs::setxattr(
        &f.root,
        "system.posix_acl_default",
        &closing_default_acl(),
        rustix::fs::XattrFlags::empty(),
    )?;
    let create = create_with_mode(0, 2, 0o644, b"narrowed")?;
    f.expect(&mut p, b"", &create, 0, "OPEN CREATE under a default ACL")?;
    let shown = fs::metadata(f.root.join("narrowed"))?.permissions().mode();
    assert_eq!(shown & 0o7777, 0o644);
    Ok(())
}

// RFC 8881 §18.16.3: "the server MUST commit the file to stable storage"
// before the reply, with the attributes it set. A default ACL narrows the mode
// ext4 makes the file with; the mode set after that may be in a later journal
// transaction than the name, which only the file's own flush waits for.
#[test]
fn a_mode_set_after_the_create_is_flushed_with_the_file() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    rustix::fs::setxattr(
        &f.root,
        "system.posix_acl_default",
        &closing_default_acl(),
        rustix::fs::XattrFlags::empty(),
    )?;
    let flushed = std::sync::Arc::new(std::sync::Mutex::new(None));
    let seen = flushed.clone();
    f.export
        .volume
        .hook_next_sync_for_test(Box::new(move |file| {
            if let (Ok(mut seen), Ok(metadata)) = (seen.lock(), file.metadata()) {
                *seen = Some(metadata.ino());
            }
            None
        }));
    let create = create_with_mode(0, 2, 0o644, b"narrowed")?;
    f.expect(&mut p, b"", &create, 0, "OPEN CREATE under a default ACL")?;
    let made = fs::metadata(f.root.join("narrowed"))?.ino();
    assert_eq!(flushed.lock().ok().and_then(|ino| *ino), Some(made));
    Ok(())
}

/// A default ACL: version 2; owner rwx, group and other nothing.
fn closing_default_acl() -> Vec<u8> {
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perm) in [(1u16, 7u16), (4, 0), (0x20, 0)] {
        acl.extend(tag.to_le_bytes());
        acl.extend(perm.to_le_bytes());
        acl.extend(u32::MAX.to_le_bytes());
    }
    acl
}

// RFC 8881 §18.16.3: a failed OPEN creates nothing. The fault fails the OPEN
// after its file has its name.
#[test]
fn a_create_that_fails_takes_its_name_back() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    let create = create_with_mode(0, 2, 0o644, b"n")?;
    {
        let _armed = crate::volume::arm_fault("created=errno:5")?;
        f.expect(&mut p, b"", &create, crate::status::IO.0, "OPEN")?;
        assert!(!f.root.join("n").exists());
    }
    f.expect(&mut p, b"", &create, 0, "OPEN after the fault")?;
    assert!(f.root.join("n").exists());
    Ok(())
}

// RFC 8881 §18.16.3: "If the server finds an existing file": UNCHECKED4 opens
// it and leaves its bytes, GUARDED4 is NFS4ERR_EXIST. The name is made by a
// process on the host between the server's last look and its create.
#[test]
fn a_name_made_under_a_create_is_an_existing_file() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    for (how, name, want) in [(0, "u", 0), (1, "g", crate::status::EXIST.0)] {
        let path = f.root.join(name);
        let made = path.clone();
        let _armed = crate::seam::arm_before_settle(move || {
            let _ = fs::write(made, b"theirs");
        });
        let create = create_with_mode(how, 2, 0o644, name.as_bytes())?;
        f.expect(&mut p, b"", &create, want, "OPEN")?;
        assert_eq!(fs::read(&path)?, b"theirs", "{name}");
    }
    Ok(())
}

// RFC 8881 §18.16.3: "a size of zero in createattrs truncates it". The name is
// made on the host between the server's last look and its create, so the file
// is one that exists: it is truncated only for an OPEN that may write, and the
// one that made the new file reads back empty with size among the attributes
// applied.
#[test]
fn a_truncating_create_that_loses_the_race_truncates_under_its_checks() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    // UNCHECKED4, attrs: bitmap [size], 8 bytes of 0, CLAIM_NULL.
    let truncate = [1, 0, 1, 16, 8, 0, 0, 0];
    let cases = [
        ("new", false, 3, 0),
        ("theirs", true, 3, 0),
        ("kept", true, 1, INVAL.0),
    ];
    for (name, raced, access, want) in cases {
        let path = f.root.join(name);
        let made = path.clone();
        let _armed = raced.then(|| {
            crate::seam::arm_before_settle(move || {
                let _ = fs::write(made, b"theirs");
            })
        });
        let create = open_named(access, 0, b"o", &truncate, name.as_bytes())?;
        let reply = f.expect(&mut p, b"", &create, want, "OPEN")?;
        let left: &[u8] = if want == 0 { b"" } else { b"theirs" };
        assert_eq!(fs::read(&path)?, left, "{name}");
        if want == 0 {
            assert_eq!(reply.words().get(10..12), Some(&[1, 1 << 4][..]), "{name}");
        }
    }
    Ok(())
}

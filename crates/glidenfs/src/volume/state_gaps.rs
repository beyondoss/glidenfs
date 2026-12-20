//! Dispatcher-level checks for the state audit's gap rows. Every expected
//! value is quoted from RFC 8881 in the comment above its test, never from
//! what the code returns. Section numbers are RFC 8881.
use super::*;
use crate::status::{BAD_STATE, BAD_XDR, DELAY, GRACE, LOCKED, NO_FH, NO_GRACE, ROFS, SERVERFAULT};

pub(super) fn code<T>(r: Result<T>) -> u32 {
    r.err().map_or(0, |e| e.0)
}

pub(super) fn fixture<T>(test: impl FnOnce(&Volume, &Path) -> Result<T>) -> Result<T> {
    let path =
        std::env::temp_dir().join(format!("glidenfs-gaps-{:x}", u64::from_be_bytes(random()?)));
    std::fs::create_dir(&path)?;
    let run = || -> Result<T> {
        std::fs::write(path.join("item"), b"")?;
        std::fs::write(path.join("elsewhere"), b"")?;
        std::fs::create_dir(path.join("dir"))?;
        std::os::unix::fs::symlink("item", path.join("link"))?;
        let made = std::process::Command::new("mkfifo")
            .arg(path.join("fifo"))
            .status()?;
        assert!(made.success());
        let volume = Volume::new(&path)?;
        test(&volume, &path)
    };
    let result = run();
    std::fs::remove_dir_all(&path)?;
    result
}

pub(super) fn at<'a>(volume: &'a Volume, client: u64, name: &[u8]) -> Result<Files<'a>> {
    let mut files = volume.compound(ClientId(client));
    let node = if name.is_empty() {
        volume.root.clone()
    } else {
        volume.open_child(&volume.root, name)?
    };
    files.set(Handle::Real(node));
    Ok(files)
}

// OPEN4args up to the claim: seqid, access, deny, clientid, owner, then `tail`
// (open-how and claim words) and the name where the claim has one.
pub(super) fn open_args(
    seqid: u32,
    access: u32,
    deny: u32,
    clientid: u64,
    owner: &[u8],
    tail: &[u32],
    name: &[u8],
) -> Result<Output> {
    let mut a = Output::default();
    a.words(&[seqid, access, deny]);
    a.quad(clientid);
    a.opaque(owner)?;
    a.words(tail);
    if !name.is_empty() {
        a.opaque(name)?;
    }
    Ok(a)
}

pub(super) const FH: &[u32] = &[0, 4]; // OPEN4_NOCREATE, CLAIM_FH
const NULL: &[u32] = &[0, 0]; // OPEN4_NOCREATE, CLAIM_NULL (name follows)
const CREATE: &[u32] = &[1, 1, 0, 0, 0]; // GUARDED, no attrs, CLAIM_NULL

pub(super) fn open(files: &mut Files<'_>, args: &Output) -> Result<Vec<u8>> {
    let mut out = Output::default();
    files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    Ok(out.0)
}

pub(super) fn plain(
    files: &mut Files<'_>,
    owner: &[u8],
    access: u32,
    deny: u32,
) -> Result<StateId> {
    let out = open(files, &open_args(0, access, deny, 0, owner, FH, b"")?)?;
    StateId::decode(&mut Input(&out))
}

pub(super) fn op(files: &mut Files<'_>, number: u32, args: &Output) -> Result<Vec<u8>> {
    let mut out = Output::default();
    files.operation(number, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    Ok(out.0)
}

pub(super) fn stateid_then(id: StateId, rest: &[u32]) -> Output {
    let mut a = Output::default();
    id.encode(&mut a);
    a.words(rest);
    a
}

fn special(seq: u32, byte: u8) -> StateId {
    StateId {
        seq,
        other: Other([byte; 12]),
    }
}

// 18.16.3: CLAIM_NULL and CLAIM_FH are ordinary opens, so they get GRACE until
// the client's RECLAIM_COMPLETE; CLAIM_PREVIOUS has no role without a grace
// period (NO_GRACE, 15.1.9.3); the CUR delegation claims are valid in grace
// and designate a delegation that was never granted (BAD_STATE.0, in the OPEN
// error list); the PREV delegation claims are optional, refused with NO_GRACE
// (not NOTSUPP, which 15.2 omits from OPEN) once the GRACE gate has passed;
// open_claim_type4 values above 6 do not decode; a create must carry a name,
// which CLAIM_FH and CLAIM_PREVIOUS lack (INVAL).
type Claim<'a> = (&'a str, Vec<u32>, &'a [u8], bool, u32, u32);

#[test]
fn open_claim_types_follow_18_16_3() -> Result<()> {
    let stateid = [0, 0, 0, 0];
    let with = |head: &[u32], tail: &[u32]| [head, tail].concat();
    // (label, open-how and claim words, name, on the file, GRACE state, after)
    let table: Vec<Claim> = vec![
        ("NULL", with(NULL, &[]), b"item", false, GRACE.0, 0),
        ("FH", with(FH, &[]), b"", true, GRACE.0, 0),
        (
            "create NULL",
            with(CREATE, &[]),
            b"fresh",
            false,
            GRACE.0,
            0,
        ),
        ("create FH", vec![1, 1, 0, 0, 4], b"", true, GRACE.0, 22),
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
        ("claim 7", vec![0, 7], b"", true, BAD_XDR.0, BAD_XDR.0),
    ];
    for (label, tail, name, on_file, before, after) in table {
        for (complete, want) in [(false, before), (true, after)] {
            fixture(|volume, _| {
                let mut files = at(volume, 1, if on_file { b"item" } else { b"" })?;
                if complete {
                    files.reclaimed()?;
                }
                let args = open_args(0, 3, 0, 0, b"owner", &tail, name)?;
                assert_eq!(
                    code(open(&mut files, &args)),
                    want,
                    "{label}, RECLAIM_COMPLETE {complete}"
                );
                Ok(())
            })?;
        }
    }
    Ok(())
}

// 18.16.4 and 9.7: share_access & ~WANT_MASK MUST be READ, WRITE or BOTH and
// share_deny one of the four deny values, else INVAL; 18.18.3 requires the
// same of OPEN_DOWNGRADE (want bits are ignored there).
#[test]
fn share_values_outside_the_defined_set_are_inval() -> Result<()> {
    fixture(|volume, _| {
        for access in [0, 4, 5, 6, 7, 0x100, 0x104] {
            let mut files = at(volume, 1, b"item")?;
            files.reclaimed()?;
            let args = open_args(0, access, 0, 0, b"a", FH, b"")?;
            assert_eq!(code(open(&mut files, &args)), 22, "OPEN access {access:#x}");
        }
        for deny in [4, 5, 6, 7, 8, 0x100, u32::MAX] {
            let mut files = at(volume, 1, b"item")?;
            files.reclaimed()?;
            let args = open_args(0, 3, deny, 0, b"a", FH, b"")?;
            assert_eq!(code(open(&mut files, &args)), 22, "OPEN deny {deny:#x}");
        }
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        let id = plain(&mut files, b"b", 3, 0)?;
        for (access, deny, want) in [
            (0, 0, 22),
            (4, 0, 22),
            (7, 0, 22),
            (1, 4, 22),
            (1, 8, 22),
            (0x100, 0, 22),    // want bits only: no access
            (3 | 0x100, 0, 0), // want bits are ignored: a no-op downgrade
        ] {
            let args = stateid_then(id, &[0, access, deny]);
            let got = code(op(&mut files, 21, &args));
            assert_eq!(got, want, "OPEN_DOWNGRADE access {access:#x} deny {deny}");
            if got == 0 {
                break;
            }
        }
        Ok(())
    })
}

// 18.16.3 "the server MUST ignore the clientid in open_owner4 and derive it
// from the session"; seqid "MAY be any value and the server MUST ignore it"
// for OPEN (18.16.3), CLOSE (18.2.3) and OPEN_DOWNGRADE (18.18.3).
#[test]
fn seqid_and_the_owners_clientid_are_ignored() -> Result<()> {
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        let out = open(
            &mut files,
            &open_args(0x7fff_ffff, 3, 0, 0xdead_beef, b"o", FH, b"")?,
        )?;
        let id = StateId::decode(&mut Input(&out))?;
        let owner = lock(&volume.opens)?.get(&id.other).map(|o| o.client);
        assert_eq!(owner, Some(ClientId(1)));
        let args = stateid_then(id, &[55, 3, 0]);
        let id = StateId::decode(&mut Input(&op(&mut files, 21, &args)?))?;
        let mut close = Output::default();
        close.word(99);
        id.encode(&mut close);
        op(&mut files, 4, &close)?;
        assert!(lock(&volume.opens)?.is_empty());
        Ok(())
    })
}

// 18.16.1: open_owner4 is clientid plus opaque<NFS4_OPAQUE_LIMIT> (1024); a
// longer owner or a short argument does not decode.
#[test]
fn open_arguments_that_do_not_decode_are_badxdr() -> Result<()> {
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        let long = open_args(0, 3, 0, 0, &[7; 1025], FH, b"")?;
        assert_eq!(code(open(&mut files, &long)), BAD_XDR.0);
        let exact = open_args(0, 3, 0, 0, &[7; 1024], FH, b"")?;
        open(&mut files, &exact)?;
        let whole = open_args(0, 3, 0, 0, b"short", FH, b"")?;
        for cut in [0, 4, 8, 12, 16, 24, 28, whole.0.len() - 4] {
            let mut part = Output::default();
            part.0.extend_from_slice(whole.0.get(..cut).ok_or(BAD_XDR)?);
            assert_eq!(code(open(&mut files, &part)), BAD_XDR.0, "cut at {cut}");
        }
        Ok(())
    })
}

// 18.16.3: OPEN4_RESULT_CONFIRM "MUST NOT be returned"; LOCKTYPE_POSIX
// describes the server; PRESERVE_UNLINKED promises the file survives "through
// the grace period after server restart", which an unlinked-open file does not,
// so it stays clear. 18.16.2: cinfo is the directory's change attribute before
// and after; an open that changes nothing leaves it equal.
#[test]
fn open_result_flags_and_change_info_describe_the_directory() -> Result<()> {
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"")?;
        files.reclaimed()?;
        let before = volume.root.change()?;
        let out = open(&mut files, &open_args(0, 3, 0, 0, b"o", CREATE, b"made")?)?;
        let after = volume.root.change()?;
        let mut x = Input(&out);
        StateId::decode(&mut x)?;
        let (atomic, was, now) = (x.word()?, x.quad()?, x.quad()?);
        let flags = x.word()?;
        assert_eq!((was, now), (before, after));
        assert_ne!(was, now, "creating a name changes the directory");
        assert_eq!(atomic, 1);
        assert_eq!(flags & 0x2, 0, "CONFIRM");
        assert_eq!(flags & 0x4, 0x4, "LOCKTYPE_POSIX");
        assert_eq!(flags & 0x8, 0, "PRESERVE_UNLINKED");
        // Opening a name that exists changes nothing in the directory.
        files.set(Handle::Real(volume.root.clone()));
        let out = open(&mut files, &open_args(0, 1, 0, 0, b"p", NULL, b"item")?)?;
        let mut x = Input(&out);
        StateId::decode(&mut x)?;
        x.word()?;
        assert_eq!(x.quad()?, x.quad()?);
        Ok(())
    })
}

// 18.16.4: a symlink component is SYMLINK, a directory ISDIR, any other
// non-regular object WRONG_TYPE; a current filehandle that is not a directory
// for CLAIM_NULL is NOTDIR.
#[test]
fn open_of_a_non_regular_object_gets_its_specific_type_error() -> Result<()> {
    fixture(|volume, _| {
        for (name, want) in [(&b"link"[..], 10029), (b"dir", 21), (b"fifo", 10083)] {
            let mut files = at(volume, 1, b"")?;
            files.reclaimed()?;
            let by_name = open_args(0, 1, 0, 0, b"o", NULL, name)?;
            assert_eq!(
                code(open(&mut files, &by_name)),
                want,
                "CLAIM_NULL {name:?}"
            );
            let mut files = at(volume, 1, name)?;
            files.reclaimed()?;
            let by_fh = open_args(0, 1, 0, 0, b"o", FH, b"")?;
            assert_eq!(code(open(&mut files, &by_fh)), want, "CLAIM_FH {name:?}");
        }
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        let args = open_args(0, 1, 0, 0, b"o", NULL, b"item")?;
        assert_eq!(code(open(&mut files, &args)), 20, "file as directory");
        Ok(())
    })
}

// 18.2.4: CLOSE returns the invalid special stateid (seqid NFS4_UINT32_MAX,
// other zero) and keeps the current filehandle (16.2); 18.2.3: it frees byte-
// range locks the server MAY free; CLOSE without a filehandle is NOFILEHANDLE;
// the closed stateid is BAD_STATE.0 afterwards.
#[test]
fn close_returns_the_invalid_stateid_frees_locks_and_keeps_the_filehandle() -> Result<()> {
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        let id = plain(&mut files, b"o", 3, 0)?;
        let mut lock_args = Output::default();
        lock_args.words(&[2, 0]);
        lock_args.quad(0);
        lock_args.quad(5);
        lock_args.words(&[1, 0]);
        id.encode(&mut lock_args);
        lock_args.word(0);
        lock_args.quad(0);
        lock_args.opaque(b"holder")?;
        let held = StateId::decode(&mut Input(&op(&mut files, 12, &lock_args)?))?;
        let mut close = Output::default();
        close.word(0);
        id.encode(&mut close);
        let reply = op(&mut files, 4, &close)?;
        let mut x = Input(&reply);
        assert_eq!(x.word()?, u32::MAX);
        assert_eq!(x.fixed::<12>()?, [0; 12]);
        x.end()?;
        assert!(files.has_handle(), "current filehandle survives CLOSE");
        // The lock went with the open: its stateid is gone and another client
        // can lock the range.
        let mut ids = Output::default();
        ids.word(1);
        held.encode(&mut ids);
        let out = op(&mut files, 55, &ids)?;
        assert_eq!(Input(&out).quad()?, (1 << 32) | u64::from(BAD_STATE.0));
        assert_eq!(code(op(&mut files, 4, &close)), BAD_STATE.0);
        let mut b = at(volume, 2, b"item")?;
        b.reclaimed()?;
        let other = plain(&mut b, b"p", 3, 0)?;
        let mut args = Output::default();
        args.words(&[2, 0]);
        args.quad(0);
        args.quad(5);
        args.words(&[1, 0]);
        other.encode(&mut args);
        args.word(0);
        args.quad(0);
        args.opaque(b"theirs")?;
        op(&mut b, 12, &args)?;
        let mut bare = volume.compound(ClientId(1));
        assert_eq!(code(op(&mut bare, 4, &close)), NO_FH.0);
        Ok(())
    })
}

// 8.2.3: anonymous (0, 0) and the all-ones READ bypass are denied by an open's
// deny mode ("access will be denied"); WRITE and SETATTR treat bypass as
// anonymous; for READ the server MAY grant it anyway, and this server does not
// (pinned here so a change is deliberate).
#[test]
fn anonymous_and_bypass_stateids_honour_an_opens_deny_mode() -> Result<()> {
    let io = |files: &mut Files<'_>, op_number: u32, id: StateId| -> u32 {
        let mut args = Output::default();
        id.encode(&mut args);
        args.quad(0);
        if op_number == 25 {
            args.word(1);
        } else {
            args.word(0);
            args.opaque(b"x").ok();
        }
        code(op(files, op_number, &args))
    };
    for (deny, read, write) in [
        (2, 0, LOCKED.0),
        (1, LOCKED.0, 0),
        (3, LOCKED.0, LOCKED.0),
        (0, 0, 0),
    ] {
        fixture(|volume, _| {
            let mut a = at(volume, 1, b"item")?;
            a.reclaimed()?;
            plain(&mut a, b"holder", 3, deny)?;
            let mut b = at(volume, 2, b"item")?;
            b.reclaimed()?;
            for id in [special(0, 0), special(u32::MAX, 0xff)] {
                assert_eq!(io(&mut b, 25, id), read, "READ {id:?} deny {deny}");
                assert_eq!(io(&mut b, 38, id), write, "WRITE {id:?} deny {deny}");
            }
            Ok(())
        })?;
    }
    Ok(())
}

// 16.2.3.1.2 Figures 4 and 5: the current stateid follows OPEN, LOCK and LOCKU
// and is saved and restored with the filehandle by SAVEFH and RESTOREFH; 8.2.3
// and Figure 6: (1, 0) with no current stateid (PUTFH resets it to the special
// (0, 0)) is BAD_STATE.0. Figure 5 itself WRITEs (1, 0) after a PUTFH, which
// contradicts Figure 6 and 8.2.3; the contradiction is left to the audit note.
#[test]
fn the_current_stateid_follows_16_2_3_1_2() -> Result<()> {
    fixture(|volume, _| {
        let read = |files: &mut Files<'_>| {
            let mut args = Output::default();
            special(1, 0).encode(&mut args);
            args.quad(0);
            args.word(1);
            code(op(files, 25, &args))
        };
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        assert_eq!(read(&mut files), BAD_STATE.0, "PUTFH leaves (0, 0)");
        let sid1 = plain(&mut files, b"o", 3, 0)?;
        assert_eq!(read(&mut files), 0, "OPEN sets the current stateid");
        let mut lock_args = Output::default();
        lock_args.words(&[2, 0]);
        lock_args.quad(0);
        lock_args.quad(1024);
        lock_args.words(&[1, 0]);
        sid1.encode(&mut lock_args);
        lock_args.word(0);
        lock_args.quad(0);
        lock_args.opaque(b"holder")?;
        let sid2 = StateId::decode(&mut Input(&op(&mut files, 12, &lock_args)?))?;
        assert_eq!(files.state, Some(sid2));
        assert_eq!(read(&mut files), 0);
        let mut unlock = Output::default();
        unlock.words(&[2, 0]);
        special(1, 0).encode(&mut unlock);
        unlock.quad(0);
        unlock.quad(1024);
        let sid3 = StateId::decode(&mut Input(&op(&mut files, 14, &unlock)?))?;
        assert_eq!((sid3.other, sid3.seq), (sid2.other, sid2.seq + 1));
        assert_eq!(files.state, Some(sid3));
        op(&mut files, 32, &Output::default())?; // SAVEFH
        files.set(Handle::Real(volume.open_child(&volume.root, b"elsewhere")?));
        assert_eq!(read(&mut files), BAD_STATE.0, "a stateid of another file");
        op(&mut files, 31, &Output::default())?; // RESTOREFH
        assert_eq!(files.state, Some(sid3));
        assert_eq!(read(&mut files), 0);
        // CLOSE (1, 0) closes the open and leaves the invalid stateid current.
        let mut close = Output::default();
        close.word(0);
        special(1, 0).encode(&mut close);
        op(&mut files, 21, &stateid_then(sid1, &[0, 3, 0]))?; // downgrade bumps it
        op(&mut files, 4, &close)?;
        assert_eq!(read(&mut files), BAD_STATE.0, "after CLOSE");
        Ok(())
    })
}

// 8.2: stateids apply "to all sessions associated with the given client ID",
// so a different compound (session) of the same client can use and close one.
#[test]
fn a_stateid_works_from_another_session_of_the_same_client() -> Result<()> {
    fixture(|volume, _| {
        let mut first = at(volume, 1, b"item")?;
        first.reclaimed()?;
        let id = plain(&mut first, b"o", 3, 0)?;
        let mut second = at(volume, 1, b"item")?;
        let mut close = Output::default();
        close.word(0);
        id.encode(&mut close);
        op(&mut second, 4, &close)?;
        Ok(())
    })
}

// 8.2.4 and 18.48.3: a stateid from a previous server instance is never
// recognised ("session semantics prevent" it; TEST_STATEID does not consider a
// previous instance): BAD_STATE.0 everywhere.
#[test]
fn stateids_of_a_previous_server_instance_are_bad() -> Result<()> {
    fixture(|volume, path| {
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        let old = plain(&mut files, b"o", 3, 0)?;
        let again = Volume::new(path)?;
        let mut files = at(&again, 1, b"item")?;
        files.reclaimed()?;
        let new = plain(&mut files, b"o", 3, 0)?;
        assert_ne!(old.other, new.other);
        for number in [4, 21, 45, 25] {
            let args = match number {
                4 => {
                    let mut a = Output::default();
                    a.word(0);
                    old.encode(&mut a);
                    a
                }
                21 => stateid_then(old, &[0, 3, 0]),
                25 => stateid_then(old, &[0, 0, 0, 1]),
                _ => stateid_then(old, &[]),
            };
            assert_eq!(
                code(op(&mut files, number, &args)),
                BAD_STATE.0,
                "op {number}"
            );
        }
        let mut ids = Output::default();
        ids.word(1);
        old.encode(&mut ids);
        assert_eq!(
            Input(&op(&mut files, 55, &ids)?).quad()?,
            (1 << 32) | u64::from(BAD_STATE.0)
        );
        Ok(())
    })
}

// 8.4.2.1: during grace READ and non-reclaim locking get GRACE; releasing and
// testing state stays available: TEST_STATEID, FREE_STATEID, CLOSE and
// OPEN_DOWNGRADE answer on their merits (BAD_STATE.0 here, never GRACE).
#[test]
fn releasing_and_testing_state_stays_available_during_grace() -> Result<()> {
    let path = std::env::temp_dir().join(format!(
        "glidenfs-gaps-grace-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&path)?;
    std::fs::create_dir(path.join("v000"))?;
    std::fs::write(path.join("v000/item"), b"")?;
    let result = (|| -> Result<()> {
        let eligible = |volume: &Volume| -> Result<()> {
            volume.confirm(ClientId(1), b"first", 1, None)?;
            volume.complete(ClientId(1))?;
            grace::Grant::install(volume.grant(ClientId(1), false)?, || Ok(()))
        };
        {
            let mut before = Volume::new(&path.join("v000"))?;
            before.test_grace(&path)?;
            eligible(&before)?;
        }
        let mut after = Volume::new(&path.join("v000"))?;
        after.test_grace(&path)?;
        after.confirm(ClientId(2), b"second", 1, None)?;
        after.complete(ClientId(2))?;
        let mut files = at(&after, 2, b"item")?;
        let ghost = special(1, 7);
        let mut read = Output::default();
        ghost.encode(&mut read);
        read.quad(0);
        read.word(1);
        assert_eq!(code(op(&mut files, 25, &read)), GRACE.0, "READ waits");
        let mut ids = Output::default();
        ids.word(1);
        ghost.encode(&mut ids);
        assert_eq!(
            Input(&op(&mut files, 55, &ids)?).quad()?,
            (1 << 32) | u64::from(BAD_STATE.0)
        );
        let mut close = Output::default();
        close.word(0);
        ghost.encode(&mut close);
        assert_eq!(code(op(&mut files, 4, &close)), BAD_STATE.0);
        assert_eq!(
            code(op(&mut files, 45, &stateid_then(ghost, &[]))),
            BAD_STATE.0
        );
        assert_eq!(
            code(op(&mut files, 21, &stateid_then(ghost, &[0, 3, 0]))),
            BAD_STATE.0
        );
        Ok(())
    })();
    std::fs::remove_dir_all(&path)?;
    result
}

// 9.10: parallel OPENs of one owner on one file each succeed and are ordered
// by the stateid seqid: every reply carries the same "other" and a distinct
// seqid, together 1..=N.
#[test]
fn parallel_opens_of_one_owner_get_distinct_ordered_seqids() -> Result<()> {
    const N: usize = 8;
    fixture(|volume, _| {
        let ids = std::thread::scope(|s| -> Result<Vec<StateId>> {
            let threads: Vec<_> = (0..N)
                .map(|_| {
                    s.spawn(|| -> Result<StateId> {
                        let mut files = at(volume, 1, b"item")?;
                        files.reclaimed()?;
                        plain(&mut files, b"same", 1, 0)
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|t| t.join().map_err(|_| SERVERFAULT)?)
                .collect()
        })?;
        let first = ids.first().ok_or(BAD_XDR)?;
        assert!(ids.iter().all(|id| id.other == first.other));
        let mut seqs: Vec<u32> = ids.iter().map(|id| id.seq).collect();
        seqs.sort_unstable();
        assert_eq!(
            seqs,
            (1..=u32::try_from(N).map_err(|_| BAD_XDR)?).collect::<Vec<_>>()
        );
        Ok(())
    })
}

// 18.38.2: FREE_STATEID's success reply is the status alone.
#[test]
fn free_stateid_success_has_no_result_body() -> Result<()> {
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        let id = plain(&mut files, b"o", 3, 0)?;
        let mut lock_args = Output::default();
        lock_args.words(&[2, 0]);
        lock_args.quad(0);
        lock_args.quad(1);
        lock_args.words(&[1, 0]);
        id.encode(&mut lock_args);
        lock_args.word(0);
        lock_args.quad(0);
        lock_args.opaque(b"holder")?;
        let held = StateId::decode(&mut Input(&op(&mut files, 12, &lock_args)?))?;
        let mut unlock = Output::default();
        unlock.words(&[2, 0]);
        held.encode(&mut unlock);
        unlock.quad(0);
        unlock.quad(1);
        let free = StateId::decode(&mut Input(&op(&mut files, 14, &unlock)?))?;
        assert!(op(&mut files, 45, &stateid_then(free, &[]))?.is_empty());
        Ok(())
    })
}

// 18.18.3: the new share_access and share_deny "MUST be" a combination of
// those the client has granted through OPENs. After OPEN(READ) and OPEN(WRITE)
// of one owner, READ alone is a granted combination; with a single OPEN(BOTH)
// it is not. A downgrade removes access, so it cannot conflict with another
// client's share and is never SHARE_DENIED.
#[test]
fn downgrade_accepts_only_a_previously_granted_combination() -> Result<()> {
    fixture(|volume, _| {
        let mut files = at(volume, 1, b"item")?;
        files.reclaimed()?;
        plain(&mut files, b"o", 1, 0)?;
        let both = plain(&mut files, b"o", 2, 0)?;
        assert_eq!(code(op(&mut files, 21, &stateid_then(both, &[0, 2, 0]))), 0);
        let again = lock(&volume.opens)?.get(&both.other).map(|o| o.id);
        let only_write = again.ok_or(BAD_XDR)?;
        assert_eq!(
            code(op(&mut files, 21, &stateid_then(only_write, &[0, 1, 0]))),
            22,
            "READ was not granted separately after the WRITE downgrade"
        );
        Ok(())
    })
}

// 18.16.3: an UNCHECKED4 create of an existing file with size 0 truncates it.
// Pinned observation, not an RFC rule: truncating through an OPEN whose
// share_access lacks WRITE is refused (INVAL, from ftruncate on a read-only
// descriptor) and leaves the bytes; the RFC does not name the error, so the row
// is marked for a Linux nfsd comparison.
#[test]
fn a_truncating_open_without_write_access_leaves_the_file_alone() -> Result<()> {
    fixture(|volume, path| {
        std::fs::write(path.join("item"), b"keep")?;
        let mut files = at(volume, 1, b"")?;
        files.reclaimed()?;
        // UNCHECKED4, attrs: bitmap [size], 8 bytes of 0, CLAIM_NULL.
        let truncate = [1, 0, 1, 16, 8, 0, 0, 0];
        let args = open_args(0, 1, 0, 0, b"o", &truncate, b"item")?;
        assert_eq!(code(open(&mut files, &args)), 22);
        assert_eq!(std::fs::read(path.join("item"))?, b"keep");
        let args = open_args(0, 3, 0, 0, b"o", &truncate, b"item")?;
        open(&mut files, &args)?;
        assert_eq!(std::fs::read(path.join("item"))?, b"");
        Ok(())
    })
}

// 15.2 lists ROFS for OPEN with write access on a read-only filesystem; the
// OS error maps to it. (The OPEN path on a mounted read-only filesystem needs
// a privileged fixture this suite does not have.)
#[test]
fn a_read_only_filesystem_error_maps_to_rofs() {
    assert_eq!(Status::from(rustix::io::Errno::ROFS), ROFS);
}

// RFC 8881 8.2.3: "other" is never reused. The counter stops at its end.
#[test]
fn the_stateid_counter_stops_at_the_end_instead_of_wrapping() -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    fixture(|v, _| {
        v.stateids.store(u64::MAX - 2, Relaxed);
        v.fresh_stateid()?;
        for _ in 0..4 {
            assert_eq!(v.fresh_stateid().err(), Some(DELAY));
        }
        assert_eq!(v.stateids.load(Relaxed), u64::MAX);
        Ok(())
    })
}

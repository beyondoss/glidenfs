//! Dispatcher-level checks for the state audit's gap rows. Every expected
//! value is quoted from RFC 8881 in the comment above its test, never from
//! what the code returns. Section numbers are RFC 8881.
use super::*;
use crate::status::{BAD_STATE, BAD_XDR, DELAY, GRACE, SERVERFAULT};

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

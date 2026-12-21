//! Dispatcher-level checks for the state audit's gap rows. Every expected
//! value is quoted from RFC 8881 in the comment above its test, never from
//! what the code returns. Section numbers are RFC 8881.
use super::*;
use crate::status::{BAD_STATE, BAD_XDR, DELAY, GRACE};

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

pub(super) fn open(files: &mut Files<'_>, args: &Output) -> Result<Vec<u8>> {
    let mut out = Output::default();
    files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    Ok(out.0)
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

// RFC 8881 8.2.3: "other" is never reused. The counter stops at its end.
// Kept: the counter would need 2^64 OPENs to reach its end on the wire; the
// test sets it directly.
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

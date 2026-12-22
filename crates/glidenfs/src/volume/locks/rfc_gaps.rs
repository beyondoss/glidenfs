//! Independent tests for the byte-range locking rows of
//! `verify/audit/locking-isolation.md` (Part A) that had none. Each expected
//! outcome comes from the RFC 8881 text cited at the test, never from what the
//! code returned. Test names carry the row id.
use super::tests::{FIRST, SECOND, denial, lock_args, reclaim_open, restart, run};
use super::*;
use crate::status::{BAD_STATE, DELAY, OLD_STATEID};

/// A disposable export with two regular files, a fifo and a socket.
mod independent;

fn lab(test: impl FnOnce(&Volume) -> Result<()>) -> Result<()> {
    let path = std::env::temp_dir().join(format!(
        "glidenfs-lock-gaps-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&path)?;
    let work = || -> Result<()> {
        for name in ["item", "other"] {
            std::fs::write(path.join(name), b"")?;
        }
        let made = std::process::Command::new("mkfifo")
            .arg(path.join("fifo"))
            .status()?;
        assert!(made.success());
        let _socket = std::os::unix::net::UnixListener::bind(path.join("sock"))?;
        test(&Volume::new(&path)?)
    };
    let result = work();
    std::fs::remove_dir_all(path)?;
    result
}

fn on<'a>(volume: &'a Volume, client: u64, name: &[u8]) -> Result<Files<'a>> {
    let mut files = volume.compound(ClientId(client));
    files.set(Handle::Real(volume.open_child(&volume.root, name)?));
    // RFC 8881 18.51.3: locking before RECLAIM_COMPLETE is GRACE.
    files.reclaimed()?;
    Ok(files)
}

fn open_as(files: &mut Files<'_>, owner: &[u8], access: u32) -> Result<StateId> {
    let mut args = Output::default();
    args.words(&[0, access, 0]);
    args.quad(0);
    args.opaque(owner)?;
    args.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
    let mut out = Output::default();
    files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    StateId::decode(&mut Input(&out.0))
}

/// (locktype, offset, length)
type Span = (u32, u64, u64);

/// LOCK with `new_lock_owner`: (open_seqid, lock_seqid, owner.clientid).
fn new_owner(span: Span, open: StateId, ids: (u32, u32, u64), name: &[u8]) -> Result<Output> {
    let (kind, lo, len) = span;
    let (open_seq, lock_seq, clientid) = ids;
    let mut a = Output::default();
    a.words(&[kind, 0]);
    a.quad(lo);
    a.quad(len);
    a.words(&[1, open_seq]);
    open.encode(&mut a);
    a.word(lock_seq);
    a.quad(clientid);
    a.opaque(name)?;
    Ok(a)
}

fn probe(span: Span, clientid: u64, name: &[u8]) -> Result<Output> {
    let (kind, lo, len) = span;
    let mut a = Output::default();
    a.word(kind);
    a.quad(lo);
    a.quad(len);
    a.quad(clientid);
    a.opaque(name)?;
    Ok(a)
}

fn unlock(span: Span, seqid: u32, state: StateId) -> Output {
    let (kind, lo, len) = span;
    let mut a = Output::default();
    a.words(&[kind, seqid]);
    state.encode(&mut a);
    a.quad(lo);
    a.quad(len);
    a
}

fn status(files: &mut Files<'_>, op: u32, args: &Output) -> Result<()> {
    run(files, op, args).0
}

fn granted(files: &mut Files<'_>, op: u32, args: &Output) -> Result<StateId> {
    let (result, out) = run(files, op, args);
    result?;
    StateId::decode(&mut Input(&out))
}

#[test]
fn lk_32_seqids_compare_across_the_wrap() -> Result<()> {
    // §8.2.2: after NFS4_UINT32_MAX "one (not zero) is the next seqid". The
    // comparison must treat a value just after the wrap as newer than one
    // just before it. (The printed last sentence of §8.2.2 says the
    // opposite in words but "despite ... numerically greater" cannot apply
    // to the small value; the reading used here is the only one consistent
    // with "one is the next seqid". Recorded as an open design question.)
    let other = Other([7; 12]);
    for before in [MAX_SEQ, MAX_SEQ - 1, MAX_SEQ - 4] {
        for after in [1_u32, 2, 5] {
            let old = StateId { seq: before, other };
            let new = StateId { seq: after, other };
            assert_eq!(
                old.check(new),
                Err(OLD_STATEID),
                "{before} is older than {after}"
            );
            assert_eq!(
                new.check(old),
                Err(BAD_STATE),
                "{after} is newer than {before}"
            );
            assert_eq!(new.check(new), Ok(()));
            assert_eq!(StateId { seq: 0, other }.check(new), Ok(()));
        }
    }
    Ok(())
}

const MAX_SEQ: u32 = u32::MAX;

/// Lock-owner records `volume` grants to one client, one per owner name,
/// until LOCK is refused with DELAY.
fn fill_owners(volume: &Volume, client: u64) -> Result<usize> {
    let mut f = on(volume, client, b"item")?;
    let open = open_as(&mut f, b"o", 3)?;
    let mut granted_owners = 0_usize;
    loop {
        let name = u32::try_from(granted_owners)
            // discard: TryFromIntError carries no information; test helper
            .map_err(|_| BAD_STATE)?
            .to_be_bytes();
        match status(
            &mut f,
            12,
            &new_owner((1, 0, 1), open, (0, 0, client), &name)?,
        ) {
            Ok(()) => granted_owners += 1,
            Err(DELAY) => return Ok(granted_owners),
            Err(other) => return Err(other),
        }
    }
}

#[test]
fn lk_57_exports_that_fill_the_lock_pool_leave_another_its_floor() -> Result<()> {
    // verify/isolation-design.md T4.2 (M4): lock memory is process-wide, so one
    // export's lock owners may not take what another export is guaranteed. Five
    // exports share the pool; four take everything they can, and the fifth
    // still gets the floor the budget kernel reserved for it.
    let path = std::env::temp_dir().join(format!(
        "glidenfs-lock-pool-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&path)?;
    std::fs::write(path.join("item"), b"")?;
    let work = || -> Result<()> {
        let pools = Pools::new(
            5,
            &glidenfs_kernels::descriptors::plan(65_536, 5)
                .ok_or(std::io::Error::from(std::io::ErrorKind::InvalidInput))?,
        )?;
        let volumes = (0..5)
            .map(|i| Volume::with_shares(&path, pools.share(i)?))
            .collect::<io::Result<Vec<_>>>()?;
        let mut held = 0;
        let (last, hammerers) = volumes.split_last().ok_or(BAD_STATE)?;
        for (client, volume) in (1_u64..).zip(hammerers) {
            held += fill_owners(volume, client)?;
        }
        assert!(
            held <= PROCESS_OWNERS,
            "the process pool bounds lock memory"
        );
        let floor = PROCESS_OWNERS / 5;
        assert_eq!(fill_owners(last, 5)?, floor);
        // The process pool's refusals are counted (`lock_owners_refused`) for
        // the exports it stopped; the wire reply stays DELAY.
        let first = volumes.first().ok_or(BAD_STATE)?;
        assert!(first.lock_share.refused() > 0, "pool refusal counted");
        assert!(last.lock_share.refused() > 0, "floor refusal counted");
        Ok(())
    };
    let result = work();
    std::fs::remove_dir_all(path)?;
    result
}

#[test]
fn lk_56_a_reclaim_of_a_lock_the_server_never_granted_is_accepted() -> Result<()> {
    // §15.1.9.4: a server "is not obliged" to reject a reclaim of a lock it
    // does not know (RECLAIM_BAD is optional), so the reclaim by an eligible
    // client is granted. Pinned here as the documented choice.
    restart(|volume, node| {
        let mut first = volume.compound(FIRST);
        first.set(Handle::Real(node.clone()));
        let mut second = volume.compound(SECOND);
        second.set(Handle::Real(node));
        let a = reclaim_open(&mut first, b"first")?;
        let b = reclaim_open(&mut second, b"second")?;
        run(&mut first, 12, &lock_args(2, true, a, 4, 3)?).0?;
        run(&mut second, 12, &lock_args(1, true, b, 100, 1)?).0?;
        Ok(())
    })
}

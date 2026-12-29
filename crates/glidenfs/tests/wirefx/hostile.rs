//! One volume's client takes everything it can at once while the volume beside
//! it does ordinary work. RFC 8881 §15.1.1.3 (NFS4ERR_DELAY) is the refusal it
//! may meet: "The client should wait and then try the request with a new slot
//! and sequence value." What gives back is never refused: §18.2 (CLOSE) and
//! §18.12 (LOCKU) list no quota error, and neither is answered one here.
use crate::{
    launched::Launched,
    launcher::folders,
    ops::{Out, exec, lock_new, locku},
    server::Turn,
    wire::{Client, Conn, Enc, How, Open, Res, StateId, fail, nfs},
};
use std::time::{Duration, Instant};

const BOTH: u32 = 3;
const DENY_NONE: u32 = 0;
const FILE_SYNC: u32 = 2;
const WRITE_LT: u32 = 2;
/// The state memory of the whole server, in MiB; buffers get half as much.
const MEMORY_MIB: usize = 8;
/// Past the 32 one address may hold.
const SOCKETS: usize = 48;
/// What one attack asks for at most: a run that is never refused ends.
const MOST: usize = 20_000;
const ROUNDS: usize = 200;

/// One ordinary use of a file, every answer of which must be NFS4_OK.
fn work(c: &mut Client, round: usize) -> Res<Duration> {
    let started = Instant::now();
    let name = format!("n{round}");
    let open = c.open(BOTH, DENY_NONE, b"neighbour", How::Create(name.as_bytes()))?;
    let data = [7_u8; 4096];
    let mut write = Enc::default();
    write.stateid(open.id).quad(0).word(FILE_SYNC).opaque(&data);
    let mut read = Enc::default();
    read.stateid(open.id).quad(0).word(4096);
    for (op, args) in [(nfs::WRITE, &write), (nfs::READ, &read)] {
        let (status, _) = exec(c, &open.fh, op, args)?;
        if status != nfs::OK {
            return fail(format!("the neighbour's op {op} got {status}"));
        }
    }
    let lock = match lock_new(c, &open.fh, open.id, (WRITE_LT, 0, 10), name.as_bytes())? {
        Out::Granted(id) => id,
        other => return fail(format!("the neighbour's LOCK got {other:?}")),
    };
    let unlocked = locku(c, &open.fh, lock, (0, 10))?;
    if !matches!(unlocked, Out::Granted(_)) {
        return fail(format!("the neighbour's LOCKU got {unlocked:?}"));
    }
    let closed = c.close(&open)?;
    if closed != nfs::OK {
        return fail(format!("the neighbour's CLOSE got {closed}"));
    }
    Ok(started.elapsed())
}

/// The median and 95th percentile of `ROUNDS` uses, from `first` on.
fn measure(c: &mut Client, first: usize) -> Res<(Duration, Duration)> {
    let mut took = (first..first + ROUNDS)
        .map(|round| work(c, round))
        .collect::<Res<Vec<_>>>()?;
    took.sort();
    let at = |percent: usize| took.get(ROUNDS * percent / 100).copied().ok_or("no sample");
    Ok((at(50)?, at(95)?))
}

/// What the hostile client holds.
#[derive(Default)]
struct Held {
    opens: Vec<Open>,
    /// What the first OPEN refused was answered.
    full: u32,
    locks: Vec<(Vec<u8>, StateId, u64)>,
    sockets: Vec<Conn>,
}

/// Opens, locks, sessions, connections and half-sent records, each until the
/// server refuses.
fn attack(c: &mut Client, port: u16) -> Res<Held> {
    let mut held = Held::default();
    // Opens and locks in turn, so that both are held when the memory ends.
    let (mut opening, mut locking) = (true, true);
    for n in 0..MOST {
        if opening {
            let name = format!("h{n}");
            match c.try_open(BOTH, DENY_NONE, b"hostile", How::Create(name.as_bytes()))? {
                Ok(open) => held.opens.push(open),
                Err(status) => (opening, held.full) = (false, status),
            }
        }
        let Some(open) = held.opens.first() else {
            return fail("the hostile client opened nothing");
        };
        if locking {
            let owner = format!("l{n}");
            let byte = n as u64 * 2;
            match lock_new(c, &open.fh, open.id, (WRITE_LT, byte, 1), owner.as_bytes())? {
                Out::Granted(id) => held.locks.push((open.fh.clone(), id, byte)),
                _ => locking = false,
            }
        }
        if !opening && !locking {
            break;
        }
    }
    for _ in 0..64 {
        if !matches!(c.add_session(64), Ok(Some(_))) {
            break;
        }
    }
    // A record mark that claims a transfer, and then nothing.
    for _ in 0..SOCKETS {
        let Ok(mut socket) = Conn::open_at(port) else {
            break;
        };
        if socket.compound(&Enc::default(), 0).is_ok() && socket.send_mark(1 << 20).is_ok() {
            socket.send_raw(&[0; 4096]);
        }
        held.sockets.push(socket);
    }
    Ok(held)
}

/// `Name:` of `/proc/PID/status`, in KiB.
fn resident(pid: u32) -> Res<usize> {
    let status =
        std::fs::read_to_string(format!("/proc/{pid}/status")).map_err(|e| e.to_string())?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|kib| kib.parse().ok())
        .ok_or_else(|| "no VmRSS".to_owned())
}

fn descriptors(pid: u32) -> Res<usize> {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .map(Iterator::count)
        .map_err(|e| e.to_string())
}

// The pools refuse the hostile volume and its neighbour never notices: every
// request of it is answered NFS4_OK, the server grows by no more than its
// pools, and all the hostile client holds can be given back.
#[test]
fn one_volume_taking_everything_leaves_its_neighbour_served() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("hostile", 2)?;
    let [a, b] = &folders[..] else {
        return fail("two folders");
    };
    let mib = MEMORY_MIB.to_string();
    let mut server = Launched::with_flags(&["--memory", &mib, "--recovery"], &[a, b])?;
    server.ready(&[a, b])?;
    let mut neighbour = b.client(b"neighbour", false)?;
    let mut hostile = a.client(b"hostile", false)?;
    let before = measure(&mut neighbour, 0)?;
    let pid = server.child.id();
    let (rss, fds) = (resident(pid)?, descriptors(pid)?);
    let held = attack(&mut hostile, a.port)?;
    let (grown, open) = (resident(pid)?, descriptors(pid)?);
    let during = measure(&mut neighbour, ROUNDS)?;
    eprintln!(
        "neighbour p50/p95 before {before:?} during {during:?}; resident {rss} -> {grown} KiB; \
         descriptors {fds} -> {open}; held {} opens {} locks {} sockets",
        held.opens.len(),
        held.locks.len(),
        held.sockets.len()
    );
    // The attack met a ceiling, or it proved nothing.
    if held.opens.len() == MOST && held.locks.len() == MOST {
        return fail("nothing was refused");
    }
    // The machine's pool is one of them: the volume's own tables are larger,
    // and a full one of those would answer OPEN with NFS4ERR_DQUOT.
    assert_eq!(held.full, nfs::DELAY, "what refused the OPEN");
    server.says("process_memory_refused")?;
    // Pools of 8 and 4 MiB, and as much again for what is not pooled: small
    // buffers, thread stacks and the allocator's slack.
    let most = rss + (MEMORY_MIB + MEMORY_MIB / 2) * 1024 * 2;
    assert!(grown <= most, "resident {grown} KiB past {most}");
    // Each open holds a pin and a data descriptor; each socket is one.
    let most = fds + 2 * held.opens.len() + held.sockets.len() + 256;
    assert!(open <= most, "{open} descriptors past {most}");
    drop(held.sockets);
    for (fh, id, byte) in held.locks {
        let unlocked = locku(&mut hostile, &fh, id, (byte, 1))?;
        if !matches!(unlocked, Out::Granted(_)) {
            return fail(format!("a LOCKU was refused: {unlocked:?}"));
        }
    }
    for open in &held.opens {
        let closed = hostile.close(open)?;
        if closed != nfs::OK {
            return fail(format!("a CLOSE was refused: {closed}"));
        }
    }
    work(&mut neighbour, 2 * ROUNDS)?;
    assert_eq!(server.stop(a)?, "clean", "{}", server.stderr());
    assert_eq!(server.stop(b)?, "clean", "{}", server.stderr());
    Ok(())
}

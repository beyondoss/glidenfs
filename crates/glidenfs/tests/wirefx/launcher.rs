//! The launcher's interface over the real binary (design-launcher.md): one
//! export is stopped while the others serve, and every answer keeps its
//! promise. The expectations are the design's, and RFC 8881 §8.4.2 for what a
//! client keeps across the server restart a stop is to it.
use crate::{
    grace::{BOTH, DENY_NONE, reclaim, reclaim_complete},
    launched::{Folder, LO, Launched, WAIT, fault, signal},
    restored::{commit, write_unstable},
    server::{Turn, fresh_root},
    wire::{How, Open, Res, fail, free_ports},
};
use std::{
    io::{ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Empty recovery folders, each with a port of its own.
pub(crate) fn folders(name: &str, count: usize) -> Res<Vec<Folder>> {
    free_ports(count)
        .map_err(|e| e.to_string())?
        .into_iter()
        .enumerate()
        .map(|(at, port)| {
            let root = fresh_root(&format!("{name}-{at}"), true)?;
            Ok(Folder { port, root })
        })
        .collect()
}

/// A client that writes and commits until told to stop, on a thread of its
/// own. Any failed call fails the test.
pub(crate) struct Load {
    stop: Arc<AtomicBool>,
    pub(crate) done: Arc<AtomicU64>,
    thread: std::thread::JoinHandle<Res<()>>,
}

impl Load {
    pub(crate) fn start(folder: &Folder) -> Res<Self> {
        let mut client = folder.client(b"load", false)?;
        let fh = client.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?.fh;
        let (stop, done) = (Arc::<AtomicBool>::default(), Arc::<AtomicU64>::default());
        let (halt, count) = (Arc::clone(&stop), Arc::clone(&done));
        let thread = std::thread::spawn(move || {
            while !halt.load(Ordering::Acquire) {
                let written = write_unstable(&mut client, &fh, b"data")?;
                if commit(&mut client, &fh)? != written {
                    return fail("the server restarted under a neighbour's stop");
                }
                count.fetch_add(1, Ordering::Release);
            }
            Ok(())
        });
        Ok(Self { stop, done, thread })
    }

    pub(crate) fn finish(self) -> Res<u64> {
        self.stop.store(true, Ordering::Release);
        self.thread.join().map_err(|_| "the load panicked")??;
        Ok(self.done.load(Ordering::Acquire))
    }
}

// STOP ends one export: its listener is gone and nothing holds its folder by
// the time `STOPPED ... clean` is said; the other exports' processes are the
// same ones and their clients see no failed call. A repeated STOP has the same
// answer, one for an export never served says so.
#[test]
fn a_stop_ends_one_export_and_the_others_never_notice() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-stop", 3)?;
    let all: Vec<_> = folders.iter().collect();
    let mut server = Launched::start(&all)?;
    server.ready(&all)?;
    let [a, b, c] = &folders[..] else {
        return fail("three folders");
    };
    let loads = [Load::start(a)?, Load::start(b)?];
    let mut held = c.client(b"holder", false)?;
    held.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?;
    assert!(
        server.holds(&c.root)?,
        "the check for held folders is blind"
    );

    assert_eq!(server.stop(c)?, "clean");
    assert!(!server.holds(&c.root)?, "STOPPED, and the folder is held");
    assert!(!c.listening(), "STOPPED, and still listening");
    assert_eq!(server.stop(c)?, "clean", "a repeated STOP");
    server.tell(&format!("STOP {LO} 1"))?;
    server.expect(&format!("STOPPED {LO} 1 unclean unknown"))?;

    let after: Vec<_> = loads
        .iter()
        .map(|l| l.done.load(Ordering::Acquire))
        .collect();
    let end = Instant::now() + Duration::from_secs(20);
    while loads
        .iter()
        .zip(&after)
        .any(|(l, &n)| l.done.load(Ordering::Acquire) <= n)
    {
        assert!(Instant::now() < end, "a neighbour stopped writing");
        std::thread::sleep(Duration::from_millis(10));
    }
    for load in loads {
        load.finish()?;
    }
    // The server's own shutdown stops and reports what is left.
    server.terminate()?;
    server.expect_all(&[a, b].map(|f| format!("STOPPED {LO} {} clean", f.port)))?;
    assert!(server.exit()?.success(), "{}", server.stderr());
    Ok(())
}

// BUSY says a client with a lease has a session, or grace waits for one to
// come back (RFC 8881 §8.4.2.1); IDLE that neither is so. Each is said only
// when it changes, after READY and never after STOP.
#[test]
fn idle_and_busy_follow_the_clients_of_each_export() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-idle", 2)?;
    let [a, b] = &folders[..] else {
        return fail("two folders");
    };
    let mut server = Launched::start(&[a, b])?;
    server.ready(&[a, b])?;
    server.hears("IDLE", a)?;
    server.hears("IDLE", b)?;
    let visitor = a.client(b"visitor", false)?;
    server.hears("BUSY", a)?;
    visitor.leave()?;
    server.hears("IDLE", a)?;
    server.quiet(Duration::from_secs(3))?;

    let mut holder = a.client(b"holder", false)?;
    let open = holder.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?;
    server.hears("BUSY", a)?;
    drop(holder);
    assert_eq!(server.stop(a)?, "clean");
    server.quiet(Duration::from_secs(3))?;
    // Nobody is connected, and yet the export is not idle: its holder may
    // still come back.
    server.serve(a, "")?;
    server.hears("BUSY", a)?;
    let mut back = a.client(b"holder", true)?;
    let (status, id) = reclaim(&mut back, &open.fh, (BOTH, DENY_NONE), b"o")?;
    assert_eq!((status, id.is_some()), (0, true));
    assert_eq!(reclaim_complete(&mut back)?, 0);
    server.quiet(Duration::from_secs(3))?;
    let held = Open {
        fh: open.fh,
        id: id.ok_or("no stateid")?,
    };
    assert_eq!(back.close(&held)?, 0);
    back.leave()?;
    server.hears("IDLE", a)?;
    Ok(())
}

// A volume that cannot be opened again after a panic is given up after its
// reopenings in a row. A launcher adds again when it has not heard: it must be
// told `DOWN` again, or it believes a volume nothing serves and its clients
// wait in the backlog.
#[test]
fn a_volume_that_keeps_failing_is_given_up_and_says_down_again() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-gave-up", 1)?;
    let folder = &folders[0];
    let mut server = Launched::start(&[folder])?;
    server.ready(&[folder])?;
    let down = format!("DOWN {LO} {}", folder.port);
    for _ in 0..6 {
        fault(&folder.root, "panic")?;
        let end = Instant::now() + WAIT;
        while folder.root.join(".glidenfs-fault").exists() {
            assert!(Instant::now() < end, "{}", server.stderr());
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    server.expect(&down)?;
    server.add(folder, "")?;
    server.expect(&down)?;
    assert!(!server.holds(&folder.root)?);
    assert_eq!(server.stop(folder)?, "unclean down");
    server.terminate()?;
    assert!(server.exit()?.success(), "{}", server.stderr());
    Ok(())
}

// A panic in one volume's request ends that volume's instance alone: it is
// opened again as after a kill, its client reclaims what it held, and the
// volume beside it sees no failed call.
#[test]
fn a_panic_reopens_its_volume_and_the_others_never_notice() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-panic", 2)?;
    let [a, b] = &folders[..] else {
        return fail("two folders");
    };
    let server = Launched::start(&[a, b])?;
    server.ready(&[a, b])?;
    let load = Load::start(b)?;
    let mut holder = a.client(b"holder", false)?;
    let open = holder.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?;
    let written = write_unstable(&mut holder, &open.fh, b"kept")?;
    assert_eq!(commit(&mut holder, &open.fh)?, written);
    drop(holder);
    fault(&a.root, "panic")?;
    server.says("volume fenced")?;
    let mut back = a.client_reopened(b"holder")?;
    let (status, _) = reclaim(&mut back, &open.fh, (BOTH, DENY_NONE), b"o")?;
    assert_eq!(status, 0, "the open was lost: {}", server.stderr());
    assert_eq!(found(&a.root, "f")?, b"kept", "a committed write");
    let done = load.done.load(Ordering::Acquire);
    let end = Instant::now() + WAIT;
    while load.done.load(Ordering::Acquire) <= done {
        assert!(Instant::now() < end, "the neighbour stopped writing");
        std::thread::sleep(Duration::from_millis(10));
    }
    load.finish()?;
    Ok(())
}

// The server is killed with SIGKILL and started again: the launcher adds the
// volume again, and the client finds every write that was committed and
// reclaims its open.
#[test]
fn a_killed_server_adds_its_volume_again_and_loses_nothing_committed() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-killed", 1)?;
    let folder = &folders[0];
    let mut server = Launched::start(&[folder])?;
    server.ready(&[folder])?;
    let mut holder = folder.client(b"holder", false)?;
    let open = holder.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?;
    let written = write_unstable(&mut holder, &open.fh, b"kept")?;
    assert_eq!(commit(&mut holder, &open.fh)?, written);
    drop(holder);
    signal(server.child.id(), rustix::process::Signal::KILL)?;
    server.exit()?;
    let mut server = Launched::start(&[folder])?;
    server.ready(&[folder])?;
    let mut back = folder.client(b"holder", true)?;
    let (status, _) = reclaim(&mut back, &open.fh, (BOTH, DENY_NONE), b"o")?;
    assert_eq!(status, 0, "the open was lost: {}", server.stderr());
    assert_eq!(found(&folder.root, "f")?, b"kept", "a committed write");
    assert_eq!(server.stop(folder)?, "clean");
    Ok(())
}

// A launcher that goes away, or says a line that is no command, loses its
// connection and nothing else: the volumes serve on. Whoever connects next is
// told what is served, and nothing is served twice.
#[test]
fn a_lost_or_broken_launcher_stops_nothing() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-lost", 1)?;
    let folder = &folders[0];
    let mut server = Launched::start(&[folder])?;
    server.ready(&[folder])?;
    server.tell("STOP nothing")?;
    server.says("control:")?;
    assert!(answered(&mut null(folder.port)?, WAIT)?);
    server.hang_up();
    assert!(answered(&mut null(folder.port)?, WAIT)?);
    assert!(
        server
            .child
            .try_wait()
            .map_err(|e| e.to_string())?
            .is_none()
    );
    server.reconnect()?;
    let port = folder.port;
    server.expect(&format!("SERVING {LO} {port}"))?;
    server.hears("IDLE", folder)?;
    // The same ADD is the volume there is; another one for its port or for
    // its folder is refused.
    server.serve(folder, "")?;
    let root = folder.root.display();
    server.tell(&format!("ADD {LO} {port} {root} {LO},127.0.0.2 direct"))?;
    server.expect(&format!("REFUSED ADD {LO} {port} exists"))?;
    let free = std::net::TcpListener::bind((LO, 0))
        .and_then(|l| l.local_addr())
        .map_err(|e| e.to_string())?
        .port();
    server.tell(&format!("ADD {LO} {free} {root} {LO} direct"))?;
    server.expect(&format!("REFUSED ADD {LO} {free} exists"))?;
    assert_eq!(server.stop(folder)?, "clean");
    Ok(())
}

// A disk that does not answer holds one volume's stop for the drain deadline
// and no longer: the stop is answered unclean, never clean, its neighbour
// stops clean, and the process leaves at SIGTERM, saying that it was not
// clean.
#[test]
fn a_stuck_volume_holds_up_neither_its_neighbour_nor_the_process() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-stuck", 3)?;
    let [stuck, other, last] = &folders[..] else {
        return fail("three folders");
    };
    let mut server = Launched::with_env(
        &["--recovery"],
        &[stuck, other, last],
        &[("GLIDENFS_DRAIN_MS", "2000")],
    )?;
    server.ready(&[stuck, other, last])?;
    fault(&stuck.root, "stuck")?;
    fault(&last.root, "stuck")?;
    let asked = Instant::now();
    server.tell(&format!("STOP {LO} {}", stuck.port))?;
    assert_eq!(server.stop(other)?, "clean");
    server.expect(&format!("STOPPED {LO} {} unclean failed", stuck.port))?;
    assert!(asked.elapsed() >= Duration::from_secs(2), "given up early");
    // The thread that would stop it still holds its folder.
    let free = std::net::TcpListener::bind((LO, 0))
        .and_then(|l| l.local_addr())
        .map_err(|e| e.to_string())?
        .port();
    let root = stuck.root.display();
    server.tell(&format!("ADD {LO} {free} {root} {LO} direct"))?;
    server.expect(&format!("REFUSED ADD {LO} {free} stopping"))?;
    server.terminate()?;
    server.expect(&format!("STOPPED {LO} {} unclean failed", last.port))?;
    assert!(!server.exit()?.success(), "an unclean exit that says clean");
    Ok(())
}

/// What the file `name` holds, wherever under `dir` the client made it.
fn found(dir: &std::path::Path, name: &str) -> Res<Vec<u8>> {
    let mut dirs = vec![dir.join("v000")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.file_name().is_some_and(|n| n == name) {
                return std::fs::read(path).map_err(|e| e.to_string());
            }
        }
    }
    fail(format!("no file {name}"))
}

/// The percentile `p` of `samples`, which it sorts.
/// An RPC NULL (RFC 8881 §16.1) with AUTH_NONE on a connection of its own.
fn null(port: u16) -> Res<TcpStream> {
    let mut stream = TcpStream::connect((LO, port)).map_err(|e| e.to_string())?;
    let words = [0x8000_0028, 7, 0, 2, 100_003, 4, 0, 0, 0, 0, 0];
    let call: Vec<u8> = words.iter().flat_map(|w: &u32| w.to_be_bytes()).collect();
    stream.write_all(&call).map_err(|e| e.to_string())?;
    Ok(stream)
}

/// Whether the NULL sent on `stream` is answered within `wait`.
fn answered(stream: &mut TcpStream, wait: Duration) -> Res<bool> {
    stream
        .set_read_timeout(Some(wait))
        .map_err(|e| e.to_string())?;
    let mut reply = [0; 28];
    match stream.read_exact(&mut reply) {
        Ok(()) => Ok(reply[4..16] == [0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 0]),
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

// A launcher that owns the listening socket hands it over before each ADD. A
// planned restart of the server then refuses nobody: a connection made while
// no server accepts waits in the backlog and the next server answers it.
// Without LISTEN, STOP closes the listener as before (the first test above).
// A socket that is not listening on the export's own address is refused.
#[test]
fn a_connection_made_between_servers_waits_on_the_launchers_listener() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-listen", 2)?;
    let [a, other] = &folders[..] else {
        return fail("two folders");
    };
    let listener = TcpListener::bind((LO, a.port)).map_err(|e| e.to_string())?;
    let wrong = TcpListener::bind((LO, other.port)).map_err(|e| e.to_string())?;
    let mut server = Launched::start(&[])?;
    server.listen(a, &wrong)?;
    server.expect(&format!("REFUSED LISTEN {LO} {}", a.port))?;
    server.listen(a, &listener)?;
    server.serve(a, "")?;
    assert!(answered(&mut null(a.port)?, WAIT)?);
    assert_eq!(server.stop(a)?, "clean");
    let mut between = null(a.port)?;
    assert!(!answered(&mut between, Duration::from_millis(300))?);
    // The server is replaced, not only the export.
    server.terminate()?;
    assert!(server.exit()?.success());
    let mut server = Launched::start(&[])?;
    server.listen(a, &listener)?;
    server.serve(a, "")?;
    assert!(answered(&mut between, WAIT)?);
    Ok(())
}

fn percentile(samples: &mut [Duration], p: usize) -> Duration {
    samples.sort();
    let at = (samples.len() * p / 100).min(samples.len().saturating_sub(1));
    samples.get(at).copied().unwrap_or_default()
}

// RFC 8881 §8.4.2.1: after a server restart a client reclaims what it held.
// To it a STOP and an ADD are that restart, however often they come, and the
// exports beside it serve on. Prints the times of both.
#[test]
fn one_export_is_stopped_and_added_a_hundred_times_beside_two_that_serve() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-cycle", 3)?;
    let [a, b, c] = &folders[..] else {
        return fail("three folders");
    };
    let mut server = Launched::start(&[a, b, c])?;
    server.ready(&[a, b, c])?;
    let loads = [Load::start(a)?, Load::start(b)?];
    let mut holder = c.client(b"holder", false)?;
    let open = holder.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?;
    drop(holder);
    let (mut stops, mut starts) = (Vec::new(), Vec::new());
    for round in 0..100 {
        let asked = Instant::now();
        assert_eq!(server.stop(c)?, "clean", "round {round}");
        stops.push(asked.elapsed());
        assert!(!server.holds(&c.root)?, "round {round}: held");
        let asked = Instant::now();
        server.serve(c, "")?;
        starts.push(asked.elapsed());
    }
    let mut back = c.client(b"holder", true)?;
    let (status, _) = reclaim(&mut back, &open.fh, (BOTH, DENY_NONE), b"o")?;
    assert_eq!(status, 0, "the open was lost across a hundred clean stops");
    for load in loads {
        assert!(load.finish()? > 0);
    }
    for (what, times) in [("stop", &mut stops), ("start", &mut starts)] {
        println!(
            "{what}: n={} p50={:?} p95={:?}",
            times.len(),
            percentile(times, 50),
            percentile(times, 95)
        );
    }
    Ok(())
}

// Every answer an ADD can have. The server starts with no export, and a
// refused ADD starts nothing.
#[test]
fn an_add_serves_one_more_export_or_says_why_not() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-add", 3)?;
    let [a, b, c] = &folders[..] else {
        return fail("three folders");
    };
    let mut server = Launched::start(&[])?;
    server.serve(a, "")?;
    // Repeated, it is the same export with the same answer.
    server.serve(a, "")?;
    let refused = |server: &mut Launched, folder: &Folder, why: &str| -> Res<()> {
        server.expect(&format!("REFUSED ADD {LO} {} {why}", folder.port))
    };
    let root = a.root.display().to_string();
    server.tell(&format!("ADD {LO} {} {root} 127.0.0.2 direct", a.port))?;
    refused(&mut server, a, "exists")?;
    // The folder of an export that runs, at another address.
    server.tell(&format!("ADD {LO} {} {root} {LO} direct", b.port))?;
    refused(&mut server, b, "exists")?;
    server.tell(&format!("ADD {LO} {} /nowhere {LO} direct", b.port))?;
    refused(&mut server, b, "invalid")?;
    server.tell(&format!(
        // No descriptors came with it.
        "ADD {LO} {} {} {LO}",
        b.port,
        b.root.display()
    ))?;
    refused(&mut server, b, "invalid")?;
    let taken = std::net::TcpListener::bind((LO, b.port)).map_err(|e| e.to_string())?;
    server.add(b, "")?;
    refused(&mut server, b, "listen")?;
    drop(taken);
    server.serve_freed(b)?;
    server.serve(c, "")?;
    assert_eq!(server.stop(c)?, "clean");
    // Nothing is left of the server when its last export goes: it waits.
    assert_eq!(server.stop(a)?, "clean");
    assert_eq!(server.stop(b)?, "clean");
    server.serve(a, "")?;
    server.terminate()?;
    server.expect(&format!("STOPPED {LO} {} clean", a.port))?;
    assert!(server.exit()?.success(), "{}", server.stderr());
    Ok(())
}

// RFC 8881 §8.4.3: a server must not let a client reclaim state it may no
// longer hold. `restored` says the folder is an older copy, so its records go
// before it serves (NFS4ERR_NO_GRACE), and only then: what clients write after
// that is kept through a crash of the process.
#[test]
fn a_restored_folder_forgets_its_clients_once() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-restored", 1)?;
    let folder = &folders[0];
    let mut server = Launched::start(&[])?;
    server.serve(folder, "")?;
    let mut old = folder.client(b"old", false)?;
    let open = old.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?;
    drop(old);
    assert_eq!(server.stop(folder)?, "clean");

    server.serve(folder, " restored")?;
    let mut back = folder.client(b"old", true)?;
    let (status, _) = reclaim(&mut back, &open.fh, (BOTH, DENY_NONE), b"o")?;
    assert_eq!(status, crate::rfc::NO_GRACE, "a stale reclaim");
    drop(back);
    let mut new = folder.client(b"new", false)?;
    let open = new.open(BOTH, DENY_NONE, b"n", How::Create(b"g"))?;
    drop(new);

    fault(&folder.root, "panic")?;
    server.says("volume fenced")?;
    let mut new = folder.client_reopened(b"new")?;
    let (status, _) = reclaim(&mut new, &open.fh, (BOTH, DENY_NONE), b"n")?;
    assert_eq!(status, 0, "the crash discarded this instance's records");
    Ok(())
}

// The launcher's list is the truth: a folder restored from before a
// revocation carries no marker, and a peer left off the ADD is still refused.
#[test]
fn a_peer_left_off_the_add_is_refused_whatever_the_folder_says() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-list", 1)?;
    let folder = &folders[0];
    let mut server = Launched::with_flags(&["--recovery", "--attested"], &[])?;
    let root = folder.root.display();
    server.tell(&format!(
        "ADD 127.0.0.2 {} {root} 127.0.0.9 direct",
        folder.port
    ))?;
    server.expect(&format!("READY 127.0.0.2 {}", folder.port))?;
    let mut peer =
        std::net::TcpStream::connect(("127.0.0.2", folder.port)).map_err(|e| e.to_string())?;
    peer.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let read = std::io::Read::read(&mut peer, &mut [0]);
    assert!(
        matches!(read, Ok(0))
            || read.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset),
        "a peer that is not listed was not turned away"
    );
    Ok(())
}

// A volume many sandboxes mount names each of them: 1,024 peers in one ADD.
#[test]
fn an_add_names_a_thousand_peers() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-peers", 1)?;
    let folder = &folders[0];
    let mut server = Launched::with_flags(&["--recovery", "--attested"], &[])?;
    let listed = |count: u32| -> String {
        (0..count)
            .map(|i| format!("10.200.{}.{},", i / 256, i % 256))
            .collect()
    };
    let others = listed(1023);
    let root = folder.root.display();
    // One more than the clients an export records is refused.
    server.tell(&format!(
        "ADD 127.0.0.2 {} {root} {}127.0.0.1 direct",
        folder.port,
        listed(1024)
    ))?;
    server.expect(&format!("REFUSED ADD 127.0.0.2 {} invalid", folder.port))?;
    server.tell(&format!(
        "ADD 127.0.0.2 {} {root} {others}127.0.0.1 direct",
        folder.port
    ))?;
    server.expect(&format!("READY 127.0.0.2 {}", folder.port))?;
    // The last one listed is served: its connection stays open.
    let mut peer =
        std::net::TcpStream::connect(("127.0.0.2", folder.port)).map_err(|e| e.to_string())?;
    peer.set_read_timeout(Some(Duration::from_secs(1)))
        .map_err(|e| e.to_string())?;
    let read = std::io::Read::read(&mut peer, &mut [0]);
    assert!(
        read.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock),
        "the last peer listed was turned away"
    );
    Ok(())
}

// The server is killed as a volume starts, as it serves, as it stops and
// after. Whenever it died, the next ADD serves the folder and the client
// reclaims what it held.
#[test]
fn a_kill_at_any_step_leaves_a_folder_that_serves_again() -> Res<()> {
    let _turn = Turn::real_lease();
    for (name, step) in [
        ("starting", 0),
        ("serving", 1),
        ("stopping", 2),
        ("stopped", 3),
    ] {
        let folders = folders(&format!("launcher-kill-{name}"), 1)?;
        let folder = &folders[0];
        let mut server = Launched::start(&[])?;
        server.serve(folder, "")?;
        let mut holder = folder.client(b"holder", false)?;
        let open = holder.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?;
        drop(holder);
        match step {
            0 => {
                assert_eq!(server.stop(folder)?, "clean");
                server.add(folder, "")?;
            }
            2 => server.tell(&format!("STOP {LO} {}", folder.port))?,
            3 => assert_eq!(server.stop(folder)?, "clean"),
            _ => {}
        }
        signal(server.child.id(), rustix::process::Signal::KILL)?;
        server.exit()?;
        let mut server = Launched::start(&[])?;
        server.tell(&format!("STOP {LO} {}", folder.port))?;
        server.expect(&format!("STOPPED {LO} {} unclean unknown", folder.port))?;
        server.serve(folder, "")?;
        let mut back = folder.client(b"holder", true)?;
        let (status, _) = reclaim(&mut back, &open.fh, (BOTH, DENY_NONE), b"o")?;
        assert_eq!(status, 0, "{name}: the open was lost");
        assert_eq!(server.stop(folder)?, "clean");
        assert!(!server.holds(&folder.root)?);
    }
    Ok(())
}

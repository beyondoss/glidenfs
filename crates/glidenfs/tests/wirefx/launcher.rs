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

// The slot count of a launcher divides nothing: each export is a process of
// its own with the budget of one served alone (ARCHITECTURE.md, "Limits").
// A server of 256 slots once gave each export 2 connections and under 900
// open files; a ninth mount hung and an OPEN failed.
#[test]
fn an_export_of_a_256_slot_server_has_the_budget_of_one() -> Res<()> {
    let folders = folders("slots", 1)?;
    let folder = folders.first().ok_or("no folder")?;
    let server = Launched::start(256, &[folder])?;
    server.ready(&[folder])?;
    let mut clients = (0..8_u8)
        .map(|n| folder.client(&[b'c', n], false))
        .collect::<Res<Vec<_>>>()?;
    for (at, client) in clients.iter_mut().enumerate() {
        for n in 0..150 {
            let name = format!("f{at}-{n}");
            client.open(BOTH, DENY_NONE, b"o", How::Create(name.as_bytes()))?;
        }
    }
    Ok(())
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
    let mut server = Launched::start(3, &all)?;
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
    let (pa, pb) = (server.process(a)?, server.process(b)?);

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
    assert_eq!((server.process(a)?, server.process(b)?), (pa, pb));
    for load in loads {
        load.finish()?;
    }
    // The server's own shutdown stops and reports what is left.
    server.terminate()?;
    server.expect_all(&[a, b].map(|f| format!("STOPPED {LO} {} clean", f.port)))?;
    assert!(server.exit()?.success(), "{}", server.stderr());
    Ok(())
}

// A process that does not drain is killed at the 30 s deadline, the answer
// says so, and only then is the folder let go.
#[test]
fn a_hung_export_is_killed_at_the_drain_deadline() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-hung", 1)?;
    let folder = &folders[0];
    let mut server = Launched::start(1, &[folder])?;
    server.ready(&[folder])?;
    fault(&folder.root, "hang")?;
    // The accept loop takes the fault at its next turn and removes the file.
    while folder.root.join(".glidenfs-fault").exists() {
        std::thread::sleep(Duration::from_millis(10));
    }
    let asked = Instant::now();
    assert_eq!(server.stop(folder)?, "unclean killed");
    let took = asked.elapsed();
    assert!(
        (Duration::from_secs(29)..Duration::from_secs(36)).contains(&took),
        "{took:?}"
    );
    assert!(!server.holds(&folder.root)?);
    Ok(())
}

// Data is promised only after a drain: an export whose served process died and
// whose replacements never served is `crashed`, one given up is `down`, and a
// STOP that finds a process mid-drain dead of a signal is `failed`.
#[test]
fn a_stop_after_a_failure_promises_no_data() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-failed", 3)?;
    let [crashed, down, cut] = &folders[..] else {
        return fail("three folders");
    };
    fault(&down.root, "start")?;
    let mut server = Launched::start(3, &[crashed, down, cut])?;
    server.expect_all(&[
        format!("READY {LO} {}", crashed.port),
        format!("READY {LO} {}", cut.port),
        format!("DOWN {LO} {}", down.port),
    ])?;
    server.expect("READY")?;
    assert_eq!(server.stop(down)?, "unclean down");

    fault(&crashed.root, "start")?;
    signal(server.process(crashed)?, rustix::process::Signal::KILL)?;
    server.says("restart in 1600 ms")?;
    assert_eq!(server.stop(crashed)?, "unclean crashed");

    // Held still, so that the drain it is asked for never runs.
    let pid = server.process(cut)?;
    signal(pid, rustix::process::Signal::STOP)?;
    server.tell(&format!("STOP {LO} {}", cut.port))?;
    std::thread::sleep(Duration::from_millis(500));
    signal(pid, rustix::process::Signal::KILL)?;
    server.expect(&format!("STOPPED {LO} {} unclean failed", cut.port))?;
    for folder in &folders {
        assert!(!server.holds(&folder.root)?);
    }
    Ok(())
}

// A launcher adds again when it has not heard: one given up after it served must
// answer `DOWN` again, or the launcher believes a volume with no process serves
// and its clients wait in the backlog.
#[test]
fn an_add_of_a_served_export_given_up_says_down_again() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("launcher-gave-up", 1)?;
    let folder = &folders[0];
    let mut server = Launched::start(1, &[])?;
    server.expect("READY")?;
    server.serve(folder, "")?;
    fault(&folder.root, "start")?;
    signal(server.process(folder)?, rustix::process::Signal::KILL)?;
    // Ten restarts with their doubling delays, then the give-up.
    server
        .says("down after")
        .or_else(|_| server.says("down after"))?;
    let down = format!("DOWN {LO} {}", folder.port);
    server.expect(&down)?;
    server.add(folder, "")?;
    server.expect(&down)?;
    assert_eq!(server.stop(folder)?, "unclean down");
    server.terminate()?;
    assert!(server.exit()?.success(), "{}", server.stderr());
    Ok(())
}

// A launcher that goes away takes the server with it, drained, and a line that
// is no command is the same as going away.
#[test]
fn a_lost_or_broken_launcher_drains_every_export() -> Res<()> {
    let _turn = Turn::real_lease();
    for broken in [None, Some("STOP nothing")] {
        let folders = folders("launcher-lost", 2)?;
        let all: Vec<_> = folders.iter().collect();
        let mut server = Launched::start(2, &all)?;
        server.ready(&all)?;
        match broken {
            Some(line) => server.tell(line)?,
            None => server.hang_up(),
        }
        let status = server.exit()?;
        assert!(!status.success(), "a lost launcher is no clean end");
        let said: Vec<_> = (0..2).map(|_| server.line()).collect::<Res<_>>()?;
        assert!(said.iter().all(|l| l.ends_with(" clean")), "{said:?}");
        assert!(folders.iter().all(|f| !f.listening()));
    }
    Ok(())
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
    let mut server = Launched::start(1, &[])?;
    server.ready(&[])?;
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
    let mut server = Launched::start(1, &[])?;
    server.ready(&[])?;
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
    let mut server = Launched::start(3, &[a, b, c])?;
    server.ready(&[a, b, c])?;
    let loads = [Load::start(a)?, Load::start(b)?];
    let mut holder = c.client(b"holder", false)?;
    let open = holder.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?;
    drop(holder);
    let neighbours = (server.process(a)?, server.process(b)?);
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
    assert_eq!((server.process(a)?, server.process(b)?), neighbours);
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
    let [a, b, revoked] = &folders[..] else {
        return fail("three folders");
    };
    let mut server = Launched::start(2, &[])?;
    server.expect("READY")?;
    server.serve(a, "")?;
    // Repeated, it is the same export with the same answer.
    server.serve(a, "")?;
    let refused = |server: &mut Launched, folder: &Folder, why: &str| -> Res<()> {
        server.expect(&format!("REFUSED ADD {LO} {} {why}", folder.port))
    };
    // Without `--control-stdin` nothing can revoke, and the server says so.
    server.tell(&format!("REVOKE {LO} {}", a.port))?;
    server.expect(&format!("REVOKE_FAILED {LO} {}", a.port))?;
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
    std::fs::write(revoked.root.join(".glidenfs-revoked"), "").map_err(|e| e.to_string())?;
    server.add(revoked, "")?;
    refused(&mut server, revoked, "revoked")?;
    server.serve(b, "")?;
    server.add(revoked, "")?;
    refused(&mut server, revoked, "full")?;
    // Held still, so that it is still stopping when it is added again.
    let pid = server.process(b)?;
    signal(pid, rustix::process::Signal::STOP)?;
    server.tell(&format!("STOP {LO} {}", b.port))?;
    server.add(b, "")?;
    refused(&mut server, b, "stopping")?;
    signal(pid, rustix::process::Signal::CONT)?;
    server.expect(&format!("STOPPED {LO} {} clean", b.port))?;
    server.serve(b, "")?;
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
    let mut server = Launched::start(1, &[])?;
    server.expect("READY")?;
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

    let gone = server.process(folder)?;
    signal(gone, rustix::process::Signal::KILL)?;
    let end = Instant::now() + Duration::from_secs(20);
    while server.process(folder).map_or(true, |pid| pid == gone) {
        assert!(Instant::now() < end, "not restarted: {}", server.stderr());
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut new = folder.client(b"new", true)?;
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
    let mut server = Launched::with_flags(1, &["--recovery", "--attested"], &[])?;
    server.expect("READY")?;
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
    let mut server = Launched::with_flags(1, &["--recovery", "--attested"], &[])?;
    server.expect("READY")?;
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

// The supervisor, or the export's process, is killed as the export starts, as
// it serves, as it stops and after. Whatever died, the folder is let go, the
// next ADD serves it, and the client reclaims what it held.
#[test]
fn a_kill_at_any_step_leaves_a_folder_that_serves_again() -> Res<()> {
    let _turn = Turn::real_lease();
    for (name, step) in [
        ("starting", 0),
        ("serving", 1),
        ("stopping", 2),
        ("stopped", 3),
    ] {
        for supervisor in [true, false] {
            let folders = folders(&format!("launcher-kill-{name}-{supervisor}"), 1)?;
            let folder = &folders[0];
            let mut server = Launched::start(1, &[])?;
            server.expect("READY")?;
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
            let victim = if supervisor {
                Some(server.child.id())
            } else {
                // None left once it has stopped, or not yet started.
                server.process(folder).ok()
            };
            if let Some(pid) = victim {
                match signal(pid, rustix::process::Signal::KILL) {
                    Ok(()) => {}
                    Err(e) if step == 2 => assert!(e.contains("process"), "{e}"),
                    Err(e) => return Err(e),
                }
            }
            if supervisor {
                server.exit()?;
                server = Launched::start(1, &[])?;
                server.expect("READY")?;
                server.tell(&format!("STOP {LO} {}", folder.port))?;
                server.expect(&format!("STOPPED {LO} {} unclean unknown", folder.port))?;
                add_until_served(&mut server, folder)?;
            } else {
                settle(&mut server, folder, step)?;
            }
            let mut back = folder.client(b"holder", true)?;
            let (status, _) = reclaim(&mut back, &open.fh, (BOTH, DENY_NONE), b"o")?;
            assert_eq!(
                status, 0,
                "{name}, supervisor={supervisor}: the open was lost"
            );
            assert_eq!(server.stop(folder)?, "clean");
            assert!(!server.holds(&folder.root)?);
        }
    }
    Ok(())
}

/// A new supervisor's `ADD`, repeated while the dead one's processes still
/// hold the address.
fn add_until_served(server: &mut Launched, folder: &Folder) -> Res<()> {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        server.add(folder, "")?;
        let line = server.line()?;
        if line == format!("READY {LO} {}", folder.port) {
            return Ok(());
        }
        assert_eq!(line, format!("REFUSED ADD {LO} {} listen", folder.port));
        assert!(Instant::now() < end, "the address was never let go");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// After a process was killed at `step`, have the export serving again.
fn settle(server: &mut Launched, folder: &Folder, step: u32) -> Res<()> {
    let port = folder.port;
    match step {
        // Restarted by the supervisor, which says READY if it never had.
        0 => server.expect(&format!("READY {LO} {port}")),
        1 => Ok(()),
        2 => {
            let line = server.line()?;
            let said = line.strip_prefix(&format!("STOPPED {LO} {port} "));
            // The kill raced the drain.
            assert!(matches!(said, Some("clean" | "unclean failed")), "{line:?}");
            server.serve(folder, "")
        }
        _ => server.serve(folder, ""),
    }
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
    let mut server = Launched::start(2, &[a, b])?;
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

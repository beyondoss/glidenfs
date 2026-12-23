//! The launcher's interface over the real binary (design-launcher.md): one
//! export is stopped while the others serve, and every answer keeps its
//! promise. The expectations are the design's, and RFC 8881 §8.4.2 for what a
//! client keeps across the server restart a stop is to it.
use crate::{
    grace::{BOTH, DENY_NONE},
    launched::{Folder, LO, Launched, fault, signal},
    restored::{commit, write_unstable},
    server::{Turn, free_ports, fresh_root},
    wire::{How, Res, fail},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Empty recovery folders, each with a port of its own.
pub(crate) fn folders(name: &str, count: usize) -> Res<Vec<Folder>> {
    free_ports(count)?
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
        format!("DOWN {}", down.port),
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

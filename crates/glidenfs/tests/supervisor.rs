//! One process per export, over the real binary and the loopback fixture
//! (ARCHITECTURE.md "One process per export"): each row of the failure table,
//! and that one tenant's panic, memory, spin or hang stays its own.
//!
//! The faults are the fixture build's: a name written to `ROOT/.glidenfs-fault`
//! makes that export's process misbehave. The memory and spin rows need cgroup
//! v2 and `sudo -n`, and fail without them.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "fixture")]

#[path = "wirefx/port.rs"]
mod port;
use port::free_port;
use std::{
    io::{BufRead, BufReader, Error, Read, Result, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, PoisonError, mpsc},
    time::{Duration, Instant},
};

const LO: &str = "127.0.0.1";
/// Longer than the longest wait a row allows: the 30 s hang deadline.
const WAIT: Duration = Duration::from_secs(45);

fn root(name: &str) -> Result<PathBuf> {
    let root =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("v000"))?;
    Ok(root)
}

fn fault(root: &Path, name: &str) -> Result<()> {
    // Written whole, then renamed: the server never reads half a name.
    let next = root.join(".glidenfs-fault.next");
    std::fs::write(&next, name)?;
    std::fs::rename(next, root.join(".glidenfs-fault"))
}

/// A connection that has been answered, kept open.
struct Peer(TcpStream);

impl Peer {
    fn connect(port: u16) -> Result<Self> {
        let address: SocketAddr = format!("{LO}:{port}").parse().map_err(Error::other)?;
        let stream = TcpStream::connect_timeout(&address, WAIT)?;
        stream.set_read_timeout(Some(WAIT))?;
        let mut peer = Self(stream);
        peer.null()?;
        Ok(peer)
    }

    /// One NULL call and its reply (RFC 5531 section 7.1).
    fn null(&mut self) -> Result<()> {
        let words: [u32; 10] = [1, 0, 2, 100_003, 4, 0, 0, 0, 0, 0];
        let body = words.map(u32::to_be_bytes).concat();
        let mark = (0x8000_0000 | u32::try_from(body.len()).map_err(Error::other)?).to_be_bytes();
        self.0.write_all(&[mark.to_vec(), body].concat())?;
        let mut mark = [0; 4];
        self.0.read_exact(&mut mark)?;
        let length = (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize;
        self.0.read_exact(&mut vec![0; length])
    }

    /// Wait until the server ends this connection.
    fn gone(&mut self) -> Result<()> {
        match self.0.read(&mut [0]) {
            Ok(0) => Ok(()),
            Ok(_) => Err(Error::other("unasked bytes")),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// A cgroup directory delegated to this user, as a launcher would.
struct Cgroup(PathBuf);

impl Cgroup {
    fn new(name: &str) -> Result<Self> {
        let dir = PathBuf::from(format!(
            "/sys/fs/cgroup/glidenfs-test-{name}-{}",
            std::process::id()
        ));
        let script = format!(
            "echo '+cpu +io +memory +pids' > /sys/fs/cgroup/cgroup.subtree_control && \
             mkdir -p {0}/supervisor && chown -R {1} {0}",
            dir.display(),
            rustix::process::geteuid().as_raw()
        );
        let made = Command::new("sudo")
            .args(["-n", "sh", "-c", &script])
            .status()?;
        if !made.success() {
            return Err(Error::other("cgroup v2 with sudo -n is required"));
        }
        Ok(Self(dir))
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let script = format!("rmdir {0}/* {0}", self.0.display());
        let _ = Command::new("sudo")
            .args(["-n", "sh", "-c", &script])
            .stderr(Stdio::null())
            .status();
    }
}

/// The server binary, its stdout lines and what it wrote to stderr.
struct Server {
    child: Child,
    lines: mpsc::Receiver<String>,
    said: Arc<Mutex<String>>,
}

impl Server {
    /// Serve each (port, root), inside `cgroup` with a 256 MiB limit if given.
    fn spawn(exports: &[(u16, &Path)], cgroup: Option<&Cgroup>) -> Result<Self> {
        let exports: Vec<_> = exports
            .iter()
            .map(|&(port, root)| (LO, port, root))
            .collect();
        Self::spawn_on(&[], &exports, cgroup)
    }

    /// As `spawn`, each export on its own address, after `flags`.
    fn spawn_on(
        flags: &[&str],
        exports: &[(&str, u16, &Path)],
        cgroup: Option<&Cgroup>,
    ) -> Result<Self> {
        let binary = env!("CARGO_BIN_EXE_glidenfs");
        let mut command = match cgroup {
            None => Command::new(binary),
            Some(cgroup) => {
                // The launcher's part: start the server inside the directory.
                let mut shell = Command::new("sh");
                shell.args([
                    "-c",
                    "sudo -n sh -c \"echo $$ > $0/supervisor/cgroup.procs\" && exec \"$@\"",
                ]);
                shell.arg(&cgroup.0).arg(binary);
                shell.arg("--cgroup").arg(&cgroup.0);
                shell.args(["268435456", "1280"]);
                shell
            }
        };
        command.args(flags);
        for (address, port, root) in exports {
            command.arg(address).arg(port.to_string()).arg(root).arg(LO);
        }
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take().ok_or_else(|| Error::other("stdout"))?;
        let stderr = child.stderr.take().ok_or_else(|| Error::other("stderr"))?;
        let (send, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let _ = send.send(line);
            }
        });
        let said = Arc::new(Mutex::new(String::new()));
        let log = Arc::clone(&said);
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                eprintln!("server: {line}");
                let mut log = log.lock().unwrap_or_else(PoisonError::into_inner);
                log.push_str(&line);
                log.push('\n');
            }
        });
        Ok(Self { child, lines, said })
    }

    fn expect(&self, line: &str) -> Result<()> {
        match self.lines.recv_timeout(WAIT) {
            Ok(got) if got == line => Ok(()),
            got => Err(Error::other(format!("expected {line:?}, got {got:?}"))),
        }
    }

    fn start(exports: &[(u16, &Path)], cgroup: Option<&Cgroup>) -> Result<Self> {
        let server = Self::spawn(exports, cgroup)?;
        server.expect("READY")?;
        Ok(server)
    }

    /// Wait for stderr to say `what`.
    fn says(&self, what: &str) -> Result<()> {
        let end = Instant::now() + WAIT;
        loop {
            let said = self.said.lock().unwrap_or_else(PoisonError::into_inner);
            if said.contains(what) {
                return Ok(());
            }
            if Instant::now() >= end {
                return Err(Error::other(format!("never said {what:?}: {said}")));
            }
            drop(said);
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The processes this server has started and not reaped.
    fn processes(&self) -> Result<Vec<u32>> {
        let pid = self.child.id();
        Ok(
            std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))?
                .split_whitespace()
                .filter_map(|p| p.parse().ok())
                .collect(),
        )
    }

    /// The process serving the export on `port`.
    fn process(&self, port: u16) -> Result<u32> {
        let port = format!("\0{port}\0");
        self.processes()?
            .into_iter()
            .find(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/cmdline"))
                    .is_ok_and(|line| line.contains(&port))
            })
            .ok_or_else(|| Error::other("no process serves the port"))
    }

    fn signal(pid: u32, signal: rustix::process::Signal) -> Result<()> {
        let pid = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
            .ok_or_else(|| Error::other("pid"))?;
        rustix::process::kill_process(pid, signal).map_err(Into::into)
    }

    fn exit(&mut self) -> Result<std::process::ExitStatus> {
        let end = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= end {
                return Err(Error::other("the server did not exit"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop(&mut self) -> Result<std::process::ExitStatus> {
        Self::signal(self.child.id(), rustix::process::Signal::TERM)?;
        self.exit()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Only the process this test started; its processes die with it.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn exited(pid: u32) -> bool {
    // Gone, or a zombie waiting for a reaper that is not this test.
    std::fs::read_to_string(format!("/proc/{pid}/stat")).map_or(true, |stat| {
        stat.rsplit_once(") ")
            .is_some_and(|(_, s)| s.starts_with('Z'))
    })
}

/// Two tenants, A and B, each with an answered connection.
struct Tenants {
    server: Server,
    a: (u16, PathBuf, Peer),
    b: Peer,
}

fn tenants(name: &str, cgroup: Option<&Cgroup>) -> Result<Tenants> {
    let (ra, rb) = (root(&format!("{name}-a"))?, root(&format!("{name}-b"))?);
    let (pa, pb) = (free_port()?, free_port()?);
    let server = Server::start(&[(pa, &ra), (pb, &rb)], cgroup)?;
    let (a, b) = (Peer::connect(pa)?, Peer::connect(pb)?);
    Ok(Tenants {
        server,
        a: (pa, ra, a),
        b,
    })
}

// Failure table, "one tenant panics": its process ends, is reported and
// replaced, and the other tenant's process never notices (its connection,
// opened before, is still answered).
#[test]
fn a_panicking_tenant_is_restarted_alone() -> Result<()> {
    let mut t = tenants("panic", None)?;
    let (port, root, a) = &mut t.a;
    let (before, neighbour) = (t.server.process(*port)?, t.server.processes()?);
    fault(root, "panic")?;
    a.gone()?;
    t.server
        .says(&format!("export {port}: its process ended"))?;
    t.b.null()?;
    Peer::connect(*port)?;
    assert_ne!(t.server.process(*port)?, before, "not restarted");
    let same = t.server.processes()?;
    assert_eq!(
        neighbour.iter().filter(|p| same.contains(p)).count(),
        1,
        "the neighbour's process changed"
    );
    assert!(t.server.stop()?.success());
    Ok(())
}

// A server that was stopped and continued, as by a debugger, a freezer or a
// checkpoint, serves every connection it had: three idle ones and one in the
// middle of a record (RFC 5531 section 11). A read with a timeout ends with
// EINTR there (signal(7)), which is not the peer's doing.
#[test]
fn a_server_stopped_and_continued_keeps_its_connections() -> Result<()> {
    use rustix::process::Signal;
    let root = root("stopped")?;
    let port = free_port()?;
    let mut server = Server::start(&[(port, &root)], None)?;
    let mut idle = [
        Peer::connect(port)?,
        Peer::connect(port)?,
        Peer::connect(port)?,
    ];
    let mut halfway = Peer::connect(port)?;
    let words: [u32; 10] = [2, 0, 2, 100_003, 4, 0, 0, 0, 0, 0];
    let body = words.map(u32::to_be_bytes).concat();
    let mark = (0x8000_0000 | u32::try_from(body.len()).map_err(Error::other)?).to_be_bytes();
    let record = [mark.to_vec(), body].concat();
    let (first, rest) = record.split_at(10);
    halfway.0.write_all(first)?;
    let pids = [server.child.id(), server.process(port)?];
    for _ in 0..3 {
        // Every reader is back in its wait before the next stop.
        std::thread::sleep(Duration::from_millis(100));
        for pid in pids {
            Server::signal(pid, Signal::STOP)?;
        }
        std::thread::sleep(Duration::from_millis(100));
        for pid in pids {
            Server::signal(pid, Signal::CONT)?;
        }
    }
    std::thread::sleep(Duration::from_millis(100));
    halfway.0.write_all(rest)?;
    let mut reply = [0; 4];
    halfway.0.read_exact(&mut reply)?;
    let length = (u32::from_be_bytes(reply) & 0x7fff_ffff) as usize;
    halfway.0.read_exact(&mut vec![0; length])?;
    for peer in idle.iter_mut().chain([&mut halfway]) {
        peer.null()?;
    }
    let said = server.said.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(!said.contains("connection:"), "{said}");
    drop(said);
    assert!(server.stop()?.success());
    Ok(())
}

// Failure table, "child is killed for memory": the cgroup limit kills only the
// export that reached it, the report says so, and it is restarted.
#[test]
fn a_tenant_that_exhausts_memory_is_killed_alone_and_restarted() -> Result<()> {
    let cgroup = Cgroup::new("memory")?;
    let mut t = tenants("memory", Some(&cgroup))?;
    let (port, root, a) = &mut t.a;
    fault(root, "memory")?;
    a.gone()?;
    t.server.says("(killed for memory)")?;
    t.b.null()?;
    Peer::connect(*port)?;
    assert!(t.server.stop()?.success());
    Ok(())
}

// Isolation: two exports may share a port on two addresses. Each has its own
// cgroup, so one's memory limit and OOM kill never reach the other.
#[test]
fn exports_that_share_a_port_have_their_own_cgroups() -> Result<()> {
    const OTHER: &str = "127.0.0.2";
    let cgroup = Cgroup::new("shared-port")?;
    let (ra, rb) = (root("shared-port-a")?, root("shared-port-b")?);
    let port = free_port()?;
    let mut server = Server::spawn_on(
        // The trusted fixture binds 127.0.0.1 only.
        &["--attested"],
        &[(LO, port, &ra), (OTHER, port, &rb)],
        Some(&cgroup),
    )?;
    server.expect("READY")?;
    for address in [LO, OTHER] {
        let cell = cgroup
            .0
            .join(format!("export-{address}-{port}/cgroup.procs"));
        let held = std::fs::read_to_string(cell)?;
        assert_eq!(held.lines().count(), 1, "{address}: {held}");
    }
    assert!(server.stop()?.success());
    Ok(())
}

// ARCHITECTURE.md: a directory has only the controllers the group above passes
// on. A server given one that lacks some says which, and serves nothing.
#[test]
fn a_cgroup_without_its_controllers_is_refused_by_name() -> Result<()> {
    let above = Cgroup::new("controllers")?;
    std::fs::write(above.0.join("cgroup.subtree_control"), "+memory +pids")?;
    let inner = Cgroup(above.0.join("inner"));
    std::fs::create_dir_all(inner.0.join("supervisor"))?;
    let (port, root) = (free_port()?, root("controllers")?);
    let mut server = Server::spawn(&[(port, &root)], Some(&inner))?;
    server.says("missing controllers: cpu, io: the group above must pass them on")?;
    assert!(!server.exit()?.success(), "it served without its limits");
    Ok(())
}

// Failure table, "one export's cgroup is gone": what fails concerns that export
// alone, so it is reported, retried and given up, and the neighbour serves
// (audit 7b3490ae finding 13).
#[test]
fn an_export_whose_cgroup_is_removed_ends_alone() -> Result<()> {
    let cgroup = Cgroup::new("removed")?;
    let mut t = tenants("removed", Some(&cgroup))?;
    let (port, _, a) = &mut t.a;
    let pid = t.server.process(*port)?;
    // Move the process out so the directory can go, then end it.
    let script = format!(
        "echo {pid} > {0}/supervisor/cgroup.procs && rmdir {0}/export-{LO}-{port}",
        cgroup.0.display()
    );
    let removed = Command::new("sudo")
        .args(["-n", "sh", "-c", &script])
        .status()?;
    assert!(removed.success(), "removing the cgroup");
    Server::signal(pid, rustix::process::Signal::KILL)?;
    a.gone()?;
    // Its restarts find no cgroup: each is reported, and the kernel's backoff
    // and giving up apply as to any export that cannot start.
    t.server
        .says(&format!("export {port}: starting its process"))?;
    t.b.null()?;
    assert!(t.server.child.try_wait()?.is_none(), "the server ended");
    t.server.stop()?;
    Ok(())
}

// Failure table and isolation: a tenant spinning on more threads than the
// host has cores takes its own CPU weight only; the neighbour is answered.
#[test]
fn a_spinning_tenant_does_not_stall_its_neighbour() -> Result<()> {
    let cgroup = Cgroup::new("spin")?;
    let mut t = tenants("spin", Some(&cgroup))?;
    let (port, root, _) = &t.a;
    let usage = || -> Result<u64> {
        std::fs::read_to_string(cgroup.0.join(format!("export-{LO}-{port}/cpu.stat")))?
            .lines()
            .find_map(|l| l.strip_prefix("usage_usec "))
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| Error::other("cpu.stat"))
    };
    let before = usage()?;
    fault(root, "spin")?;
    let start = Instant::now();
    while usage()? < before + 1_000_000 {
        assert!(start.elapsed() < WAIT, "the fault never spun");
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut slowest = Duration::ZERO;
    for _ in 0..200 {
        let sent = Instant::now();
        t.b.null()?;
        slowest = slowest.max(sent.elapsed());
    }
    assert!(slowest < Duration::from_millis(500), "{slowest:?}");
    assert!(t.server.stop()?.success());
    Ok(())
}

// Failure table, "child hangs": no heartbeat for 30 s and it is killed and
// replaced; the neighbour serves throughout.
#[test]
fn a_hung_tenant_is_killed_and_restarted() -> Result<()> {
    let mut t = tenants("hang", None)?;
    let (port, root, a) = &mut t.a;
    let start = Instant::now();
    fault(root, "hang")?;
    a.0.set_read_timeout(Some(WAIT))?;
    a.gone()?;
    assert!(start.elapsed() >= Duration::from_secs(25), "killed early");
    t.server.says("stopped answering")?;
    t.b.null()?;
    Peer::connect(*port)?;
    assert!(t.server.stop()?.success());
    Ok(())
}

// Failure table, "partial start" and "crash loop": an export that cannot start
// is retried, then given up with its listener closed; the others serve, READY
// follows, and the exit at the end says the run was not clean.
#[test]
fn an_export_that_cannot_start_is_given_up_and_the_rest_serve() -> Result<()> {
    let (ra, rb) = (root("loop-a")?, root("loop-b")?);
    let (pa, pb) = (free_port()?, free_port()?);
    fault(&ra, "start")?;
    let mut server = Server::spawn(&[(pa, &ra), (pb, &rb)], None)?;
    server.expect(&format!("DOWN {pa}"))?;
    server.expect("READY")?;
    server.says(&format!("export {pa}: down after 6 failures"))?;
    Peer::connect(pb)?;
    assert!(Peer::connect(pa).is_err(), "a given-up export answered");
    assert!(!server.stop()?.success());
    Ok(())
}

#[test]
fn a_server_whose_every_export_is_down_exits_with_an_error() -> Result<()> {
    let ra = root("alldown-a")?;
    let pa = free_port()?;
    fault(&ra, "start")?;
    let mut server = Server::spawn(&[(pa, &ra)], None)?;
    server.expect(&format!("DOWN {pa}"))?;
    assert!(!server.exit()?.success());
    server.says("every export is down")
}

// An operator finds a tenant's process and threads by name in ps and in the
// kernel's out-of-memory and hung-task reports, which give only the thread
// name. A process exec'd through /proc/self/exe is called "exe" until it says
// otherwise.
#[test]
fn every_thread_of_an_export_process_is_named_for_the_server() -> Result<()> {
    let mut t = tenants("named", None)?;
    let pid = t.server.process(t.a.0)?;
    t.a.2.null()?;
    for task in std::fs::read_dir(format!("/proc/{pid}/task"))? {
        let name = std::fs::read_to_string(task?.path().join("comm"))?;
        assert!(
            matches!(name.as_str(), "glidenfs\n" | "nfs-worker\n"),
            "a thread of an export process is called {name:?}"
        );
    }
    assert!(t.server.stop()?.success());
    Ok(())
}

// The listener stays with the supervisor: a connection made while no process
// serves waits for the next one instead of being refused.
#[test]
fn a_connection_made_during_a_restart_is_not_refused() -> Result<()> {
    let mut t = tenants("held", None)?;
    let (port, _, a) = &mut t.a;
    for _ in 0..5 {
        Server::signal(t.server.process(*port)?, rustix::process::Signal::KILL)?;
        a.gone()?;
        *a = Peer::connect(*port)?;
        // Stable exits restart at once; these are not, so allow the backoff.
    }
    t.b.null()?;
    assert!(t.server.stop()?.success());
    Ok(())
}

// Failure table, "shutdown during a restart": the pending restart is dropped,
// the server exits and leaves no process.
#[test]
fn shutdown_during_a_restart_starts_nothing_more() -> Result<()> {
    let mut t = tenants("stopping", None)?;
    let (port, root, _) = &t.a;
    fault(root, "start")?;
    Server::signal(t.server.process(*port)?, rustix::process::Signal::KILL)?;
    // The sixth failure is the first whose restart waits 1.6 s.
    t.server.says("restart in 1600 ms")?;
    let left = t.server.processes()?;
    let start = Instant::now();
    assert!(t.server.stop()?.success());
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(left.iter().all(|&p| exited(p)), "a process outlived it");
    Ok(())
}

// Failure table, "supervisor dies": its processes die with it, so the next
// server gets the ports and the export locks.
#[test]
fn a_killed_supervisor_takes_its_processes_with_it() -> Result<()> {
    let ra = root("orphan-a")?;
    let pa = free_port()?;
    let mut server = Server::start(&[(pa, &ra)], None)?;
    let children = server.processes()?;
    assert_eq!(children.len(), 1);
    server.child.kill()?;
    server.child.wait()?;
    let start = Instant::now();
    while !children.iter().all(|&p| exited(p)) {
        assert!(start.elapsed() < WAIT, "a process outlived the supervisor");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut again = Server::start(&[(pa, &ra)], None)?;
    Peer::connect(pa)?;
    assert!(again.stop()?.success());
    Ok(())
}

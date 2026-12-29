//! A new server takes over while a mount works in a folder lent to it
//! (`--handoff-from` with `--owners`). The holder notices nothing: no call of
//! its programs fails, what it was lent stays lent, and every change it made
//! is at the server once. Then with a second mount looking into the folder, so
//! that recalls are under way while servers change.
use super::rare::{self, same_at_the_server, until};
use super::server::{IDS, fresh_root, provision};
use super::{
    PATIENCE, borrow, check, counts, mounted_saying, port, signal_server, through, unmounted,
};
use rustix::{
    net::{
        AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType, connect,
        recv, send, socket_with,
    },
    process::Signal,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    net::SocketAddr,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Handovers with the holder alone, then with another mount looking in.
const ALONE: usize = 30;
const LOOKED_AT: usize = 30;

/// Volumes the server holds beside the lent one, idle:
/// `GLIDENFS_HANDED_VOLUMES` says how many there are in all.
fn idle_volumes() -> usize {
    std::env::var("GLIDENFS_HANDED_VOLUMES")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .map_or(0, |n| n.saturating_sub(1))
}

/// The server's `taken over, N ms after the old server stopped`, sorted.
fn pauses(said: &Path) -> io::Result<Vec<u64>> {
    let mut pauses: Vec<u64> = fs::read_to_string(said)?
        .lines()
        .filter_map(|line| line.split_once("handover: taken over, "))
        .filter_map(|(_, rest)| rest.split_once(" ms")?.0.parse().ok())
        .collect();
    pauses.sort_unstable();
    Ok(pauses)
}

/// A server with a control socket, which a successor takes over from.
struct Served {
    socket: PathBuf,
    said: PathBuf,
    child: Child,
    _control: OwnedFd,
}

/// Start a server process and wait for its `READY`.
fn start(socket: &Path, said: &Path, taking_over: bool) -> io::Result<Child> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_glidenfs"));
    if taking_over {
        let mut from = socket.as_os_str().to_owned();
        from.push(".handoff");
        command.arg("--handoff-from").arg(from);
    }
    command.arg("--control").arg(socket);
    // Every volume takes its floors at ADD (ARCHITECTURE: the sum over volumes).
    let memory = idle_volumes().saturating_mul(6).max(256).to_string();
    command.args(["--memory", &memory]);
    command.args(["--recovery", "--attested", "--owners"]);
    command.env("GLIDENFS_FIXTURE_AS_CLAIMED", "1");
    command.env("GLIDENFS_FIXTURE_IDS", IDS.to_string());
    let said = OpenOptions::new().append(true).create(true).open(said)?;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(said)
        .spawn()?;
    let mut ready = String::new();
    let out = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    BufReader::new(out).read_line(&mut ready)?;
    if ready.trim() != "READY" {
        child.kill()?;
        child.wait()?;
        return Err(io::Error::other(format!("no server: {ready:?}")));
    }
    Ok(child)
}

/// Add the volume at `root` and wait until it serves.
fn add(control: &OwnedFd, root: &Path, port: u16) -> io::Result<()> {
    let add = format!("ADD 127.0.0.1 {port} {} 127.0.0.1 direct", root.display());
    send(control, add.as_bytes(), SendFlags::NOSIGNAL)?;
    let ready = format!("READY 127.0.0.1 {port}");
    let mut answer = [0; 512];
    loop {
        let (_, length) = recv(control, &mut answer[..], RecvFlags::empty())?;
        let answer = String::from_utf8_lossy(answer.get(..length).unwrap_or_default());
        // What is said of the other volumes comes between.
        if answer == ready {
            return Ok(());
        }
        check(
            || format!("the ADD answered {answer}"),
            !answer.starts_with("REFUSED") && !answer.starts_with("DOWN"),
        )?;
    }
}

impl Served {
    /// A server that lends folders, serving `root` on `port`.
    fn new(dir: &Path, root: &Path, port: u16) -> io::Result<Self> {
        // Short: a socket's path has 107 bytes.
        let socket = std::env::temp_dir().join(format!("gnfs-handed-{}.sock", std::process::id()));
        let said = dir.join("server-said");
        let child = start(&socket, &said, false)?;
        let control = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        connect(&control, &SocketAddrUnix::new(&socket)?)?;
        add(&control, root, port)?;
        for at in 0..idle_volumes() {
            let idle = fresh_root(&format!("handed-idle-{at}"))?;
            provision(&idle)?;
            // Below the ports the kernel picks from, on a machine of our own.
            let port = 10_000_u16.saturating_add(u16::try_from(at).map_err(io::Error::other)?);
            add(&control, &idle, port)?;
        }
        Ok(Self {
            socket,
            said,
            child,
            _control: control,
        })
    }

    fn hand_over(&mut self) -> io::Result<()> {
        let next = start(&self.socket, &self.said, true)?;
        let mut old = std::mem::replace(&mut self.child, next);
        let began = Instant::now();
        loop {
            if let Some(status) = old.try_wait()? {
                return check(|| format!("the old server: {status}"), status.success());
            }
            if began.elapsed() > PATIENCE {
                old.kill()?;
                old.wait()?;
                return Err(io::Error::other("the old server did not exit"));
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        // Only the process this test started.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One round of changes, none of which ends the same if run twice or not at
/// all. `synced`: every eighth round asks the server to sync.
fn round(folder: &Path, i: u32, synced: bool) -> io::Result<()> {
    let under = folder.join(format!("r{i}"));
    fs::create_dir(&under)?;
    let made = under.join("f");
    let mut file = OpenOptions::new()
        .append(true)
        .create_new(true)
        .open(&made)?;
    for part in [b"a", b"b", b"c"] {
        file.write_all(part)?;
    }
    fs::hard_link(&made, under.join("other"))?;
    fs::rename(&made, under.join("g"))?;
    fs::remove_file(under.join("other"))?;
    if synced && i.is_multiple_of(8) {
        file.sync_all()?;
    }
    Ok(())
}

/// Every round's folder holds what that round left, and nothing else is there.
fn whole(folder: &Path, rounds: u32) -> io::Result<()> {
    for i in 0..rounds {
        let under = folder.join(format!("r{i}"));
        let names = fs::read_dir(&under)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        let held = fs::read(under.join("g"))?;
        check(
            || format!("round {i}: {names:?} holding {held:?}"),
            names == ["g"] && held == b"abc",
        )?;
    }
    let rounded = fs::read_dir(folder)?
        .filter(|e| {
            e.as_ref()
                .map_or(true, |e| e.file_name().to_string_lossy().starts_with('r'))
        })
        .count();
    check(
        || format!("{rounded} folders of {rounds} rounds"),
        rounded == rounds as usize,
    )
}

/// The programs on the mounts, while the servers change.
pub(crate) fn program(dir: &Path) -> io::Result<()> {
    let (folder, seen) = (dir.join("h").join("d"), dir.join("i").join("d"));
    fs::create_dir(&folder)?;
    borrow(&folder)?;
    let before = counts::read(dir, "h")?;
    fs::write(dir.join("lent"), "")?;
    let mut rounds = 0;
    while !dir.join("contend").exists() {
        round(&folder, rounds, true)?;
        rounds += 1;
        thread::sleep(Duration::from_millis(5));
    }
    // Still lent, by the server there is now, which asked nothing of it.
    let server = fs::read_to_string(dir.join("pid"))?;
    signal_server(&server, Signal::STOP)?;
    // A sync would wait for the stopped server.
    let alone = round(&folder, rounds, false);
    signal_server(&server, Signal::CONT)?;
    alone?;
    rounds += 1;
    let after = counts::read(dir, "h")?;
    check(
        || format!("changes sent by the plain way: {before:?} then {after:?}"),
        after.1 == before.1 && after.0 > before.0,
    )?;
    println!("LENT {rounds} rounds in a lent folder over {ALONE} handovers, none sent plainly");
    fs::write(dir.join("contending"), "")?;
    while !dir.join("handed").exists() {
        round(&folder, rounds, true)?;
        rounds += 1;
        if rounds % 20 == 0 {
            whole(&seen, rounds)?;
        }
    }
    File::open(&folder)?.sync_all()?;
    whole(&folder, rounds)?;
    whole(&seen, rounds)?;
    println!("LENT {rounds} rounds, looked at by a second mount over {LOOKED_AT} handovers");
    let export = PathBuf::from(fs::read_to_string(dir.join("export"))?);
    same_at_the_server(&folder, &export.join("v000").join("d"))
}

pub(crate) fn run() -> io::Result<()> {
    let root = fresh_root("handed")?;
    provision(&root)?;
    let dir = root.with_extension("mount");
    fs::create_dir_all(&dir)?;
    fs::write(dir.join("export"), root.as_os_str().as_encoded_bytes())?;
    let port = port::free_port()?;
    let mut server = Served::new(&dir, &root, port)?;
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let said = File::create(dir.join("said-h"))?;
    // Through the relay, which counts the HELLOs: an owner says one again when
    // a server does not know it, which is how a holder would notice.
    let h = mounted_saying(&dir, "h", through(address, dir.join("cut"))?, Some(said))?;
    let hellos = || fs::metadata(dir.join("hellos")).map_or(0, |m| m.len());
    let i = mounted_saying(&dir, "i", address, None)?;
    let mut program = rare::command(&dir, "handed", server.child.id())?.spawn()?;
    until("the folder was not lent", super::LENDS, || {
        dir.join("lent").exists()
    })?;
    let said_hello = hellos();
    check(|| "no HELLO seen".into(), said_hello > 0)?;
    let result = (|| {
        for turn in 0..ALONE + LOOKED_AT {
            if turn == ALONE {
                fs::write(dir.join("pid.new"), server.child.id().to_string())?;
                fs::rename(dir.join("pid.new"), dir.join("pid"))?;
                fs::write(dir.join("contend"), "")?;
                until("no word of the second half", PATIENCE, || {
                    dir.join("contending").exists()
                })?;
            }
            server.hand_over()?;
            thread::sleep(Duration::from_millis(200));
            if let Some(status) = program.try_wait()? {
                return Err(io::Error::other(format!(
                    "the program ended early: {status}"
                )));
            }
        }
        fs::write(dir.join("handed"), "")?;
        let status = program.wait()?;
        check(|| format!("the program ended: {status}"), status.success())?;
        check(
            || format!("HELLO {said_hello} times, then {}", hellos()),
            hellos() == said_hello,
        )
    })();
    if result.is_err() {
        let _ = program.kill();
        let _ = program.wait();
        eprintln!(
            "the servers said:\n{}\nthe holder said:\n{}",
            fs::read_to_string(&server.said)?,
            fs::read_to_string(dir.join("said-h"))?
        );
    }
    result?;
    for line in fs::read_to_string(&server.said)?
        .lines()
        .filter(|l| l.contains("T ") || l.contains("taken over"))
        .collect::<Vec<_>>()
        .iter()
        .rev()
        .take(21)
        .rev()
    {
        println!("LENT {line}");
    }
    let pauses = pauses(&server.said)?;
    let at = |percent: usize| pauses.get(pauses.len() * percent / 100).copied();
    println!(
        "LENT {} volumes, {} pauses: p50={:?} p95={:?} max={:?} ms",
        idle_volumes() + 1,
        pauses.len(),
        at(50),
        at(95),
        pauses.last()
    );
    unmounted(&dir, "h", h)?;
    unmounted(&dir, "i", i)?;
    drop(server);
    fs::remove_dir_all(&dir)
}

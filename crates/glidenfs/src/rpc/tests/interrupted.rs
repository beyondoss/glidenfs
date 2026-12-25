//! A read's limits hold in total across `EINTR` (signal(7): a stop and a
//! continue end a read that has a timeout, with no handler and whatever
//! `SA_RESTART` says). Only a process can be stopped, so the reader runs in a
//! child of its own and the test stops and continues it until the read ends.
use super::super::stream::{self, socket::PRE_AUTH, socket::Socket};
use std::io::{self, BufRead as _, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CASE: &str = "GLIDENFS_INTERRUPTED_CASE";
const IDLE: Duration = Duration::from_secs(2);
/// Far longer than either limit under test.
const GIVE_UP: Duration = Duration::from_secs(20);

#[test]
fn an_interrupted_read_ends_at_the_idle_timeout() -> io::Result<()> {
    stopped_until_it_ends("idle")
}

#[test]
fn an_interrupted_read_ends_at_the_pre_authentication_deadline() -> io::Result<()> {
    stopped_until_it_ends("preauth")
}

fn stopped_until_it_ends(case: &str) -> io::Result<()> {
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--exact", "rpc::tests::interrupted::reader_child"])
        .args(["--ignored", "--nocapture"])
        .env(CASE, case)
        .stdout(Stdio::piped())
        .spawn()?;
    let result = stop_and_continue(&mut child);
    // Only the process this test started; gone already unless it hung.
    child.kill().ok();
    child.wait()?;
    result
}

fn stop_and_continue(child: &mut std::process::Child) -> io::Result<()> {
    use rustix::process::{Pid, Signal, kill_process};
    let stdout = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let mut lines = io::BufReader::new(stdout).lines();
    while !lines
        .next()
        .ok_or_else(|| io::Error::other("the reader never began"))??
        .contains("READING")
    {}
    let pid = Pid::from_child(child);
    let end = Instant::now() + GIVE_UP;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= end {
            return Err(io::Error::other("the read outlasted its limit"));
        }
        std::thread::sleep(Duration::from_millis(100));
        kill_process(pid, Signal::STOP)?;
        std::thread::sleep(Duration::from_millis(20));
        kill_process(pid, Signal::CONT)?;
    };
    let said = lines.collect::<io::Result<Vec<_>>>()?.join("\n");
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("the reader failed: {said}")))
    }
}

/// The other process of the two tests above; alone it has nothing to do.
#[test]
#[ignore = "run by the interrupted-read tests"]
fn reader_child() -> io::Result<()> {
    let Ok(case) = std::env::var(CASE) else {
        return Ok(());
    };
    let preauth = case == "preauth";
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let peer = TcpStream::connect(listener.local_addr()?)?;
    let (server, _) = listener.accept()?;
    let began = Instant::now();
    let socket = Arc::new(Socket::new(server, preauth));
    // The limit not under test is far away.
    socket.configure(if preauth { GIVE_UP * 2 } else { IDLE })?;
    let (mut half, _replies) = stream::split(socket);
    writeln!(io::stdout(), "\nREADING")?;
    let ended = half.read(&mut [0; 4]);
    let took = began.elapsed();
    drop(peer);
    let (limit, kind) = if preauth {
        (PRE_AUTH, io::ErrorKind::TimedOut)
    } else {
        (IDLE, io::ErrorKind::WouldBlock)
    };
    assert!(
        matches!(&ended, Err(e) if e.kind() == kind),
        "after {took:?}: {ended:?}"
    );
    // The kernel rounds a timeout to its tick.
    let early = limit - Duration::from_millis(50);
    assert!(
        took >= early && took < limit + Duration::from_secs(2),
        "{took:?}"
    );
    Ok(())
}

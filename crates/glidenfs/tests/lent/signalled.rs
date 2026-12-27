//! A call the server makes wait ends for a kill and for no other signal.
use super::{PATIENCE, borrow, check};
use std::{
    fs, io,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// A program with a repeating 100 ms timer whose handler returns: what it
/// calls is interrupted all the time and must not fail.
const PROGRAM: &str = r#"
import os, signal, sys
alarms = [0]
signal.signal(signal.SIGALRM, lambda *_: alarms.__setitem__(0, alarms[0] + 1))
signal.setitimer(signal.ITIMER_REAL, 0.1, 0.1)
folder = sys.argv[1]
os.mkdir(folder + "/new")
os.rename(folder + "/old", folder + "/moved")
os.unlink(folder + "/gone")
# Python gives the signal its default back as it ends.
signal.setitimer(signal.ITIMER_REAL, 0)
print(alarms[0])
"#;
/// How long the holder is kept from giving back.
const WAITS: Duration = Duration::from_secs(3);
/// A killed program is gone within this.
const AT_ONCE: Duration = Duration::from_secs(1);

fn started(folder: &Path) -> io::Result<Child> {
    Command::new("python3")
        .args(["-I", "-c", PROGRAM])
        .arg(folder)
        .stdout(Stdio::piped())
        .spawn()
}

fn held(holder: &Path) -> io::Result<()> {
    fs::create_dir(holder)?;
    borrow(holder)?;
    fs::write(holder.join("old"), b"old")?;
    fs::write(holder.join("gone"), b"gone")?;
    fs::File::open(holder)?.sync_all()
}

/// Mount `h` holds two folders and cannot be heard; a program on mount `a`
/// works in each.
pub(super) fn program(dir: &Path) -> io::Result<()> {
    let (kill, wait) = (dir.join("h").join("killed"), dir.join("h").join("waited"));
    held(&kill)?;
    held(&wait)?;
    let cut = dir.join("cut");
    fs::write(&cut, b"")?;

    let mut child = started(&dir.join("a").join("killed"))?;
    thread::sleep(WAITS);
    check(
        || "the call did not wait".into(),
        child.try_wait()?.is_none(),
    )?;
    let began = Instant::now();
    child.kill()?;
    while child.try_wait()?.is_none() {
        check(
            || "a killed program stays".into(),
            began.elapsed() < AT_ONCE,
        )?;
        thread::sleep(Duration::from_millis(10));
    }
    let killed = began.elapsed();

    let mut child = started(&dir.join("a").join("waited"))?;
    thread::sleep(WAITS);
    check(
        || "the call did not wait".into(),
        child.try_wait()?.is_none(),
    )?;
    fs::remove_file(&cut)?;
    let began = Instant::now();
    while child.try_wait()?.is_none() {
        check(|| "the calls never end".into(), began.elapsed() < PATIENCE)?;
        thread::sleep(Duration::from_millis(10));
    }
    let done = child.wait_with_output()?;
    check(
        || format!("a signalled call failed: {}", done.status),
        done.status.success(),
    )?;
    let alarms = String::from_utf8_lossy(&done.stdout).trim().to_owned();
    // Those that come while a call waits are one to the program.
    check(
        || format!("no alarm: {alarms:?}"),
        alarms.parse::<u32>().is_ok_and(|n| n > 0),
    )?;
    println!("LENT {alarms} alarms failed no call; a kill took {killed:?}");
    Ok(())
}

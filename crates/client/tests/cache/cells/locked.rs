//! Under a lock, and many writers taking it in turn.
use super::*;

pub(super) fn lock(file: &File) -> io::Result<()> {
    Ok(rustix::fs::fcntl_lock(file, FlockOperation::LockExclusive)?)
}

pub(super) fn unlock(file: &File) -> io::Result<()> {
    Ok(rustix::fs::fcntl_lock(file, FlockOperation::Unlock)?)
}

/// Under a lock: what is read is the server's, without asking for it, and
/// mapped writes are at the server before anybody else gets the lock.
pub(super) fn locked(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("locked", &[b'1'; 8192])?;
    let (mine, theirs) = (open(&a)?, open(&b)?);
    let map = Map::new(&mine, 8192, true)?;
    same("first", &map.read(0, 1), b"1")?;
    lock(&theirs)?;
    theirs.write_all_at(b"2", 0)?;
    unlock(&theirs)?;
    lock(&mine)?;
    same("mapping, under the lock", &map.read(0, 1), b"2")?;
    map.write(10, b"mapped");
    unlock(&mine)?;
    same(
        "server, after unlock",
        &server(&b, "user.server")?[10..16],
        b"mapped",
    )?;
    lock(&theirs)?;
    let mut got = [0; 6];
    theirs.read_exact_at(&mut got, 10)?;
    unlock(&theirs)?;
    same("the next holder", &got, b"mapped")?;
    // The same for `flock`.
    rustix::fs::flock(&mine, FlockOperation::LockExclusive)?;
    map.write(20, b"flock");
    rustix::fs::flock(&mine, FlockOperation::Unlock)?;
    same(
        "server, after flock",
        &server(&b, "user.server")?[20..25],
        b"flock",
    )
}

/// One writer: lock, append a line, unlock, again. It opens once, so its
/// kernel's idea of the length is as old as it gets.
pub fn writer(dir: &Path) -> io::Result<()> {
    let number: usize = std::env::var(WRITER)
        .ok()
        .and_then(|w| w.parse().ok())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mount = if number.is_multiple_of(2) { "a" } else { "b" };
    let mut file = OpenOptions::new()
        .append(true)
        .open(dir.join(mount).join("log"))?;
    for line in 0..LINES {
        lock(&file)?;
        file.write_all(format!("writer {number:02} line {line:04}\n").as_bytes())?;
        unlock(&file)?;
    }
    Ok(())
}

pub(super) fn appenders(m: &Mounts) -> io::Result<()> {
    let (_, b) = m.file("log", b"")?;
    let dir = m.a.parent().ok_or(io::ErrorKind::NotFound)?;
    let mut writers = Vec::new();
    for number in 0..WRITERS {
        let mut command = again("writer")?;
        command.env(crate::DIR, dir).env(WRITER, number.to_string());
        writers.push(command.spawn()?);
    }
    let mut failed = 0;
    for mut writer in writers {
        failed += usize::from(!writer.wait()?.success());
    }
    check("a writer failed", failed == 0)?;
    let log = std::fs::read(&b)?;
    let mut lines: Vec<_> = log.split_inclusive(|c| *c == b'\n').collect();
    lines.sort_unstable();
    let want: Vec<_> = (0..WRITERS)
        .flat_map(|w| (0..LINES).map(move |l| format!("writer {w:02} line {l:04}\n")))
        .collect();
    let whole = lines
        .iter()
        .zip(&want)
        .filter(|(a, b)| **a == b.as_bytes())
        .count();
    check(
        &format!(
            "{} lines, {whole} of {} as written",
            lines.len(),
            want.len()
        ),
        lines.len() == want.len() && whole == want.len(),
    )
}

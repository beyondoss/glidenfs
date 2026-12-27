//! Under a lock, and many writers taking it in turn.
//!
//! The file system of these cells does the lock rules of
//! [`cache`](glidenfs_client::cache) itself, so they show what a kernel does
//! under them. That our client does them is shown on real mounts, by the cases
//! `mapped` and `appended` of `crates/glidenfs/tests/lent/locked.rs`.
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

/// `O_APPEND` under a lock, after another sandbox made the file longer: the
/// position and the end are right, not only the bytes.
pub(super) fn append_under_a_lock(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("locked-append", &[b'x'; 5000])?;
    let mut file = OpenOptions::new().read(true).append(true).open(&a)?;
    all(&file)?;
    OpenOptions::new()
        .append(true)
        .open(&b)?
        .write_all(&[b'b'; 5000])?;
    lock(&file)?;
    file.write_all(&[b'c'; 100])?;
    let at = file.stream_position()?;
    let end = file.seek(io::SeekFrom::End(0))?;
    unlock(&file)?;
    let want = [&[b'x'; 5000][..], &[b'b'; 5000], &[b'c'; 100]].concat();
    same("server", &server(&b, "user.server")?, &want)?;
    same("same descriptor", &all(&file)?, &want)?;
    check(
        &format!("position {at} and end {end}, want 10100"),
        at == 10100 && end == 10100,
    )
}

/// The same after another sandbox cut the file short: the bytes and the length
/// are right. The position is the one thing still old: a kernel cannot be told
/// a shorter length.
pub(super) fn append_after_a_cut(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("locked-cut", &[b'x'; 5000])?;
    let mut file = OpenOptions::new().read(true).append(true).open(&a)?;
    all(&file)?;
    open(&b)?.set_len(10)?;
    lock(&file)?;
    file.write_all(&[b'c'; 10])?;
    let at = file.stream_position()?;
    unlock(&file)?;
    println!("NOTE position after an append to a file cut short: {at}, the end is 20");
    let want = [[b'x'; 10], [b'c'; 10]].concat();
    same("server", &server(&b, "user.server")?, &want)?;
    same("same descriptor", &all(&file)?, &want)?;
    check("length", file.metadata()?.len() == 20)
}

/// Storing the last byte waits for a read that holds its page; the read is
/// answered meanwhile, so the lock comes.
pub(super) fn lock_beside_a_read(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("locked-read", &[b'x'; 5000])?;
    let file = open(&a)?;
    file.metadata()?;
    OpenOptions::new()
        .append(true)
        .open(&b)?
        .write_all(&[b'b'; 100])?;
    let reader = file.try_clone()?;
    control(&b, "slow")?;
    let read = thread::spawn(move || {
        let mut got = [0; 8];
        reader.read_exact_at(&mut got, 4992).map(|()| got)
    });
    thread::sleep(Duration::from_millis(50));
    let began = Instant::now();
    lock(&file)?;
    let waited = began.elapsed();
    unlock(&file)?;
    let got = read
        .join()
        .map_err(|_| io::Error::other("reader panicked"))??;
    same("the read", &got, b"xxxxxxxx")?;
    check(
        &format!("the lock came after {waited:?}, not after the read"),
        waited >= Duration::from_millis(100) && waited < Duration::from_secs(5),
    )
}

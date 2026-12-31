//! Files nobody owns.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

/// Not owned: names and attributes are asked every time.
pub(super) fn shared_names_and_attributes(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("shared", b"one")?;
    check("size", std::fs::metadata(&a)?.len() == 3)?;
    std::fs::write(&b, b"three")?;
    check("size after write", std::fs::metadata(&a)?.len() == 5)?;
    std::fs::set_permissions(&b, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    check("mode", std::fs::metadata(&a)?.mode() & 0o777 == 0o600)?;
    let moved = m.b.join("shared-moved");
    std::fs::rename(&b, &moved)?;
    check("renamed away", !a.try_exists()?)?;
    check("renamed to", m.a.join("shared-moved").try_exists()?)?;
    std::fs::write(&b, b"a new file")?;
    check(
        "another file under the name",
        std::fs::metadata(&a)?.len() == 10,
    )?;
    std::fs::remove_file(&b)?;
    check("removed", !a.try_exists()?)
}

/// Not owned: clean pages are kept, and dropped when the file changed.
pub(super) fn shared_clean_pages(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("shared-pages", &[b'1'; 9000])?;
    all(&open(&a)?)?;
    let reads = count(&b, "user.reads")?;
    all(&open(&a)?)?;
    check("unchanged, read again", count(&b, "user.reads")? == reads)?;
    open(&b)?.write_all_at(&[b'2'; 9000], 0)?;
    same(
        "after a change and an open",
        &all(&open(&a)?)?,
        &[b'2'; 9000],
    )
}

/// Not owned: dirty mapped pages reach the server at msync and at close.
pub(super) fn shared_dirty_pages(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("shared-map", &[b'-'; 8192])?;
    let file = open(&a)?;
    let map = Map::new(&file, 8192, true)?;
    map.write(100, b"by msync");
    map.sync()?;
    same("msync", &server(&b, "user.server")?[100..108], b"by msync")?;
    map.write(5000, b"by close");
    drop(map);
    drop(file);
    same(
        "close",
        &server(&b, "user.server")?[5000..5008],
        b"by close",
    )?;
    let looks = count(&b, "user.looks")?;
    std::fs::metadata(&a)?;
    println!(
        "NOTE requests for one stat of a file not owned: {}",
        count(&b, "user.looks")? - looks
    );
    Ok(())
}

/// Not a rule: what writing one small file in sixteen writes asks of us, by
/// opcode (fuse.h). `GETXATTR` (22) once, not before every write.
pub(super) fn requests_to_write(m: &Mounts) -> io::Result<()> {
    let (_, b) = m.file("counted", b"")?;
    let before = server(&b, "user.asked")?;
    let mut file = File::create(m.a.join("written"))?;
    for _ in 0..16 {
        file.write_all(&[b'w'; 256])?;
    }
    drop(file);
    thread::sleep(Duration::from_millis(50));
    let after = server(&b, "user.asked")?;
    println!(
        "NOTE asked before {} after {}",
        String::from_utf8_lossy(&before),
        String::from_utf8_lossy(&after)
    );
    Ok(())
}

/// Not owned: a program with the file open sees a change at its next read.
pub(super) fn open_across_a_change(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("held-open", &[b'1'; 5000])?;
    let file = open(&a)?;
    all(&file)?;
    open(&b)?.write_all_at(&[b'2'; 5000], 0)?;
    same("same size", &all(&file)?, &[b'2'; 5000])?;
    open(&b)?.write_all_at(&[b'3'; 4000], 5000)?;
    let longer = all(&file)?;
    check(
        "appended to",
        longer.len() == 9000 && longer[5000..] == [b'3'; 4000],
    )?;
    open(&b)?.set_len(10)?;
    same("cut short", &all(&file)?, &[b'2'; 10])
}

/// A server whose mtime did not move between two writes of one size.
pub(super) fn same_mtime(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("coarse", &[b'1'; 5000])?;
    let file = open(&a)?;
    all(&file)?;
    control(&b, "coarse")?;
    open(&b)?.write_all_at(&[b'2'; 5000], 0)?;
    let got = all(&file);
    control(&b, "fine")?;
    same("same size, same mtime", &got?, &[b'2'; 5000])
}

/// `O_APPEND` when the kernel's idea of the length is old.
pub(super) fn append_with_an_old_size(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("append", &[b'x'; 100])?;
    let mut file = OpenOptions::new().read(true).append(true).open(&a)?;
    all(&file)?;
    OpenOptions::new()
        .append(true)
        .open(&b)?
        .write_all(&[b'b'; 100])?;
    file.write_all(&[b'c'; 100])?;
    let at = file.stream_position()?;
    let want = [[b'x'; 100], [b'b'; 100], [b'c'; 100]].concat();
    same("server", &server(&b, "user.server")?, &want)?;
    same("same descriptor", &all(&file)?, &want)?;
    println!(
        "NOTE position after the append: {at}, the file's end is {}",
        want.len()
    );
    Ok(())
}

/// What a mapping read at the old end holds after an `O_APPEND` write of the
/// same program: the bytes, with no request for attributes in between.
pub(super) fn append_into_a_read_page(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("read-page", &[b'x'; 100])?;
    let reader = File::open(&a)?;
    all(&reader)?;
    let map = Map::new(&reader, 4096, false)?;
    let mut file = OpenOptions::new().append(true).open(&a)?;
    same("first", &map.read(0, 4), b"xxxx")?;
    file.write_all(&[b'c'; 100])?;
    same("appended", &map.read(100, 100), &[b'c'; 100])?;
    same("server", &server(&b, "user.server")?[100..], &[b'c'; 100])
}

/// `O_APPEND` writes while the other sandbox appends and this one is told of
/// each new length: the server gets every byte as written. A cached write can be
/// zeroed by the kernel before it is sent (`cache::open_flags`).
pub(super) fn append_beside_a_growth(m: &Mounts) -> io::Result<()> {
    let append = |path: &Path| OpenOptions::new().append(true).open(path);
    beside_a_growth(m, "appending", true, &|path| {
        append(path)?.write_all(&[b'a'; RECORD])
    })
}

/// The same for a write at the length `fstat` gave.
pub(super) fn pwrite_beside_a_growth(m: &Mounts) -> io::Result<()> {
    beside_a_growth(m, "at-the-end", false, &|path| {
        let file = OpenOptions::new().write(true).open(path)?;
        file.write_all_at(&[b'a'; RECORD], file.metadata()?.len())
    })
}

/// The same for `O_APPEND` set after the open.
pub(super) fn fcntl_append_beside_a_growth(m: &Mounts) -> io::Result<()> {
    beside_a_growth(m, "set-after", true, &|path| {
        let mut file = OpenOptions::new().write(true).open(path)?;
        rustix::fs::fcntl_setfl(&file, rustix::fs::OFlags::APPEND)?;
        file.write_all(&[b'a'; RECORD])
    })
}

/// The same for `RWF_APPEND`, of which Linux tells a file system nothing: the
/// record lands where this sandbox believes the end to be, over the other's.
pub(super) fn rwf_append_beside_a_growth(m: &Mounts) -> io::Result<()> {
    beside_a_growth(m, "for-one-write", false, &|path| {
        let file = OpenOptions::new().write(true).open(path)?;
        let record = [b'a'; RECORD];
        let written = rustix::io::pwritev2(
            &file,
            &[io::IoSlice::new(&record)],
            0,
            rustix::io::ReadWriteFlags::APPEND,
        )?;
        check("a short write", written == RECORD)
    })
}

const RECORD: usize = 64;

/// `write` in sandbox `a` while `b` appends and `a` reads and asks the length:
/// no byte at the server is zero, and with `kept` every record is there.
fn beside_a_growth(
    m: &Mounts,
    name: &str,
    kept: bool,
    write: &(dyn Fn(&Path) -> io::Result<()> + Sync),
) -> io::Result<()> {
    const ROUNDS: usize = 40;
    const EACH: usize = 300;
    let mut zeroed = 0;
    for round in 0..ROUNDS {
        let (a, b) = m.file(&format!("{name}-{round}"), &[b'o'; RECORD])?;
        // So that a truncate finds pages locked, and runs late.
        control(&b, "lag")?;
        let stop = AtomicBool::new(false);
        thread::scope(|s| -> io::Result<()> {
            let reads = s.spawn(|| -> io::Result<()> {
                while !stop.load(Ordering::Relaxed) {
                    all(&File::open(&a)?)?;
                }
                Ok(())
            });
            let looks = s.spawn(|| -> io::Result<()> {
                while !stop.load(Ordering::Relaxed) {
                    std::fs::metadata(&a)?;
                }
                Ok(())
            });
            let theirs = s.spawn(|| {
                (0..EACH).try_for_each(|_| {
                    let mut file = OpenOptions::new().append(true).open(&b)?;
                    file.write_all(&[b'b'; RECORD])
                })
            });
            let mine = (0..EACH).try_for_each(|_| write(&a));
            let theirs = theirs.join();
            stop.store(true, Ordering::Relaxed);
            mine?;
            theirs.map_err(|_| io::Error::other("appender panicked"))??;
            for reader in [reads, looks] {
                reader
                    .join()
                    .map_err(|_| io::Error::other("reader panicked"))??;
            }
            Ok(())
        })?;
        let held = server(&b, "user.server")?;
        if kept {
            check("appends are missing", held.len() == (2 * EACH + 1) * RECORD)?;
        }
        zeroed += held.iter().filter(|byte| **byte == 0).count();
    }
    check(
        &format!("the server holds {zeroed} zeros no program wrote"),
        zeroed == 0,
    )
}

/// A write-only write over bytes this sandbox has read: a mapping of them holds
/// the new ones, with no request for attributes in between.
pub(super) fn write_over_a_read_page(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("written-over", &[b'x'; 100])?;
    let reader = File::open(&a)?;
    all(&reader)?;
    let map = Map::new(&reader, 4096, false)?;
    let file = OpenOptions::new().write(true).open(&a)?;
    same("first", &map.read(0, 4), b"xxxx")?;
    file.write_all_at(b"new!", 0)?;
    same("written over", &map.read(0, 4), b"new!")?;
    same("server", &server(&b, "user.server")?[..4], b"new!")
}

/// A write past the page cache into a page this sandbox has dirtied through a
/// mapping: the server holds both, not the page written over the write.
pub(super) fn write_beside_a_dirty_page(m: &Mounts) -> io::Result<()> {
    for append in [false, true] {
        let name = format!("dirtied-{append}");
        let (a, b) = m.file(&name, &[b'x'; 100])?;
        let file = OpenOptions::new().read(true).write(true).open(&a)?;
        let map = Map::new(&file, 4096, true)?;
        map.write(50, b"mapped");
        let out = OpenOptions::new().write(!append).append(append).open(&a)?;
        if append {
            (&out).write_all(b"new!")?;
        } else {
            out.write_all_at(b"new!", 0)?;
        }
        map.sync()?;
        let held = server(&b, "user.server")?;
        same("mapped", &held[50..56], b"mapped")?;
        let at = if append { 100 } else { 0 };
        same("written", &held[at..at + 4], b"new!")?;
    }
    Ok(())
}

/// A shared mapping that is only read follows once the program asks for the
/// file's length, as it must before it can know what to map.
pub(super) fn mapped_reads(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("mapped", &[b'1'; 8192])?;
    let file = File::open(&a)?;
    let map = Map::new(&file, 8192, false)?;
    same("first", &map.read(4096, 4), b"1111")?;
    open(&b)?.write_all_at(&[b'2'; 8192], 0)?;
    file.metadata()?;
    same("after fstat", &map.read(4096, 4), b"2222")
}

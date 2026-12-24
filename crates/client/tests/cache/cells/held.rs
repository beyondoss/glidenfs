//! Owned, taken back, and after a restore nobody announced.
use super::*;

/// Owned: the kernel is trusted for at most a second, asks nothing inside it,
/// and sees an unannounced change after it.
pub(super) fn owned_names_and_attributes(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("owned", b"one")?;
    // A folder is what is owned: the walk to the file asks about it too.
    control(&m.b, "own")?;
    control(&b, "own")?;
    std::fs::metadata(&a)?;
    let looks = count(&b, "user.looks")?;
    for _ in 0..100 {
        std::fs::metadata(&a)?;
    }
    check("asked inside the lease", count(&b, "user.looks")? == looks)?;
    std::fs::write(&b, b"longer")?;
    thread::sleep(Duration::from_millis(1100));
    check("old size after a second", std::fs::metadata(&a)?.len() == 6)?;
    std::fs::rename(&b, m.b.join("owned-moved"))?;
    thread::sleep(Duration::from_millis(1100));
    check("old name after a second", !a.try_exists()?)?;
    control(&m.b, "recall")
}

/// Owned: clean pages are kept across opens.
pub(super) fn owned_clean_pages(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("owned-pages", &[b'p'; 20000])?;
    control(&b, "own")?;
    all(&open(&a)?)?;
    let reads = count(&b, "user.reads")?;
    all(&open(&a)?)?;
    check("read again after reopen", count(&b, "user.reads")? == reads)?;
    // Not a rule: what one write of our own costs the pages.
    open(&a)?.write_all_at(b"w", 0)?;
    thread::sleep(Duration::from_millis(1100));
    all(&open(&a)?)?;
    println!(
        "NOTE reads after our own write: {}",
        count(&b, "user.reads")? - reads
    );
    Ok(())
}

/// Owned: dirty mapped pages are written back, by msync and by close.
pub(super) fn owned_dirty_pages(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("owned-map", &[b'-'; 8192])?;
    control(&b, "own")?;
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
    )
}

/// Being taken back: names, attributes, clean and dirty pages are gone before
/// the other sandbox goes on.
pub(super) fn taken_back(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("recall", &[b'-'; 8192])?;
    control(&b, "own")?;
    let file = open(&a)?;
    all(&file)?;
    std::fs::metadata(&a)?;
    let map = Map::new(&file, 8192, true)?;
    map.write(100, b"mine");
    control(&b, "recall")?;
    same(
        "dirty page at recall",
        &server(&b, "user.server")?[100..104],
        b"mine",
    )?;
    open(&b)?.write_all_at(b"theirs", 200)?;
    let now = all(&file)?;
    same("clean page", &now[200..206], b"theirs")?;
    same("mapping", &map.read(200, 6), b"theirs")?;
    std::fs::write(&b, b"short")?;
    check("attributes", std::fs::metadata(&a)?.len() == 5)?;
    control(&b, "own")?;
    std::fs::metadata(&a)?;
    control(&b, "recall")?;
    std::fs::rename(&b, m.b.join("recalled"))?;
    check("old name", !a.try_exists()?)?;
    check("new name", m.a.join("recalled").try_exists()?)
}

/// Taking back while programs work in the same folder ends.
pub(super) fn taken_back_under_load(m: &Mounts) -> io::Result<()> {
    let (_, b) = m.file("busy", b"x")?;
    let folder = m.a.clone();
    let until = Instant::now() + Duration::from_secs(3);
    let worker = thread::spawn(move || -> io::Result<u64> {
        let mut rounds = 0;
        while Instant::now() < until {
            let made = folder.join(format!("made-{}", rounds % 7));
            std::fs::write(&made, b"y")?;
            std::fs::metadata(folder.join("busy"))?;
            std::fs::remove_file(&made)?;
            rounds += 1;
        }
        Ok(rounds)
    });
    let mut recalls = 0;
    while Instant::now() < until {
        control(&b, "own")?;
        std::fs::metadata(m.a.join("busy"))?;
        control(&b, "recall")?;
        recalls += 1;
    }
    let rounds = worker
        .join()
        .map_err(|_| io::Error::other("worker panicked"))??;
    println!("NOTE {recalls} recalls beside {rounds} create and remove rounds");
    check("too few", recalls > 20 && rounds > 20)
}

/// The LOST rule for mapped pages: a refused write back fails the program's
/// msync, changes nothing at the server, and the page is not kept.
pub(super) fn lost_dirty_pages(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("lost-map", &[b'-'; 8192])?;
    let file = open(&a)?;
    let map = Map::new(&file, 8192, true)?;
    map.write(0, b"unsent");
    control(&b, "lose")?;
    let synced = map.sync();
    control(&b, "found")?;
    let at_server = server(&b, "user.server")?;
    check(
        &format!("msync gave {synced:?}, server has {:?}", &at_server[..6]),
        synced.is_err(),
    )?;
    same("server", &server(&b, "user.server")?[..6], b"------")?;
    // Forgetting the file, as taking it back does, drops what was refused.
    control(&b, "recall")?;
    same("mapping", &map.read(0, 6), b"------")
}

/// After a restore nobody announced: forgotten at the first request.
pub(super) fn restored(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("restored", &[b'1'; 8192])?;
    let (other, _) = m.file("restored-other", b"o")?;
    control(&b, "own")?;
    let file = open(&a)?;
    all(&file)?;
    open(&b)?.write_all_at(b"2", 0)?;
    control(&b, "restore")?;
    std::fs::metadata(&other)?;
    thread::sleep(Duration::from_millis(50));
    let mut got = [0];
    file.read_exact_at(&mut got, 0)?;
    same("page of an open file", &got, b"2")
}

/// After a restore, a program that only loads from a mapping sends nothing:
/// the client's timer has to notice.
pub(super) fn restored_mapping(m: &Mounts) -> io::Result<()> {
    let (a, b) = m.file("restored-map", &[b'1'; 8192])?;
    control(&b, "own")?;
    let file = open(&a)?;
    let map = Map::new(&file, 8192, false)?;
    same("first", &map.read(0, 1), b"1")?;
    open(&b)?.write_all_at(b"2", 0)?;
    control(&b, "restore")?;
    thread::sleep(Duration::from_millis(300));
    same("loads only", &map.read(0, 1), b"2")
}

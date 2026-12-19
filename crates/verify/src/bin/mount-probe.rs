//! Guest-only process for the two-client NFSv4.1 scenario.
//! The controller orders operations. Each client checks its own syscall results.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt, symlink};
use std::path::Path;
use std::process::ExitCode;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn require(ok: bool, label: &str) -> Result<()> {
    if !ok {
        return Err(label.to_string().into());
    }
    Ok(())
}

fn mounted() -> Result<()> {
    let mounts = fs::read_to_string("/proc/mounts")?;
    let entry = mounts
        .lines()
        .find(|line| line.split_whitespace().nth(1) == Some("/mnt"))
        .ok_or("missing guest mount")?;
    let mut fields = entry.split_whitespace().skip(2);
    require(fields.next() == Some("nfs4"), "expected nfs4")?;
    let options = fields.next().ok_or("missing mount options")?;
    for key in ["vers=4.1", "hard", "proto=tcp", "local_lock=none"] {
        require(options.split(',').any(|o| o == key), "wrong NFS profile")?;
    }
    Ok(())
}

fn read_verified(file: &mut File, expected: &[u8]) -> Result<()> {
    let mut contents = Vec::new();
    file.take(256 * 1024).read_to_end(&mut contents)?;
    require(contents == expected, "file contents differ")
}

const FIRST: &[u8] = b"client A creation\n";
const SECOND: &[u8] = b"client B locked replacement\n";
const MARKER: &[u8] = b"client A cutproof\n";
const RECOVERED: &[u8] = b"client A recovery\n";

fn check_times(fd: &File) -> Result<()> {
    let st = fd.metadata()?;
    let atime = (st.atime(), st.atime_nsec());
    let mtime = (st.mtime(), st.mtime_nsec());
    if atime != (1_234_567_890, 123_456_789) || mtime != (1_345_678_901, 987_654_321) {
        return Err(format!("unexpected atime={atime:?} mtime={mtime:?}").into());
    }
    println!("TIMES atime={atime:?} mtime={mtime:?}");
    Ok(())
}

fn step(op: &str, held: &mut Option<File>) -> Result<()> {
    let dir = Path::new("/mnt/d000/shared");
    let file = dir.join("first");
    let alias = dir.join("alias");
    let moved = dir.join("moved");
    let pointer = dir.join("symbolic");
    let timed = dir.join("timed");
    let open = || OpenOptions::new().read(true).write(true).open(&file);
    match op {
        "create" => {
            fs::create_dir(dir)?;
            let mut fd = File::create_new(&file)?;
            fd.write_all(FIRST)?;
            fd.sync_all()?;
        }
        "read-exclusive" => {
            read_verified(&mut File::open(&file)?, FIRST)?;
            require(
                matches!(File::create_new(&file),Err(e) if e.kind()==ErrorKind::AlreadyExists),
                "exclusive create did not return EEXIST",
            )?;
        }
        "hold-lock" => {
            let fd = open()?;
            fd.try_lock()?;
            *held = Some(fd);
        }
        "sync-two-blocks" => {
            // Larger than wsize so that writeback can use UNSTABLE.
            // The controller checks what the kernel actually sent.
            let fd = held.as_ref().ok_or("missing held lock")?;
            fd.write_all_at(&vec![0x39; 65536], 0)?;
            fd.write_all_at(&vec![0x53; 65536], 65536)?;
            fd.sync_all()?;
        }
        "check-two-blocks" => {
            let mut fd = File::open(&file)?;
            read_verified(&mut fd, &[vec![0x39; 65536], vec![0x53; 65536]].concat())?;
        }
        "conflict" => require(
            matches!(open()?.try_lock(), Err(TryLockError::WouldBlock)),
            "lock exclusion missing",
        )?,
        "cut-sync" | "cut-append" => {
            let fd = held.as_ref().ok_or("missing held lock")?;
            let offset = if op == "cut-append" {
                fd.metadata()?.len()
            } else {
                0
            };
            fd.write_all_at(MARKER, offset)?;
            fd.sync_all()?;
        }
        "held-sync" => {
            // A clean fsync can complete locally. Dirty the pre-crash
            // descriptor so the host can witness the write independently.
            let fd = held.as_mut().ok_or("missing held lock")?;
            fd.write_all(RECOVERED)?;
            fd.sync_all()?;
        }
        "unlock" => held.take().ok_or("missing held lock")?.unlock()?,
        "acquire-write" | "acquire-append" => {
            let mut fd = open()?;
            fd.try_lock()?;
            if op == "acquire-append" {
                read_verified(&mut fd, &[RECOVERED, MARKER].concat())?;
                fd.write_all(SECOND)?;
            } else {
                fd.set_len(0)?;
                fd.write_all(SECOND)?;
            }
            fd.sync_all()?;
            fd.unlock()?;
        }
        "check-appended" => {
            read_verified(
                &mut File::open(&file)?,
                &[RECOVERED, MARKER, SECOND].concat(),
            )?;
        }
        "reopen" | "reopen-check" => {
            read_verified(&mut File::open(&file)?, SECOND)?;
            if op == "reopen" {
                *held = Some(File::open(&file)?);
            }
        }
        "links-rename" => {
            fs::hard_link(&file, &alias)?;
            fs::rename(&file, &moved)?;
            symlink("moved", &pointer)?;
        }
        "check-rename" => {
            read_verified(&mut held.take().ok_or("missing descriptor")?, SECOND)?;
            let start = std::time::Instant::now();
            let mut cached = false;
            loop {
                match File::open(&file) {
                    Err(e) if e.kind() == ErrorKind::NotFound => break,
                    Err(e) => return Err(format!("old path returned {e}").into()),
                    Ok(mut fd) => {
                        read_verified(&mut fd, SECOND)?;
                        if !cached {
                            println!("FIRST LOOKUP cached");
                            require(
                                fs::read_to_string("/cache-profile")?.trim() == "normal",
                                "stale name with lookupcache=none",
                            )?;
                        }
                        cached = true;
                        require(
                            start.elapsed() < std::time::Duration::from_secs(35),
                            "old path still visible after 35s",
                        )?;
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                }
            }
            if !cached {
                println!("FIRST LOOKUP absent");
            }
            println!("ENOENT after {} ms", start.elapsed().as_millis());
            let st = fs::metadata(&alias)?;
            require(
                st.ino() == fs::metadata(&moved)?.ino() && st.nlink() == 2,
                "hard link identity",
            )?;
            require(
                fs::read_link(&pointer)? == Path::new("moved"),
                "symlink target",
            )?;
            read_verified(&mut File::open(&pointer)?, SECOND)?;
            let mut names = fs::read_dir(dir)?
                .map(|e| e.map(|f| f.file_name()))
                .collect::<io::Result<Vec<_>>>()?;
            names.sort();
            require(
                names == ["alias", "moved", "symbolic"],
                "directory enumeration",
            )?;
        }
        "create-timed" => {
            let mut fd = File::create_new(&timed)?;
            fd.write_all(SECOND)?;
            fd.sync_all()?;
        }
        "share-timed" => {
            // Force any write delegation back before testing exact times.
            require(held.is_none(), "descriptor already held")?;
            *held = Some(File::open(&timed)?);
        }
        "set-times" => {
            use std::time::{Duration, UNIX_EPOCH};
            let fd = File::open(&timed)?;
            fd.set_times(
                fs::FileTimes::new()
                    .set_accessed(UNIX_EPOCH + Duration::new(1_234_567_890, 123_456_789))
                    .set_modified(UNIX_EPOCH + Duration::new(1_345_678_901, 987_654_321)),
            )?;
            check_times(&fd)?;
        }
        "check-times" => {
            drop(held.take().ok_or("missing shared file")?);
            // Revalidate on open. Check atime before any data read.
            let mut fd = File::open(&timed)?;
            check_times(&fd)?;
            read_verified(&mut fd, SECOND)?;
            drop(fd);
            fs::remove_file(timed)?;
        }
        "unlink" => {
            fs::remove_file(&pointer)?;
            fs::remove_file(&moved)?;
        }
        "cleanup" => {
            read_verified(&mut File::open(&alias)?, SECOND)?;
            fs::remove_file(&alias)?;
            fs::remove_dir(dir)?;
        }
        _ => return Err("unknown guest step".into()),
    }
    Ok(())
}

fn serve() -> Result<()> {
    require(
        std::env::args().nth(1).as_deref() == Some("/mnt"),
        "guest use only",
    )?;
    mounted()?;
    let mut held = None;
    println!("MOUNT READY");
    for op in io::stdin().lock().lines() {
        let op = op?;
        if op == "quit" {
            require(held.is_none(), "open descriptor at shutdown")?;
            return Ok(());
        }
        step(&op, &mut held)?;
        println!("MOUNT OK {op}");
        io::stdout().flush()?;
    }
    Err("controller closed".into())
}

fn main() -> ExitCode {
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            println!("MOUNT FAIL {e}");
            ExitCode::FAILURE
        }
    }
}

//! The server's volume is small and one mount sits idle with a folder lent:
//! another mount's writes are not "no space" while the volume has the room,
//! neither are the holder's own outside its folder, and "no space" is said
//! once the volume is full. The volume is a file of its own, never the
//! machine's disk.
use super::{borrow, check, mounted, rare, server, unmounted};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

const VOLUME: u64 = 400 << 20;
const MIB: usize = 1 << 20;

/// A file system of [`VOLUME`] bytes at a folder, unmounted when dropped.
struct Volume {
    root: PathBuf,
    image: PathBuf,
}

impl Volume {
    fn at(root: PathBuf) -> io::Result<Self> {
        let image = root.with_extension("ext4");
        File::create(&image)?.set_len(VOLUME)?;
        let run = |command: &mut Command| {
            let status = command.status()?;
            check(|| format!("no small volume: {status}"), status.success())
        };
        run(Command::new("/usr/sbin/mkfs.ext4")
            .args(["-q", "-F"])
            .arg(&image))?;
        run(Command::new("mount")
            .args(["-o", "loop"])
            .arg(&image)
            .arg(&root))?;
        let volume = Self { root, image };
        fs::remove_dir(volume.root.join("lost+found"))?;
        fs::create_dir(volume.root.join("v000"))?;
        Ok(volume)
    }
}

impl Drop for Volume {
    fn drop(&mut self) {
        if let Err(e) = Command::new("umount").arg("-l").arg(&self.root).status() {
            eprintln!("ROOMY {} stays mounted: {e}", self.root.display());
        }
        let gone = fs::remove_file(&self.image).and_then(|()| fs::remove_dir(&self.root));
        if let Err(e) = gone {
            eprintln!("ROOMY {} left behind: {e}", self.root.display());
        }
    }
}

pub(super) fn run() -> io::Result<()> {
    let root = server::fresh_root("roomy")?;
    fs::remove_dir(root.join("v000"))?;
    // Dropped after the server.
    let volume = Volume::at(root)?;
    let server = server::Server::at(volume.root.clone(), true)?;
    let dir = volume.root.with_extension("mount");
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("export"),
        volume.root.as_os_str().as_encoded_bytes(),
    )?;
    let i = mounted(&dir, "i", server.address())?;
    let j = mounted(&dir, "j", server.address())?;
    rare::run(&dir, "roomy", server.id())?;
    unmounted(&dir, "i", i)?;
    unmounted(&dir, "j", j)?;
    fs::remove_dir_all(&dir)
}

/// Write `mib` MiB to `path` and sync it, which must end within a lease.
fn written(path: PathBuf, mib: usize) -> io::Result<()> {
    let began = Instant::now();
    let name = path.display().to_string();
    let work = thread::spawn(move || {
        let mut file = File::create(path)?;
        let chunk = vec![7_u8; MIB];
        for _ in 0..mib {
            file.write_all(&chunk)?;
        }
        file.sync_all()
    });
    while !work.is_finished() {
        check(
            || format!("ROOMY {name}: still waiting"),
            began.elapsed() < Duration::from_secs(90),
        )?;
        thread::sleep(Duration::from_millis(10));
    }
    let done = work
        .join()
        .map_err(|_| io::Error::other("a writer panicked"))?;
    done.map_err(|e| io::Error::new(e.kind(), format!("ROOMY {name}: {e}")))?;
    println!("ROOMY {name}: {mib} MiB in {:?}", began.elapsed());
    Ok(())
}

/// What the server's volume has free, in MiB.
fn free(export: &Path) -> io::Result<u64> {
    let stat = rustix::fs::statvfs(export)?;
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize) >> 20)
}

/// Mount `i` is lent a folder and sits; `j` writes.
pub(super) fn program(dir: &Path) -> io::Result<()> {
    let export = PathBuf::from(fs::read_to_string(dir.join("export"))?);
    let (held, other) = (dir.join("i").join("held"), dir.join("j"));
    fs::create_dir(&held)?;
    borrow(&held)?;
    fs::write(held.join("kept"), b"logged under the grant")?;
    written(other.join("small"), 10)?;
    // More than is free beside what is kept for the idle holder.
    written(other.join("big"), 250)?;
    check(
        || "what the holder had written is gone".into(),
        fs::read(other.join("held").join("kept"))? == b"logged under the grant",
    )?;
    fs::remove_file(other.join("big"))?;
    // Lent again, and then the holder itself writes outside its folder.
    borrow(&held)?;
    written(dir.join("i").join("own"), 250)?;
    fs::remove_file(dir.join("i").join("own"))?;
    borrow(&held)?;
    let full = written(other.join("fill"), 500);
    check(
        || format!("more than the volume was written: {full:?}"),
        matches!(&full, Err(e) if e.kind() == io::ErrorKind::StorageFull),
    )?;
    let left = free(&export)?;
    check(
        || format!("no space was said with {left} MiB free"),
        left < 16,
    )?;
    println!("ROOMY ran");
    Ok(())
}

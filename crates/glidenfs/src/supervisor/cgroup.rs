//! One cgroup per export under a directory the launcher delegated (cgroup v2):
//! a memory limit that kills only that export's process, a thread limit, and
//! an equal CPU weight, so a spinning export gets one export's share.
#![allow(clippy::disallowed_methods, reason = "cgroupfs, not an export")]
use std::{
    ffi::OsStr,
    fs, io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

/// What the launcher asks for every export.
pub(super) struct Limits {
    pub(super) dir: PathBuf,
    /// `memory.max`, bytes.
    pub(super) memory: u64,
    /// `pids.max`: threads of one export's process.
    pub(super) threads: u32,
}

/// One export's cgroup.
#[derive(Clone)]
pub(super) struct Cell(PathBuf);

impl Limits {
    /// Enable the controllers below the directory. A directory that holds
    /// processes cannot do that, so this process moves to a child of it first.
    pub(super) fn prepare(&self) -> io::Result<()> {
        let own = std::process::id().to_string();
        if read(&self.dir, "cgroup.procs")?.lines().any(|p| p == own) {
            let leaf = self.dir.join("supervisor");
            create(&leaf)?;
            write(&leaf, "cgroup.procs", &own)?;
        }
        write(&self.dir, "cgroup.subtree_control", "+cpu +memory +pids")
    }

    /// The cgroup of an export of no claim, which only a test build serves.
    /// Exports on different addresses may share a port, never a cgroup.
    pub(super) fn cell(&self, (address, port): (Ipv4Addr, u16)) -> io::Result<Cell> {
        self.make(self.dir.join(format!("export-{address}-{port}")))
    }

    /// The cgroup the claim on a handed-over export's host ids records. It
    /// must be below this directory: the range stays claimed by what is there.
    pub(super) fn claimed(&self, cell: &Path) -> io::Result<Cell> {
        if cell.parent() != Some(&self.dir) {
            return Err(crate::invalid(
                "glidenfs-prepare's --cgroup is not the server's",
            ));
        }
        self.make(cell.into())
    }

    fn make(&self, cell: PathBuf) -> io::Result<Cell> {
        create(&cell)?;
        write(&cell, "memory.max", &self.memory.to_string())?;
        // Kill the whole process, not one thread of it.
        write(&cell, "memory.oom.group", "1")?;
        write(&cell, "pids.max", &self.threads.to_string())?;
        // Absent where the kernel has no swap accounting.
        if cell.join("memory.swap.max").exists() {
            write(&cell, "memory.swap.max", "0")?;
        }
        Ok(Cell(cell))
    }
}

impl Cell {
    pub(super) fn path(&self) -> &Path {
        &self.0
    }

    /// The error keeps its errno: a process that already ended is `ESRCH`.
    pub(super) fn add(&self, pid: u32) -> io::Result<()> {
        fs::write(self.0.join("cgroup.procs"), pid.to_string())
    }

    /// The export is gone: so is its cgroup, which holds no process now.
    pub(super) fn remove(&self) -> io::Result<()> {
        match fs::remove_dir(&self.0) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(named(&self.0, &e)),
            _ => Ok(()),
        }
    }

    /// Processes the memory limit has killed here, ever.
    pub(super) fn memory_kills(&self) -> io::Result<u64> {
        read(&self.0, "memory.events")?
            .lines()
            .find_map(|line| line.strip_prefix("oom_kill "))
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| crate::invalid("memory.events"))
    }
}

/// Refuse unless this process is in `cell`. What it and anything it starts
/// does there keeps the export's host ids claimed, so it asks before it takes
/// them. `-` is an export of a test build that nothing limits.
pub(crate) fn member(cell: &OsStr) -> io::Result<()> {
    #[cfg(any(test, feature = "fixture"))]
    if cell == NO_CELL {
        return Ok(());
    }
    let own = std::process::id().to_string();
    if read(Path::new(cell), "cgroup.procs")?
        .lines()
        .any(|p| p == own)
    {
        Ok(())
    } else {
        Err(crate::invalid("not in the export's cgroup"))
    }
}

/// What stands for no cgroup on a process's command line.
pub(super) const NO_CELL: &str = "-";

fn create(dir: &Path) -> io::Result<()> {
    match fs::create_dir(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(named(dir, &e)),
        _ => Ok(()),
    }
}

fn read(dir: &Path, file: &str) -> io::Result<String> {
    let path = dir.join(file);
    fs::read_to_string(&path).map_err(|e| named(&path, &e))
}

fn write(dir: &Path, file: &str, value: &str) -> io::Result<()> {
    let path = dir.join(file);
    fs::write(&path, value).map_err(|e| named(&path, &e))
}

fn named(path: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("cgroup {}: {e}", path.display()))
}

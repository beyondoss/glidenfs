//! One cgroup per export under a directory the launcher delegated (cgroup v2):
//! a memory limit that kills only that export's process, a thread limit, and
//! an equal CPU weight, so a spinning export gets one export's share. The `io`
//! controller makes writeback the cgroup's own, so what an export dirties is
//! written out on its account.
#![allow(clippy::disallowed_methods, reason = "cgroupfs, not an export")]
use std::{
    fs, io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::Instant,
};

/// The controllers an export's limits need.
const CONTROLLERS: [&str; 4] = ["cpu", "io", "memory", "pids"];

/// How long [`Cell::remove`] waits for a process that is ending.
const EMPTIES: std::time::Duration = std::time::Duration::from_millis(200);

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
        self.passed_on()?;
        let own = std::process::id().to_string();
        if read(&self.dir, "cgroup.procs")?.lines().any(|p| p == own) {
            let leaf = self.dir.join("supervisor");
            create(&leaf)?;
            write(&leaf, "cgroup.procs", &own)?;
        }
        let enable = CONTROLLERS.map(|c| format!("+{c}")).join(" ");
        write(&self.dir, "cgroup.subtree_control", &enable)
    }

    /// The directory has only the controllers that the group above passes on.
    /// Enabling one it lacks fails as a missing file, which names nothing.
    fn passed_on(&self) -> io::Result<()> {
        let has = read(&self.dir, "cgroup.controllers")?;
        let missing: Vec<_> = CONTROLLERS
            .into_iter()
            .filter(|c| !has.split_whitespace().any(|h| h == *c))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "cgroup {}: missing controllers: {}: the group above must pass them on (in its cgroup.subtree_control)",
                self.dir.display(),
                missing.join(", "),
            ),
        ))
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

    /// Limit the open helper of the export whose claimed cgroup is `cell`: a
    /// thread a lane, and as many again for those still ending when more are
    /// made. The preparation program made it and put the helper in.
    /// Every file it opens is charged to it for as long as the export holds
    /// that file, so it takes the export's memory: a helper killed for memory
    /// takes its volume down for good.
    pub(super) fn opener(&self, cell: &Path, lanes: usize) -> io::Result<()> {
        let threads = u32::try_from(lanes.saturating_mul(2)).map_err(io::Error::other)?;
        let cell = crate::handover::opener_cell(cell);
        self.make_with(cell, self.memory, threads).map(drop)
    }

    fn make(&self, cell: PathBuf) -> io::Result<Cell> {
        self.make_with(cell, self.memory, self.threads)
    }

    fn make_with(&self, cell: PathBuf, memory: u64, threads: u32) -> io::Result<Cell> {
        create(&cell)?;
        write(&cell, "memory.max", &memory.to_string())?;
        // Kill the whole process, not one thread of it.
        write(&cell, "memory.oom.group", "1")?;
        write(&cell, "pids.max", &threads.to_string())?;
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

    /// The export is gone: so is its cgroup, which holds no process now, and
    /// its open helper's, whose process ends as its lanes close.
    pub(super) fn remove(&self) -> io::Result<()> {
        remove(&self.0)?;
        remove(&crate::handover::opener_cell(&self.0))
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

fn remove(cell: &Path) -> io::Result<()> {
    let end = Instant::now() + EMPTIES;
    loop {
        match fs::remove_dir(cell) {
            Err(e) if e.kind() == io::ErrorKind::ResourceBusy && Instant::now() < end => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(named(cell, &e)),
            _ => return Ok(()),
        }
    }
}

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

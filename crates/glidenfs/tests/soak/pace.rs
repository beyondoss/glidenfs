//! How hard the run may work. A soak finds slow leaks and rare timings by
//! running for long, not by running hot: at `--load small` every program waits
//! between its steps for as long as it takes to keep the whole run's CPU and
//! disk writes under their targets, on whatever machine this is.
use crate::common::now_ms;
use std::{collections::VecDeque, fs, io, os::unix::fs::MetadataExt, path::Path};

/// What a load is: its sizes, and what it may use.
#[derive(Clone, Copy)]
pub(crate) struct Load {
    pub(crate) name: &'static str,
    /// Bytes and names a `files` program keeps, its big file, its small files.
    pub(crate) bytes: usize,
    pub(crate) names: usize,
    pub(crate) big: usize,
    pub(crate) many: usize,
    /// Messages waiting in the queue, and the length of a long one.
    pub(crate) waiting: usize,
    pub(crate) long: u64,
    pub(crate) volume_mib: u64,
    pub(crate) server_mib: u64,
    /// Seconds between faults, between checkpoints, and of a calm stretch in a
    /// long run.
    pub(crate) every: u64,
    pub(crate) checkpoint: u64,
    pub(crate) calm: u64,
    /// Cores used and bytes written to the disk, on average; 0: as they come.
    pub(crate) millicores: u64,
    pub(crate) written_an_hour: u64,
}

pub(crate) const SMALL: Load = Load {
    name: "small",
    bytes: 8 << 20,
    names: 100,
    big: 2 << 20,
    many: 300,
    waiting: 25,
    long: 256 << 10,
    volume_mib: 1024,
    server_mib: 256,
    every: 240,
    checkpoint: 600,
    calm: 900,
    // 15% of two cores, under the 20% a burstable machine gives for nothing.
    millicores: 300,
    written_an_hour: 6 << 30,
};

pub(crate) const FULL: Load = Load {
    name: "full",
    bytes: 40 << 20,
    names: 250,
    big: 12 << 20,
    many: 1200,
    waiting: 60,
    long: 2 << 20,
    volume_mib: 2048,
    server_mib: 512,
    every: 60,
    checkpoint: 180,
    calm: 1200,
    millicores: 0,
    written_an_hour: 0,
};

impl Load {
    pub(crate) fn named(name: &str) -> Option<Self> {
        [SMALL, FULL].into_iter().find(|load| load.name == name)
    }
}

/// CPU time used and bytes written since the run began.
pub(crate) struct Meter {
    /// The cgroup of this run, when it has one of its own.
    cpu: Option<std::path::PathBuf>,
    /// The disk the work folder is on.
    disk: std::path::PathBuf,
    began: (u64, u64),
}

fn number(text: &str, word: usize) -> u64 {
    text.split_whitespace()
        .nth(word)
        .and_then(|w| w.parse().ok())
        .unwrap_or(0)
}

impl Meter {
    pub(crate) fn new(work: &Path) -> io::Result<Self> {
        let cgroup = fs::read_to_string("/proc/self/cgroup")?;
        // `run.sh` starts a scope: what is in it is the run and nothing else.
        let cpu = cgroup
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .filter(|path| path.ends_with(".scope"))
            .map(|path| Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/')))
            .map(|path| path.join("cpu.stat"))
            .filter(|path| fs::metadata(path).is_ok());
        let device = fs::metadata(work)?.dev();
        let disk = format!(
            "/sys/dev/block/{}:{}/stat",
            rustix::fs::major(device),
            rustix::fs::minor(device)
        );
        let mut meter = Self {
            cpu,
            disk: disk.into(),
            began: (0, 0),
        };
        meter.began = meter.read();
        Ok(meter)
    }

    /// `(CPU microseconds, bytes written)`.
    fn read(&self) -> (u64, u64) {
        let cpu = match &self.cpu {
            Some(path) => fs::read_to_string(path)
                .map_or(0, |said| number(said.lines().next().unwrap_or_default(), 1)),
            // The whole machine's: right on one that does nothing else.
            None => fs::read_to_string("/proc/stat").map_or(0, |said| {
                let all = said.lines().next().unwrap_or_default();
                // user nice system irq softirq, in hundredths of a second.
                [1, 2, 3, 6, 7].iter().map(|w| number(all, *w)).sum::<u64>() * 10_000
            }),
        };
        // What this run's cgroup wrote to real disks (7 is a loop device,
        // which writes to one again); else what the whole disk was written,
        // in sectors of 512 bytes, the seventh number.
        let of_run = self.cpu.as_ref().and_then(|cpu| {
            let said = fs::read_to_string(cpu.with_file_name("io.stat")).ok()?;
            let real = said.lines().filter(|l| !l.starts_with("7:"));
            Some(
                real.flat_map(str::split_whitespace)
                    .filter_map(|w| w.strip_prefix("wbytes=")?.parse::<u64>().ok())
                    .sum(),
            )
        });
        let written = of_run.unwrap_or_else(|| {
            fs::read_to_string(&self.disk).map_or(0, |said| number(&said, 6) * 512)
        });
        (cpu, written)
    }

    /// Since the run began.
    pub(crate) fn used(&self) -> (u64, u64) {
        let now = self.read();
        (
            now.0.saturating_sub(self.began.0),
            now.1.saturating_sub(self.began.1),
        )
    }
}

/// The wait between steps, moved until what is used is what may be.
pub(crate) struct Governor {
    pub(crate) wait_ms: u64,
    /// `(ms, CPU us, bytes)`, the last few minutes.
    seen: VecDeque<(u64, u64, u64)>,
    began: u64,
}

/// The longest a program waits between two steps.
const MOST_MS: u64 = 5000;

/// The thousandths of what may be used over `ms` that were used: the more of
/// CPU and bytes written.
fn of_target(load: Load, ms: u64, cpu_us: u64, written: u64) -> u64 {
    // A thousandth of a core for a millisecond is a microsecond.
    let cpu = cpu_us.saturating_mul(1000) / (load.millicores * ms).max(1);
    let bytes = written.saturating_mul(1000) / (load.written_an_hour / 3_600_000 * ms).max(1);
    cpu.max(bytes)
}

impl Governor {
    pub(crate) fn new(load: Load) -> Self {
        Self {
            wait_ms: if load.millicores > 0 { 100 } else { 0 },
            seen: VecDeque::new(),
            began: now_ms(),
        }
    }

    pub(crate) fn step(&mut self, load: Load, used: (u64, u64)) {
        if load.millicores == 0 {
            return;
        }
        let now = now_ms();
        self.seen.push_back((now, used.0, used.1));
        while self.seen.len() > 12 {
            self.seen.pop_front();
        }
        let Some(&(then, cpu, written)) = self.seen.front() else {
            return;
        };
        let lately = of_target(load, now - then, used.0 - cpu, used.1 - written);
        // What bursts took, checkpoints and a full volume, is paid back.
        let overall = of_target(load, now - self.began, used.0, used.1);
        let by = if overall > 1000 {
            lately.max(1200)
        } else {
            lately
        };
        self.wait_ms = (self.wait_ms.max(4) * by.clamp(700, 1400) / 1000).clamp(1, MOST_MS);
    }
}

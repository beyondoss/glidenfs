//! A soak: the real server on ext4 and four mounts of the real client, each a
//! process, with programs working over all of them for hours while faults come
//! on a seeded schedule, every answer judged as it is given. See
//! `verify/soak/README.md`; `verify/soak/run.sh` builds and starts it. Not run
//! by `cargo test`. Needs root.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]

mod check;
mod common;
mod files;
mod helper;
mod locks;
#[allow(dead_code, reason = "shared with the client tests")]
#[path = "../../../client/tests/manager/mod.rs"]
mod manager;
mod outside;
mod pace;
#[path = "../wirefx/port.rs"]
mod port;
mod report;
mod rig;
mod shared;
mod state;

use crate::common::{
    BUSY, DIES, MOUNTS, Program, Rng, Run, Trouble, at, borrows, check as holds, close, fail,
    now_ms, put, sleep_ms,
};
use crate::pace::Load;
use crate::report::{Json, map, text};
use rustix::process::{Pid, Signal, kill_process_group};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
};

const KIND: &str = "GNFS_SOAK_KIND";
const INDEX: &str = "GNFS_SOAK_INDEX";
const SEED: &str = "GNFS_SOAK_SEED";
const LOAD: &str = "GNFS_SOAK_LOAD";
/// Looks made again because Linux said ESTALE: `verify/soak/repro.py`.
const STALE: &str = "count files ~estale_retried";

/// Every program of a run: its kind, its number among its kind, and the mount
/// it keeps to, if it does.
const PROGRAMS: [(&str, u32, usize); 16] = [
    ("files", 0, 0),
    ("files", 1, 1),
    ("files", 2, 2),
    ("files", 3, 3),
    ("shared", 0, 0),
    ("shared", 1, 1),
    ("shared", 2, 2),
    ("locks", 0, 0),
    ("locks", 1, 1),
    ("locks", 2, 2),
    ("sqlite", 0, 0),
    ("sqlite", 1, 1),
    ("sqlite", 2, 2),
    ("tree", 0, 1),
    // Alone on their mounts, in folders of their own: see `common::BUSY`.
    ("tree", 1, 4),
    ("files", 4, 5),
];

const FAULTS: [&str; 8] = [
    "client-kill",
    "server-kill",
    "upgrade",
    "cut",
    "slow",
    "idle",
    "full",
    "remount",
];

/// The least a lending run does in lent folders for each hour, about a
/// fifteenth of what was measured at `--load small`: grants taken, and changes
/// answered from one. Under [`LONG_ENOUGH`] seconds any at all will do.
const GRANTS_AN_HOUR: u64 = 10;
const LENT_CHANGES_AN_HOUR: u64 = 300;
const LONG_ENOUGH: u64 = 900;

/// What a lending run did too little of in lent folders.
fn little_lent(all: &state::State) -> Vec<String> {
    let seconds = all.get("seconds");
    let floor = |an_hour: u64| {
        if seconds < LONG_ENOUGH {
            1
        } else {
            seconds.saturating_mul(an_hour) / 3600
        }
    };
    let mut little = Vec::new();
    for (what, an_hour) in [
        ("lent taken", GRANTS_AN_HOUR),
        (
            "lent changes answered from a lent folder",
            LENT_CHANGES_AN_HOUR,
        ),
    ] {
        let (n, floor) = (all.get(what), floor(an_hour));
        if n < floor {
            little.push(format!("{what}: {n}, under {floor}"));
        }
    }
    // The mounts with a program alone on them, in a run long enough to say.
    // What mounts 0 and 1 are lent is up to the other programs.
    for m in (BUSY..MOUNTS).filter(|_| seconds >= LONG_ENOUGH) {
        if borrows(m) && all.get(&format!("applied {m}")) == 0 {
            little.push(format!("work in a lent folder on mount {m}"));
        }
    }
    little
}

struct Options {
    /// Run time wanted over all parts; 0: until stopped.
    seconds: u64,
    lends: bool,
    load: Load,
    faults: Vec<&'static str>,
    every: u64,
    checkpoint: u64,
    calm: u64,
    deadline: u64,
    volume_mib: u64,
    work: PathBuf,
    server: PathBuf,
    state: state::State,
}

/// A fault of the schedule that is not made: see [`Harness::scheduled`].
const SPARED: &str = "spared";

const USAGE: &str = "soak --for 8h|forever [--seed N] [--load small|full] [--lend on|off] \
[--faults all|none|a,b] [--every 4m] [--checkpoint 10m] [--calm 15m] [--deadline 4m] \
[--estale retry|stop] [--volume-mib N] [--work DIR] [--state DIR] [--server GLIDENFS]; or soak --resume DIR [--work DIR]";

const FLAGS: [&str; 15] = [
    "--for",
    "--seed",
    "--load",
    "--lend",
    "--faults",
    "--every",
    "--checkpoint",
    "--calm",
    "--deadline",
    "--volume-mib",
    "--work",
    "--state",
    "--server",
    "--resume",
    "--estale",
];

fn duration(text: &str) -> io::Result<u64> {
    let (number, scale) = match text.char_indices().last() {
        Some((at, 's')) => (text.get(..at), 1),
        Some((at, 'm')) => (text.get(..at), 60),
        Some((at, 'h')) => (text.get(..at), 3600),
        _ => (Some(text), 1),
    };
    let n: u64 = number
        .and_then(|n| n.parse().ok())
        .ok_or_else(|| fail(format!("not a duration: {text}")))?;
    Ok(n * scale)
}

/// The state of a run that has not begun: what it is, for every part of it.
fn begun(given: &BTreeMap<String, String>, work: &std::path::Path) -> io::Result<state::State> {
    let text = |flag: &str| given.get(flag).map(String::as_str);
    let seed = match text("--seed") {
        Some(seed) => seed.parse().map_err(io::Error::other)?,
        None => now_ms() ^ u64::from(std::process::id()),
    };
    let folder = text("--state").map_or_else(
        || work.join(format!("state-{seed}-{}", std::process::id())),
        PathBuf::from,
    );
    fs::create_dir_all(&folder)?;
    let mut state = state::State {
        folder,
        totals: BTreeMap::new(),
    };
    let faults = text("--faults").unwrap_or("all");
    holds(
        matches!(faults, "all" | "none") || faults.split(',').all(|f| FAULTS.contains(&f)),
        || format!("no such fault in {faults}: {FAULTS:?}"),
    )?;
    let mut mask = 0;
    for (bit, fault) in FAULTS.iter().enumerate() {
        if faults == "all" || faults.split(',').any(|f| f == *fault) {
            mask |= 1 << bit;
        }
    }
    let load = text("--load").unwrap_or("small");
    holds(Load::named(load).is_some(), || USAGE.into())?;
    let wanted = match text("--for") {
        Some("forever") => 0,
        Some(wanted) => duration(wanted)?,
        None => return Err(fail(USAGE)),
    };
    state.set("seed", seed);
    state.set("wanted", wanted);
    state.set("lend", u64::from(text("--lend") != Some("off")));
    state.set("full", u64::from(load == "full"));
    state.set("faults", mask);
    state.set("estale_stop", u64::from(text("--estale") == Some("stop")));
    Ok(state)
}

fn options() -> io::Result<Options> {
    let mut args = std::env::args().skip(1);
    let mut given = BTreeMap::new();
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| fail(USAGE))?;
        holds(FLAGS.contains(&flag.as_str()), || USAGE.into())?;
        given.insert(flag, value);
    }
    let text = |flag: &str| given.get(flag).map(String::as_str);
    let time = |flag: &str, default: u64| text(flag).map_or(Ok(default), duration);
    let work = PathBuf::from(text("--work").unwrap_or("/var/tmp/gnfs-soak"));
    let mut state = match text("--resume") {
        // What the run is was said when it began.
        Some(folder) => state::State::load(std::path::Path::new(folder))?,
        None => begun(&given, &work)?,
    };
    state.add("parts", 1);
    let load = if state.get("full") == 1 {
        pace::FULL
    } else {
        pace::SMALL
    };
    let seconds = state.get("wanted");
    // Long runs leave the processes alone now and then, so that growth shows.
    let calm = if seconds == 0 || seconds >= 3600 {
        load.calm
    } else {
        0
    };
    let faults = state.get("faults");
    Ok(Options {
        seconds,
        lends: state.get("lend") == 1,
        load,
        faults: FAULTS
            .into_iter()
            .enumerate()
            .filter(|(bit, _)| faults & (1 << bit) != 0)
            .map(|(_, f)| f)
            .collect(),
        every: time("--every", load.every)?,
        checkpoint: time("--checkpoint", load.checkpoint)?,
        calm: time("--calm", calm)?,
        deadline: time("--deadline", 240)?,
        volume_mib: text("--volume-mib")
            .map_or(Ok(load.volume_mib), str::parse)
            .map_err(io::Error::other)?,
        server: text("--server")
            .map_or_else(|| env!("CARGO_BIN_EXE_glidenfs").into(), PathBuf::from),
        work,
        state,
    })
}

/// Refuse a machine where a FUSE write is out and stays out: before Linux 6.16
/// every lock of every GlideNFS mount would wait for it, and the run would hang
/// for a fault that is not its own.
fn no_write_out() -> io::Result<()> {
    let began = now_ms();
    loop {
        fs::read("/proc/sys/vm/stat_refresh")?;
        let info = fs::read_to_string("/proc/meminfo")?;
        let out: u64 = info
            .lines()
            .find_map(|l| l.strip_prefix("WritebackTmp:")?.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| fail("no WritebackTmp in /proc/meminfo"))?;
        if out == 0 {
            return Ok(());
        }
        if now_ms() > began + 10_000 {
            return Err(fail(format!(
                "NOT STARTED: {out} kB of FUSE writes have been out on this machine for 10 s, and \
                 nothing of this run is mounted: every GlideNFS lock would wait for them. A dead \
                 mount? Look in /sys/fs/fuse/connections/*/waiting and write to its `abort`."
            )));
        }
        sleep_ms(100);
    }
}

/// The longest the harness may be in one call of its own without looking
/// around: past it a start, a stop or an upgrade has hung.
const STUCK_MS: u64 = 600_000;

/// A thread that ends a run whose harness is stuck; `run.sh` cleans up.
fn watched(run: PathBuf, state: PathBuf) -> Arc<AtomicU64> {
    let beat = Arc::new(AtomicU64::new(now_ms()));
    let seen = beat.clone();
    thread::spawn(move || {
        loop {
            sleep_ms(5000);
            if now_ms() > seen.load(Ordering::Acquire) + STUCK_MS {
                let what = "SOAK FAILED: HANG: the harness itself has been in one call for 600 s\n";
                println!("{what}");
                let _ = fs::write(run.join("failure.txt"), what);
                let failure = map([
                    ("what", text(what)),
                    ("evidence", text(run.display().to_string())),
                ]);
                let _ = report::status(&state, [("verdict", text("FAILED")), ("failure", failure)]);
                std::process::exit(1);
            }
        }
    });
    beat
}

struct Running {
    id: u32,
    kind: &'static str,
    child: Child,
}

struct Harness {
    run: Run,
    o: Options,
    said: rig::Said,
    server: rig::Server,
    /// Whether the server is being stopped or changed right now.
    changing_server: bool,
    relays: Vec<rig::Relay>,
    clients: Vec<rig::Client>,
    programs: Vec<Running>,
    events: common::Log,
    samples: common::Log,
    meter: pace::Meter,
    governor: pace::Governor,
    governed: u64,
    growth: check::Growth,
    ledger: check::Ledger,
    faults: BTreeMap<&'static str, u64>,
    /// Faults during which a mount had changes of a lent folder unsent.
    unsent: BTreeMap<&'static str, u64>,
    /// Kills made while a SQLite writer had a hot journal.
    mid_commit: BTreeMap<&'static str, u64>,
    /// Whether to look for that now, and whether it was seen.
    watching: bool,
    struck: bool,
    checkpoints: u64,
    began: u64,
    stated: u64,
    sampled: u64,
    remount: bool,
    stopping: bool,
    /// The last fault: what it was, when, and how long after it was lifted
    /// everything worked again.
    last_fault: Option<(String, u64, Option<u64>)>,
    /// When the fault under way was lifted.
    healed: u64,
    /// The most names a checkpoint has found in the tree.
    most_names: u64,
    /// When the harness last looked, for the thread that watches the harness.
    beat: Arc<AtomicU64>,
    /// Set by SIGINT, SIGTERM or SIGHUP: the run ends and cleans up.
    interrupted: Arc<AtomicBool>,
}

impl Harness {
    fn new(o: Options, run: Run) -> io::Result<Self> {
        for folder in ["ctl", "logs"] {
            fs::create_dir_all(run.0.join(folder))?;
        }
        rig::make_volume(&run, o.volume_mib)?;
        for folder in [
            "shared",
            "shared/q",
            "shared/locks",
            "shared/db",
            "probe",
            "hog",
        ] {
            fs::create_dir(run.served().join(folder))?;
        }
        for (name, range) in locks::counters() {
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(run.served().join("shared/locks").join(&name))?;
            file.set_len(u64::from(locks::RANGES) * 16)?;
            fs::write(run.ctl(&format!("w.{name}.{range}")), 0_u64.to_le_bytes())?;
        }
        let said = rig::Said::default();
        let server = rig::Server::new(&o.server, &run, o.lends, o.load.server_mib, &said)?;
        let relays = (0..MOUNTS)
            .map(|_| rig::Relay::new(server.port))
            .collect::<io::Result<Vec<_>>>()?;
        let beat = watched(run.0.clone(), o.state.folder.clone());
        let interrupted = Arc::new(AtomicBool::new(false));
        for signal in [
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
            signal_hook::consts::SIGHUP,
        ] {
            signal_hook::flag::register(signal, interrupted.clone())?;
        }
        let clients = relays
            .iter()
            .enumerate()
            .map(|(m, relay)| rig::Client::mounted(&run, m, relay.address, o.lends, &said))
            .collect::<io::Result<Vec<_>>>()?;
        // In the state folder, to be copied off with it.
        let events = common::Log::new(o.state.folder.join("harness.log"), 1 << 20)?;
        let samples = common::Log::new(o.state.folder.join("samples.log"), 1 << 20)?;
        let meter = pace::Meter::new(&run.0)?;
        put(&run.ctl("pace"), b"0")?;
        if o.state.get("estale_stop") == 1 {
            put(&run.ctl("estale-stop"), b"stop")?;
        }
        Ok(Self {
            events,
            samples,
            meter,
            governor: pace::Governor::new(o.load),
            governed: 0,
            run,
            said,
            server,
            changing_server: false,
            relays,
            clients,
            programs: Vec::new(),
            growth: check::Growth::default(),
            ledger: check::Ledger::default(),
            faults: o.faults.iter().map(|f| (*f, 0)).collect(),
            unsent: BTreeMap::new(),
            mid_commit: BTreeMap::new(),
            watching: false,
            struck: false,
            checkpoints: 0,
            began: now_ms(),
            stated: now_ms(),
            sampled: 0,
            remount: false,
            stopping: false,
            last_fault: None,
            healed: 0,
            most_names: 0,
            interrupted,
            beat,
            o,
        })
    }

    fn say(&mut self, what: &str) -> io::Result<()> {
        let seconds = (now_ms() - self.began) / 1000;
        println!("[{seconds:>6}s] {what}");
        self.events.line(what)
    }

    fn start_programs(&mut self) -> io::Result<()> {
        for (i, (kind, index, _)) in PROGRAMS.iter().enumerate() {
            let id = u32::try_from(i).map_err(io::Error::other)?;
            let errors = File::create(self.run.log(&format!("p{id}.stderr")))?;
            let child = Command::new(std::env::current_exe()?)
                .env(rig::ROLE, "program")
                .env(rig::RUN, &self.run.0)
                .env(rig::MOUNT, id.to_string())
                .env(KIND, kind)
                .env(INDEX, index.to_string())
                // Another part makes other choices.
                .env(SEED, self.part_seed().to_string())
                .env(LOAD, self.o.load.name)
                .stdin(Stdio::null())
                .stderr(errors)
                // What it starts, git and python, goes with it.
                .process_group(0)
                .spawn()?;
            self.programs.push(Running { id, kind, child });
        }
        Ok(())
    }

    fn part_seed(&self) -> u64 {
        let earlier = self.o.state.get("parts").saturating_sub(1);
        self.o
            .state
            .get("seed")
            .wrapping_add(earlier.wrapping_mul(0x9e37_79b9))
    }

    /// The totals of every part so far, this one included.
    fn totals(&self) -> io::Result<state::State> {
        let mut all = self.o.state.clone();
        all.add("seconds", (now_ms() - self.began) / 1000);
        let (cpu, written) = self.meter.used();
        all.add("cpu_us", cpu);
        all.add("written", written);
        all.add("checkpoints", self.checkpoints);
        for (kind, n) in &self.faults {
            all.add(format!("fault {kind}"), *n);
        }
        for ((program, kind), n) in self.counts()? {
            all.add(format!("count {program} {kind}"), n);
        }
        for (m, n) in self.applied()?.iter().enumerate() {
            all.add(format!("applied {m}"), *n);
        }
        for (name, n) in self
            .said
            .lent
            .lock()
            .map_or_else(|_| BTreeMap::new(), |l| l.clone())
        {
            all.add(name, n);
        }
        all.add("lent changes answered from a lent folder", self.logged()?);
        for kind in ["client-kill", "server-kill"] {
            let n = self.mid_commit.get(kind).copied().unwrap_or(0);
            all.add(format!("mid-commit {kind}"), n);
        }
        if self.o.lends {
            for kind in self.faults.keys() {
                let n = self.unsent.get(kind).copied().unwrap_or(0);
                all.add(format!("lent {kind} with changes unsent"), n);
            }
        }
        Ok(all)
    }

    /// What this part has used: cores on average, and bytes written an hour.
    fn usage(&self) -> String {
        let (cpu, written) = self.meter.used();
        let seconds = ((now_ms() - self.began) / 1000).max(1);
        let cores = thread::available_parallelism().map_or(1, std::num::NonZero::get);
        let cores = u64::try_from(cores).unwrap_or(1);
        let milli = cpu / 1000 / seconds;
        format!(
            "cpu {}.{:03} cores on average ({}% of {cores}), {} MB written an hour",
            milli / 1000,
            milli % 1000,
            milli / 10 / cores,
            written / seconds * 3600 / 1_000_000
        )
    }

    fn applied(&self) -> io::Result<[u64; MOUNTS]> {
        let mut applied = [0_u64; MOUNTS];
        for entry in fs::read_dir(self.run.ctl(""))? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(m) = name
                .strip_prefix("applied.")
                .and_then(|n| n.split('.').next()?.parse::<usize>().ok())
            else {
                continue;
            };
            if let Some(total) = applied.get_mut(m) {
                *total += fs::read_to_string(entry.path())
                    .unwrap_or_default()
                    .parse()
                    .unwrap_or(0);
            }
        }
        Ok(applied)
    }

    /// Everything that must hold at every moment.
    /// Changes every client has logged in a lent folder, in this part.
    fn logged(&self) -> io::Result<u64> {
        let mut all = 0;
        for entry in fs::read_dir(self.run.ctl(""))? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with("lent.") {
                let said = fs::read_to_string(entry.path()).unwrap_or_default();
                all += said
                    .split(' ')
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0);
            }
        }
        Ok(all)
    }

    /// Whether a mount, `one` or any, has changes of a lent folder the server
    /// has not answered for, as it last said.
    fn unsent(&self, one: Option<usize>) -> bool {
        self.clients
            .iter()
            .filter(|c| one.is_none_or(|m| c.m == m))
            .filter_map(|c| Some((c.m, c.pid()?)))
            .any(|(m, pid)| {
                fs::read_to_string(self.run.ctl(&format!("lent.{m}.{pid}")))
                    .is_ok_and(|said| said.ends_with(" 1"))
            })
    }

    fn tick(&mut self) -> io::Result<()> {
        self.beat.store(now_ms(), Ordering::Release);
        if self.watching && !self.struck {
            self.struck = self.unsent(None);
        }
        if now_ms() >= self.governed + 10_000 {
            self.governed = now_ms();
            self.governor.step(self.o.load, self.meter.used());
            let wait = self.governor.wait_ms.to_string();
            put(&self.run.ctl("pace"), wait.as_bytes())?;
        }
        let alarms = self.said.alarms.lock().map_or_else(
            |_| Vec::new(),
            |all| all.iter().take(3).cloned().collect::<Vec<_>>(),
        );
        holds(alarms.is_empty(), || format!("ALARM: {alarms:?}"))?;
        for running in &mut self.programs {
            if let Some(status) = running.child.try_wait()? {
                let errors = fs::read_to_string(self.run.log(&format!("p{}.stderr", running.id)))?;
                holds(self.stopping && status.success(), || {
                    format!(
                        "program {} ({}) ended, {status}: {}",
                        running.id,
                        running.kind,
                        errors.trim()
                    )
                })?;
                continue;
            }
            let said = fs::read_to_string(self.run.ctl(&format!("status.{}", running.id)))
                .unwrap_or_default();
            let mut words = said.trim_end().splitn(2, ' ');
            let since: u64 = words.next().and_then(|w| w.parse().ok()).unwrap_or(0);
            let what = words.next().unwrap_or_default();
            holds(
                since == 0 || now_ms() < since + self.o.deadline * 1000,
                || {
                    format!(
                        "HANG: program {} ({}) has been {} s in {what:?}",
                        running.id,
                        running.kind,
                        (now_ms() - since) / 1000
                    )
                },
            )?;
        }
        holds(self.changing_server || !self.server.ended()?, || {
            "the server ended on its own".into()
        })?;
        for client in &self.clients {
            holds(!client.ended(), || {
                format!("the client of mount {} ended on its own", client.m)
            })?;
        }
        if now_ms() >= self.sampled + 30_000 {
            self.sampled = now_ms();
            self.sample()?;
        }
        if now_ms() >= self.stated + 60_000 {
            self.stated = now_ms();
            let all = self.totals()?;
            all.save()?;
            let ops: u64 = self.counts()?.values().sum();
            let faults: u64 = self.faults.values().sum();
            let (anon, fds, _) = check::process(self.server.pid).unwrap_or_default();
            let line = format!(
                "status: {ops} operations, {faults} faults, {} checkpoints, {} ESTALE retried; {}, wait {} ms; server {} MiB anon {fds} fds; {} s run in {} parts, seed {}",
                self.checkpoints,
                all.get(STALE),
                self.usage(),
                self.governor.wait_ms,
                anon >> 10,
                all.get("seconds"),
                all.get("parts"),
                all.get("seed")
            );
            self.say(&line)?;
            self.report("running, nothing wrong so far", None)?;
        }
        Ok(())
    }

    /// Planned kinds of operation and fault that have not happened yet.
    fn never(&self, all: &state::State) -> Vec<String> {
        let mut never = Vec::new();
        for (name, n) in &all.totals {
            let Some((program, kind)) = name.strip_prefix("count ").and_then(|n| n.split_once(' '))
            else {
                continue;
            };
            // Held across idle only if there was an idle stretch.
            let planned = !kind.starts_with('~')
                && kind != "errors_a_fault_allows"
                && (kind != "held_across_idle" || self.o.faults.contains(&"idle"));
            if *n == 0 && planned {
                never.push(format!("{program} {kind}"));
            }
        }
        for kind in &self.o.faults {
            if all.get(&format!("fault {kind}")) == 0 {
                never.push(format!("fault {kind}"));
            }
        }
        if self.o.lends {
            never.extend(little_lent(all));
            never.extend(Self::killed_with_all_sent(all));
        }
        never
    }

    /// The kinds of kill that met a mount with changes of a lent folder
    /// unsent less than half the times they were made. Not one a cycle: the
    /// server does not always lend the folder a kill asks for.
    fn killed_with_all_sent(all: &state::State) -> Vec<String> {
        let mut little = Vec::new();
        for kind in ["client-kill", "server-kill"] {
            let made = all.get(&format!("fault {kind}"));
            let floor = (made / 2).max(made.min(1));
            let n = all.get(&format!("lent {kind} with changes unsent"));
            if n < floor {
                little.push(format!(
                    "{kind} with changes unsent: {n} of {made}, under {floor}"
                ));
            }
        }
        little
    }

    /// Write `status.json`.
    fn report(&self, verdict: &str, failure: Option<&str>) -> io::Result<()> {
        let all = self.totals()?;
        let seconds = all.get("seconds");
        let part = ((now_ms() - self.began) / 1000).max(1);
        let (cpu, written) = self.meter.used();
        let by = |prefix: &str| {
            all.totals
                .iter()
                .filter_map(|(name, n)| {
                    let kind = name.strip_prefix(prefix)?.replace('~', "");
                    Some((kind, Json::Number(*n)))
                })
                .collect::<Vec<_>>()
        };
        let operations: u64 = all
            .totals
            .iter()
            .filter(|(name, _)| name.starts_with("count "))
            .map(|(_, n)| n)
            .sum();
        let processes = self.processes().into_iter().map(|(of, pid)| {
            let now = check::process(pid).ok();
            let series = format!("{of} pid {pid}");
            let number = |n: Option<u64>| n.map_or(Json::Null, Json::Number);
            let warm = |metric| number(self.growth.warm(metric, &series));
            map([
                ("of", text(of)),
                ("anon_mb", number(now.map(|n| n.0 >> 10))),
                (
                    "anon_mb_warm",
                    number(self.growth.warm("anon_kb", &series).map(|kb| kb >> 10)),
                ),
                ("fds", number(now.map(|n| n.1))),
                ("fds_warm", warm("fds")),
                ("threads", number(now.map(|n| n.2))),
                ("threads_warm", warm("threads")),
            ])
        });
        let disk: u64 = ["volume.img", "logs", "ctl"]
            .iter()
            .map(|name| report::disk(&self.run.0.join(name)))
            .sum::<u64>()
            + report::disk(&self.o.state.folder);
        let (last, at, took) = match &self.last_fault {
            Some((what, at, took)) => (
                text(what.clone()),
                Json::Number(*at),
                took.map_or(Json::Null, Json::Thousandths),
            ),
            None => (Json::Null, Json::Null, Json::Null),
        };
        let left = match self.o.seconds {
            0 => Json::Null,
            wanted => Json::Thousandths(wanted.saturating_sub(seconds) * 1000 / 3600),
        };
        report::status(
            &self.o.state.folder,
            [
                ("verdict", text(verdict)),
                (
                    "failure",
                    failure.map_or(Json::Null, |what| {
                        map([
                            ("what", text(what)),
                            ("evidence", text(self.run.0.display().to_string())),
                        ])
                    }),
                ),
                ("hours_done", Json::Thousandths(seconds * 1000 / 3600)),
                ("hours_left", left),
                ("parts", Json::Number(all.get("parts"))),
                ("seed", Json::Number(all.get("seed"))),
                ("load", text(self.o.load.name)),
                ("lending", text(if self.o.lends { "on" } else { "off" })),
                ("checkpoints", Json::Number(all.get("checkpoints"))),
                ("operations", Json::Number(operations)),
                ("operations_by_kind", Json::Map(by("count "))),
                ("faults", Json::Map(by("fault "))),
                ("lent", Json::Map(by("lent "))),
                (
                    "not_seen_yet",
                    Json::List(self.never(&all).into_iter().map(text).collect()),
                ),
                ("last_fault", last),
                ("last_fault_at", at),
                ("last_fault_recovery_s", took),
                ("processes", Json::List(processes.collect())),
                ("cpu_cores_average", Json::Thousandths(cpu / 1000 / part)),
                ("disk_used_mb", Json::Number(disk / 1_000_000)),
                ("written_mb", Json::Number(all.get("written") / 1_000_000)),
                (
                    "written_mb_an_hour",
                    Json::Number(written / part * 3600 / 1_000_000),
                ),
            ],
        )
    }

    /// The processes whose growth is judged: what they are and their pids.
    fn processes(&self) -> Vec<(String, u32)> {
        let mut all = vec![("server".to_owned(), self.server.pid)];
        for client in &self.clients {
            if let Some(pid) = client.pid() {
                all.push((format!("client{}", client.m), pid));
            }
        }
        all
    }

    fn sample(&mut self) -> io::Result<()> {
        let seconds = (now_ms() - self.began) / 1000;
        let part = self.o.state.get("parts");
        for (of, pid) in self.processes() {
            // It may be between two processes.
            if let Ok((anon, fds, threads)) = check::process(pid) {
                self.samples.line(&format!(
                    "part {part} second {seconds} {of} pid {pid} anon_kb {anon} fds {fds} threads {threads}"
                ))?;
            }
        }
        Ok(())
    }

    fn wait(&mut self, ms: u64) -> io::Result<()> {
        let until = now_ms() + ms;
        loop {
            self.tick()?;
            let left = until.saturating_sub(now_ms());
            if left == 0 {
                return Ok(());
            }
            sleep_ms(left.min(200));
        }
    }

    /// Wait until `done`, at most `seconds`.
    fn until(
        &mut self,
        what: &str,
        seconds: u64,
        mut done: impl FnMut(&mut Self) -> bool,
    ) -> io::Result<()> {
        let began = now_ms();
        while !done(self) {
            holds(now_ms() < began + seconds * 1000, || {
                format!("HANG: {what} not done in {seconds} s")
            })?;
            self.wait(100)?;
        }
        Ok(())
    }

    /// Run `work`, which hangs if a mount does.
    fn bounded<T: Send + 'static>(
        &mut self,
        what: &str,
        seconds: u64,
        work: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let work = thread::spawn(work);
        self.until(what, seconds, |_| work.is_finished())?;
        work.join()
            .map_err(|_| fail(format!("{what} panicked")))?
            .map_err(|e| fail(format!("{what}: {e}")))
    }

    fn counts(&self) -> io::Result<BTreeMap<(String, String), u64>> {
        let mut all = BTreeMap::new();
        for running in &self.programs {
            let path = self.run.ctl(&format!("counts.{}", running.id));
            let Ok(said) = fs::read_to_string(path) else {
                continue;
            };
            for line in said.lines() {
                if let Some((kind, n)) = line.split_once(' ') {
                    let n: u64 = n.parse().map_err(io::Error::other)?;
                    *all.entry((running.kind.to_owned(), kind.to_owned()))
                        .or_insert(0) += n;
                }
            }
        }
        Ok(all)
    }

    fn all_said(&self, name: &str, said: &str) -> bool {
        self.programs.iter().all(|p| {
            fs::read_to_string(self.run.ctl(&format!("{name}.{}", p.id))).is_ok_and(|s| s == said)
        })
    }

    /// Changes through every mount: with them each has learned of what
    /// happened. After a death they are made again while they say so.
    fn probe(&mut self, after_a_death: bool) -> io::Result<()> {
        let run = self.run.clone();
        self.bounded("a probe of every mount", 240, move || {
            for m in 0..MOUNTS {
                let folder = run.mount(m).join("probe");
                let (a, b) = (folder.join(format!("a{m}")), folder.join(format!("b{m}")));
                let began = now_ms();
                loop {
                    let done = (|| {
                        let mut file = OpenOptions::new().append(true).create(true).open(&a)?;
                        file.write_all(b"probe")?;
                        close(file)?;
                        fs::rename(&a, &b)?;
                        fs::remove_file(&b)
                    })();
                    match done {
                        Ok(()) => break,
                        // EIO, or what a half-done round left.
                        Err(e)
                            if after_a_death
                                && now_ms() < began + 200_000
                                && matches!(e.raw_os_error(), Some(5 | 2)) =>
                        {
                            sleep_ms(200);
                        }
                        Err(e) => return Err(at(&folder)(e)),
                    }
                }
            }
            Ok(())
        })
    }

    fn idle(&mut self, rng: &mut Rng) -> io::Result<()> {
        let n = now_ms().to_string();
        put(&self.run.ctl("idle"), n.as_bytes())?;
        self.until("every program to go idle", 420, |h| {
            h.all_said("idling", &n)
        })?;
        // Longer than the 90 s lease.
        let ms = 100_000 + rng.below(30_000);
        self.say(&format!("idle for {} s", ms / 1000))?;
        self.wait(ms)?;
        fs::remove_file(self.run.ctl("idle"))?;
        self.healed = now_ms();
        self.until("every program to go on", 420, |h| {
            h.programs
                .iter()
                .all(|p| fs::metadata(h.run.ctl(&format!("idling.{}", p.id))).is_err())
        })
    }

    /// Fill the volume through a mount, hold it full, and empty it.
    fn full(&mut self) -> io::Result<()> {
        let hog = self.run.mount(2).join("hog/hog");
        self.run.windows().open(Trouble::Full)?;
        let path = hog.clone();
        let filled = self.bounded("filling the volume", 600, move || {
            let chunk = vec![0x55_u8; 4 << 20];
            let mut written = 0_u64;
            let mut file = File::create(&path)?;
            loop {
                match file.write_all(&chunk).and_then(|()| file.sync_data()) {
                    Ok(()) => written += 4,
                    Err(e) if matches!(e.raw_os_error(), Some(28 | 122)) => return Ok(written),
                    Err(e) => return Err(e),
                }
            }
        })?;
        self.say(&format!("volume full after {filled} MiB more"))?;
        self.wait(20_000)?;
        self.bounded("emptying the volume", 240, move || {
            let began = now_ms();
            loop {
                match fs::remove_file(&hog) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                    Err(e) if now_ms() > began + 200_000 => return Err(e),
                    Err(_) => sleep_ms(500),
                    Ok(()) => return Ok(()),
                }
            }
        })?;
        // Nothing is lent for 30 s after the last request that lacked room.
        self.wait(35_000)?;
        self.run.windows().close(Trouble::Full)?;
        self.healed = now_ms();
        self.probe(false)
    }

    /// One fault, noted with how long everything took to work again.
    fn fault(&mut self, kind: &'static str, rng: &mut Rng) -> io::Result<()> {
        self.last_fault = Some((kind.to_owned(), report::unix_seconds(), None));
        self.healed = 0;
        // A kill looks for itself, at the mount it was made to meet.
        self.watching = !matches!(kind, "client-kill" | "server-kill");
        self.struck = self.watching && self.unsent(None);
        self.inject(kind, rng)?;
        self.watching = false;
        if std::mem::take(&mut self.struck) {
            *self.unsent.entry(kind).or_default() += 1;
        }
        // A remount is timed by the checkpoint it is made in.
        let took = now_ms().saturating_sub(self.healed);
        if let Some(last) = &mut self.last_fault {
            last.2 = (self.healed > 0).then_some(took);
        }
        Ok(())
    }

    fn inject(&mut self, kind: &'static str, rng: &mut Rng) -> io::Result<()> {
        match kind {
            "client-kill" => {
                // A lending run kills a mount that can have changes unsent.
                let lends = self.o.lends;
                let of: Vec<usize> = DIES.into_iter().filter(|m| !lends || borrows(*m)).collect();
                let m = *rng.pick(&of).ok_or_else(|| fail("no mount to kill"))?;
                self.say(&format!("fault: SIGKILL the client of mount {m}"))?;
                let windows = self.run.windows();
                windows.open(Trouble::ClientDeath(m))?;
                let struck = self.strike(m, rng)?;
                // Mid-commit, if its mount has a writer and it can commit.
                if struck.is_none() {
                    self.meet_commit(kind, Some(m))?;
                }
                self.struck = self.unsent(Some(m));
                if let Some(client) = self.clients.get(m) {
                    client.kill()?;
                }
                self.pass(m);
                self.healed = now_ms();
                self.probe(true)?;
                if let Some(made) = struck {
                    self.arrived(&made)?;
                }
                self.wait(1000)?;
                windows.close(Trouble::ClientDeath(m))?;
            }
            "server-kill" => {
                let down = 100 + rng.below(8000);
                // One that is lent much: alone on it, or killed and back.
                let m = *rng.pick(&[1, 4, 5]).ok_or_else(|| fail("no mount"))?;
                self.say(&format!("fault: SIGKILL the server, down {down} ms"))?;
                let windows = self.run.windows();
                windows.open(Trouble::ServerDeath)?;
                let struck = self.strike(m, rng)?;
                self.meet_commit(kind, None)?;
                self.struck = self.unsent(Some(m));
                self.changing_server = true;
                self.server.kill()?;
                self.pass(m);
                self.wait(down)?;
                self.healed = now_ms();
                self.server.start()?;
                self.changing_server = false;
                self.probe(true)?;
                if let Some(made) = struck {
                    self.arrived(&made)?;
                }
                self.wait(1000)?;
                windows.close(Trouble::ServerDeath)?;
            }
            "upgrade" => {
                self.say("fault: upgrade the server")?;
                self.changing_server = true;
                self.healed = now_ms();
                self.server.upgrade()?;
                self.changing_server = false;
                self.probe(false)?;
            }
            "cut" => {
                let mode = if rng.one_in(2) { rig::CUT } else { rig::STALL };
                // Under half the lease: nothing may be lost.
                let most = if rng.one_in(3) { 30_000 } else { 6000 };
                let ms = 500 + rng.below(most);
                let one = rng.index(MOUNTS + 1);
                self.say(&format!(
                    "fault: {} mount {} for {ms} ms",
                    if mode == rig::CUT { "cut" } else { "stall" },
                    if one < MOUNTS {
                        one.to_string()
                    } else {
                        "every".into()
                    }
                ))?;
                self.relay(one, mode, ms)?;
            }
            "slow" => {
                let each = 3 + rng.below(30);
                let ms = 15_000 + rng.below(30_000);
                let one = rng.index(MOUNTS + 1);
                self.say(&format!(
                    "fault: {each} ms slow, mount {one} ({MOUNTS}: every), for {ms} ms"
                ))?;
                self.relay(one, each, ms)?;
            }
            "idle" => {
                self.say("fault: idle past the lease")?;
                self.idle(rng)?;
            }
            "full" => {
                self.say("fault: fill the volume")?;
                self.full()?;
            }
            "remount" => {
                // At a checkpoint, when nothing is open.
                self.remount = true;
                self.checkpoint()?;
            }
            _ => return Err(fail(format!("no such fault: {kind}"))),
        }
        Ok(())
    }

    /// Wait a while for a SQLite writer, of `mount` or any, to have the write
    /// lock and a hot journal, for the kill that follows to meet.
    fn meet_commit(&mut self, kind: &'static str, mount: Option<usize>) -> io::Result<()> {
        let writers: Vec<usize> = PROGRAMS
            .iter()
            .enumerate()
            .filter(|(_, (of, _, m))| *of == "sqlite" && mount.is_none_or(|one| one == *m))
            .map(|(id, _)| id)
            .collect();
        if writers.is_empty() {
            return Ok(());
        }
        let db = self.run.served().join("shared/db/s.db");
        let until = now_ms() + 20_000;
        while now_ms() < until {
            let holds = writers
                .iter()
                .any(|id| self.run.ctl(&format!("holds.{id}")).exists());
            if holds && outside::hot_journal(&db) {
                *self.mid_commit.entry(kind).or_default() += 1;
                return Ok(());
            }
            self.tick()?;
            sleep_ms(2);
        }
        Ok(())
    }

    /// Leave mount `m` with a change the server has not had, for a kill to
    /// meet. A server with work in hand lends little, so the programs pause
    /// while a new folder of the mount gets lent, and go on before the kill.
    /// Says which directory that is, with the mount's connection cut or
    /// stalled.
    fn strike(&mut self, m: usize, rng: &mut Rng) -> io::Result<Option<PathBuf>> {
        if !self.o.lends {
            return Ok(None);
        }
        let n = format!("struck-{m}-{}", self.o.state.get("scheduled"));
        put(&self.run.ctl("pause"), n.as_bytes())?;
        self.until("every program to pause", 600, |h| h.all_said("paused", &n))?;
        let made = self.lent_and_unsent(m, &n, rng);
        fs::remove_file(self.run.ctl("pause"))?;
        made
    }

    /// Make directories in the new folder `name` of mount `m` until one is
    /// made while the mount's connection passes nothing: a server that hears
    /// nothing answers nothing, so that one was answered from the log.
    fn lent_and_unsent(
        &mut self,
        m: usize,
        name: &str,
        rng: &mut Rng,
    ) -> io::Result<Option<PathBuf>> {
        // A folder the server refused, or took back, it does not lend again
        // for a while: each try has its own.
        for attempt in 0..12 {
            let name = format!("{name}-{attempt}");
            let path = self.run.mount(m).join(&name);
            let folder = Arc::new(self.bounded("a folder to be lent", 240, move || {
                fs::create_dir(&path)?;
                // By this handle from here on: a look of its name asks the
                // server, which takes the folder back for it.
                File::open(path)
            })?);
            let mkdir = |child: &'static str| {
                let folder = Arc::clone(&folder);
                thread::spawn(move || {
                    rustix::fs::mkdirat(&*folder, child, rustix::fs::Mode::from_raw_mode(0o755))
                })
            };
            let joined = |made: thread::JoinHandle<rustix::io::Result<()>>| {
                made.join()
                    .map_err(|_| fail("mkdir panicked"))?
                    .map_err(|e| fail(format!("a directory in {name}: {e}")))
            };
            // The first of these asks for the folder; the grant comes by
            // itself.
            for child in ["first", "second", "third"] {
                let made = mkdir(child);
                self.until("a directory made", 240, |_| made.is_finished())?;
                joined(made)?;
                self.wait(200)?;
            }
            let mode = if rng.one_in(2) { rig::CUT } else { rig::STALL };
            if let Some(relay) = self.relays.get(m) {
                relay.mode.store(mode, Ordering::Release);
            }
            let made = mkdir("unsent");
            let until = now_ms() + 1000;
            while !made.is_finished() && now_ms() < until {
                self.wait(20)?;
            }
            let lent = made.is_finished();
            if !lent {
                self.pass(m);
                self.until("a directory made", 240, |_| made.is_finished())?;
            }
            joined(made)?;
            if lent {
                // The mount says so every 100 ms.
                let until = now_ms() + 1000;
                while !self.unsent(Some(m)) && now_ms() < until {
                    self.wait(20)?;
                }
                return Ok(Some(PathBuf::from(name).join("unsent")));
            }
            let path = self.run.mount(m).join(&name);
            self.bounded("removing a folder not lent", 240, move || {
                fs::remove_dir_all(path)
            })?;
        }
        self.say(&format!(
            "no folder of mount {m} was lent: this kill meets nothing unsent"
        ))?;
        Ok(None)
    }

    /// What a program was answered has reached the server, though the kill met
    /// it unsent: a mount that lives the whole run sees it.
    fn arrived(&mut self, made: &Path) -> io::Result<()> {
        let made = self.run.mount(2).join(made);
        self.bounded("a change unsent at a kill to arrive", 240, move || {
            fs::metadata(&made)?;
            made.parent().map_or(Ok(()), fs::remove_dir_all)
        })
    }

    /// Mount `m`'s connection as it should be.
    fn pass(&self, m: usize) {
        if let Some(relay) = self.relays.get(m) {
            relay.mode.store(rig::PASS, Ordering::Release);
        }
    }

    fn relay(&mut self, one: usize, mode: u64, ms: u64) -> io::Result<()> {
        let chosen: Vec<rig::Relay> = self
            .relays
            .iter()
            .enumerate()
            .filter(|(m, _)| one >= MOUNTS || *m == one)
            .map(|(_, r)| r.clone())
            .collect();
        for relay in &chosen {
            relay.mode.store(mode, Ordering::Release);
        }
        let waited = self.wait(ms);
        self.healed = now_ms();
        for relay in &chosen {
            relay.mode.store(rig::PASS, Ordering::Release);
        }
        waited?;
        self.probe(false)
    }

    /// Stop everything, look at everything, and go on.
    fn checkpoint(&mut self) -> io::Result<()> {
        let began = now_ms();
        self.checkpoints += 1;
        let n = self.checkpoints.to_string();
        put(&self.run.ctl("pause"), n.as_bytes())?;
        self.until("every program to pause", 600, |h| h.all_said("paused", &n))?;
        let run = self.run.clone();
        let names = self.bounded("comparing the trees", 600, move || check::trees(&run))?;
        let run = self.run.clone();
        self.bounded("comparing the counters", 60, move || check::counters(&run))?;
        let shared: Vec<u32> = self
            .programs
            .iter()
            .filter(|p| p.kind == "shared")
            .map(|p| p.id)
            .collect();
        let mut ledger = std::mem::take(&mut self.ledger);
        let run = self.run.clone();
        self.ledger = self.bounded("reconciling the shared folders", 120, move || {
            ledger.shared(&run, &shared)?;
            Ok(ledger)
        })?;
        self.wait(12_000)?;
        self.quiet_sample(names)?;
        if std::mem::take(&mut self.remount) {
            // A mount that is killed too: the others live the whole run.
            let turn = usize::try_from(self.checkpoints).unwrap_or(0) % DIES.len();
            let m = *DIES.get(turn).ok_or_else(|| fail("no mount to remount"))?;
            self.say(&format!("fault: unmount and mount again, mount {m}"))?;
            let relay = self.relays.get(m).map(|r| r.address);
            let (Some(client), Some(relay)) = (self.clients.get_mut(m), relay) else {
                return Err(fail("no such mount"));
            };
            client.unmount()?;
            self.healed = now_ms();
            *client = rig::Client::mounted(&self.run, m, relay, self.o.lends, &self.said)?;
            self.probe(false)?;
            *self.faults.entry("remount").or_insert(0) += 1;
        }
        if !self.stopping {
            fs::remove_file(self.run.ctl("pause"))?;
            self.until("every program to go on", 600, |h| {
                h.programs
                    .iter()
                    .all(|p| fs::metadata(h.run.ctl(&format!("paused.{}", p.id))).is_err())
            })?;
        }
        let took = (now_ms() - began) / 1000;
        self.say(&format!(
            "checkpoint {n}: {names} names the same through {MOUNTS} mounts and on the server, {took} s"
        ))
    }

    fn quiet_sample(&mut self, names: usize) -> io::Result<()> {
        // The server keeps a descriptor for about every name it has been asked
        // about, and the trees fill for hours at a small load: what is judged
        // is what it holds beyond the most names there have been.
        self.most_names = self.most_names.max(u64::try_from(names).unwrap_or(0));
        let second = (now_ms() - self.began) / 1000;
        let part = self.o.state.get("parts");
        let (slab, inodes) = check::kernel()?;
        self.samples.line(&format!(
            "quiet part {part} second {second} kernel sunreclaim_kb {slab} fuse_inodes {inodes}"
        ))?;
        for (of, pid) in self.processes() {
            let (anon, fds, threads) = check::process(pid)?;
            let of = format!("{of} pid {pid}");
            self.samples.line(&format!(
                "quiet part {part} second {second} {of} anon_kb {anon} fds {fds} threads {threads} names {names}"
            ))?;
            self.growth.add("anon_kb", &of, anon)?;
            if of.starts_with("server ") {
                self.growth.note("fds", &of, fds);
                let beyond = fds.saturating_sub(self.most_names);
                self.growth.add("fds_beyond_names", &of, beyond)?;
            } else {
                self.growth.add("fds", &of, fds)?;
            }
            self.growth.add("threads", &of, threads)?;
        }
        let (beyond, inodes, staged) = check::volume(&self.run)?;
        self.growth.add("disk_beyond_tree", "the volume", beyond)?;
        self.growth
            .add("inodes_beyond_tree", "the volume", inodes)?;
        self.growth.add("staged_names", "the volume", staged)?;
        for m in 0..MOUNTS {
            let ring = check::bytes(&self.run.0.join(format!("ring{m}")))?;
            self.growth.add("ring_bytes", &format!("mount {m}"), ring)?;
        }
        Ok(())
    }

    /// Fault number `n` of the run, over all its parts: every kind once a
    /// cycle, in an order the seed and the cycle decide, so that a resumed run
    /// goes on where it was. With it, the wait before the next.
    ///
    /// A process is judged for growth only after many checkpoints, so cycles 1
    /// to 4 of every 8 leave the server's alone: their `server-kill` and
    /// `upgrade` are [`SPARED`]. The cycle before ends with the one that starts
    /// that long life: a kill, then 8 cycles on an upgrade, in turn.
    fn scheduled(&self, n: u64) -> Option<(&'static str, u64)> {
        let each = u64::try_from(self.o.faults.len()).ok()?;
        let cycle = n.checked_div(each)?;
        let at = usize::try_from(n % each).ok()?;
        let seed = self.o.state.get("seed");
        let mut order = self.o.faults.clone();
        let mut rng = Rng::new(seed, 1000 + cycle);
        for i in (1..order.len()).rev() {
            order.swap(i, rng.index(i + 1));
        }
        let replaces = |kind: &str| matches!(kind, "server-kill" | "upgrade");
        if cycle % 8 == 0 {
            let starts = if cycle % 16 == 0 {
                "server-kill"
            } else {
                "upgrade"
            };
            order.sort_by_key(|kind| *kind == starts);
        } else if cycle % 8 <= 4 {
            for kind in order.iter_mut().filter(|kind| replaces(kind)) {
                *kind = SPARED;
            }
        }
        let every = self.o.every * 1000;
        let mut gap = every / 2 + Rng::new(seed, (1 << 40) + n).below(every);
        if at + 1 == order.len() {
            gap += self.o.calm * 1000;
        }
        Some((order.get(at).copied()?, gap))
    }

    /// The work of the run: faults on the schedule, checkpoints between.
    fn soak(&mut self) -> io::Result<()> {
        self.start_programs()?;
        let left = self.o.seconds.saturating_sub(self.o.state.get("seconds"));
        let end = match self.o.seconds {
            0 => u64::MAX,
            _ => self.began + left * 1000,
        };
        let mut checkpoint = now_ms() + self.o.checkpoint * 1000;
        let mut fault = now_ms() + 30_000.min(self.o.every * 1000);
        // A signal ends the run as its time does, with the last checkpoint.
        while now_ms() < end && !self.interrupted.load(Ordering::Acquire) {
            self.wait(500)?;
            if now_ms() >= checkpoint {
                self.checkpoint()?;
                checkpoint = now_ms() + self.o.checkpoint * 1000;
            }
            let n = self.o.state.get("scheduled");
            let Some((kind, gap)) = self.scheduled(n) else {
                continue;
            };
            if now_ms() < fault || now_ms() >= end {
                continue;
            }
            if kind == SPARED {
                self.o.state.set("scheduled", n + 1);
                continue;
            }
            // A fault's own choices do not move the schedule's.
            let mut choices = Rng::new(self.o.state.get("seed"), (2 << 40) + n);
            self.fault(kind, &mut choices)?;
            if kind != "remount" {
                *self.faults.entry(kind).or_insert(0) += 1;
            }
            self.o.state.set("scheduled", n + 1);
            fault = now_ms() + gap;
        }
        // The last look; then every program ends.
        self.stopping = true;
        put(&self.run.ctl("stop"), b"stop")?;
        self.checkpoint()?;
        self.until("every program to end", 120, |h| {
            h.programs
                .iter_mut()
                .all(|p| p.child.try_wait().ok().flatten().is_some())
        })?;
        for m in 0..MOUNTS {
            if let Some(client) = self.clients.get_mut(m) {
                client.unmount()?;
            }
        }
        self.clients.clear();
        self.changing_server = true;
        self.server.stop()
    }

    /// What was done, over every part; an error if something planned never
    /// happened in a run that ran its time.
    fn summary(&self) -> io::Result<String> {
        let all = self.totals()?;
        all.save()?;
        let parts = all.get("parts");
        let seconds = all.get("seconds");
        let mut said = format!(
            "seed {} load {} lend {}: ran {}.{:02} h in {parts} parts (started over {} times), {} checkpoints\n",
            all.get("seed"),
            self.o.load.name,
            if self.o.lends { "on" } else { "off" },
            seconds / 3600,
            seconds % 3600 / 36,
            parts.saturating_sub(1),
            all.get("checkpoints"),
        );
        said += &format!("this part: {}\n", self.usage());
        said += &format!(
            "all parts: {} CPU seconds, {} MB written to the disk\n",
            all.get("cpu_us") / 1_000_000,
            all.get("written") / 1_000_000
        );
        let mut last = "";
        for (name, n) in &all.totals {
            let Some((program, kind)) = name.strip_prefix("count ").and_then(|n| n.split_once(' '))
            else {
                continue;
            };
            if program != last {
                said += &format!("\n{program}:");
                last = program;
            }
            said += &format!(" {}={n}", kind.trim_start_matches('~'));
        }
        said += "\n\nfaults:";
        for kind in &self.o.faults {
            said += &format!(" {kind}={}", all.get(&format!("fault {kind}")));
        }
        let applied: Vec<u64> = (0..MOUNTS)
            .map(|m| all.get(&format!("applied {m}")))
            .collect();
        said += &format!("\nchanges sent from lent folders, per mount: {applied:?}\n");
        for (m, n) in applied.iter().enumerate() {
            let lends = self.o.lends && borrows(m);
            holds(lends || *n == 0, || {
                format!("mount {m} was to borrow nothing and applied {n}")
            })?;
        }
        said += &format!(
            "looks made again after ESTALE (Linux, see README): {}\n",
            all.get(STALE)
        );
        said += "lending:";
        for (name, n) in &all.totals {
            if let Some(what) = name.strip_prefix("lent ") {
                said += &format!(" [{what}: {n}]");
            }
        }
        said += "\n";
        let never = self.never(&all);
        said += &format!(
            "kills that met a SQLite writer mid-commit with a hot journal: client-kill {}, server-kill {}\n",
            all.get("mid-commit client-kill"),
            all.get("mid-commit server-kill")
        );
        let counters = self
            .said
            .counters
            .lock()
            .map_or_else(|_| BTreeMap::new(), |c| c.clone());
        said += &format!("server and client counters (last said, this part): {counters:?}\n");
        said += &format!(
            "most, with everything paused (this part): {}\n",
            self.growth.most()
        );
        fs::write(self.o.state.folder.join("summary.txt"), &said)?;
        let ran_its_time = self.o.seconds > 0 && seconds >= self.o.seconds;
        if !never.is_empty() {
            let missed = format!("NEVER HAPPENED: {never:?}\n");
            holds(!ran_its_time, || format!("{said}\n{missed}"))?;
            said += &missed;
        }
        Ok(said)
    }

    /// Where every process is: kernel stacks of every thread.
    fn stacks(&self) -> String {
        let mut pids: Vec<(String, u32)> = self.processes();
        for p in &self.programs {
            let group = p.child.id();
            pids.push((format!("program {} ({})", p.id, p.kind), group));
            // What it started is in its group.
            for entry in fs::read_dir("/proc").into_iter().flatten().flatten() {
                let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                    continue;
                };
                let stat = fs::read_to_string(entry.path().join("stat")).unwrap_or_default();
                let of = stat
                    .rsplit_once(") ")
                    .and_then(|(_, rest)| rest.split(' ').nth(2)?.parse::<u32>().ok());
                if of == Some(group) && pid != group {
                    pids.push((format!("child of program {}", p.id), pid));
                }
            }
        }
        let mut said = String::new();
        for (who, pid) in pids {
            said += &format!("\n=== {who}, pid {pid}\n");
            for task in fs::read_dir(format!("/proc/{pid}/task"))
                .into_iter()
                .flatten()
                .flatten()
            {
                let read = |name: &str| {
                    fs::read_to_string(task.path().join(name)).unwrap_or_else(|e| e.to_string())
                };
                let state = read("status")
                    .lines()
                    .find(|l| l.starts_with("State:"))
                    .map(str::to_owned)
                    .unwrap_or_default();
                said += &format!(
                    "-- thread {} {} {state}\n{}",
                    task.file_name().to_string_lossy(),
                    read("comm").trim(),
                    read("stack")
                );
            }
        }
        said
    }

    /// Kill what this run started and unmount what it mounted. The volume's
    /// image and the logs stay.
    fn end(&mut self) {
        // Clients first: a program stuck in a call dies only once it is answered.
        for client in &mut self.clients {
            client.abandon();
        }
        for running in &mut self.programs {
            if let Some(group) = i32::try_from(running.child.id())
                .ok()
                .and_then(Pid::from_raw)
            {
                let _ = kill_process_group(group, Signal::KILL);
            }
            let _ = running.child.wait();
        }
        self.changing_server = true;
        let _ = self.server.kill();
        let _ = rustix::mount::unmount(self.run.volume(), rustix::mount::UnmountFlags::DETACH);
    }
}

/// The run folder of a part that ended with its machine: its volume is of no
/// use, and its disk is. A failed run's folder stays.
fn drop_old_run(work: &std::path::Path, state: &std::path::Path) -> io::Result<()> {
    let old = PathBuf::from(fs::read_to_string(state.join("run")).unwrap_or_default());
    let ended = old.starts_with(work)
        && fs::metadata(old.join("ctl")).is_ok()
        && fs::metadata(old.join("failure.txt")).is_err();
    if ended {
        // Still mounted: that part is running. Leave it be.
        let mounts = fs::read_to_string("/proc/mounts")?;
        holds(!mounts.contains(&format!("{}/", old.display())), || {
            format!("{} is still mounted: is that soak running?", old.display())
        })?;
        fs::remove_dir_all(&old)?;
    }
    Ok(())
}

fn parent() -> io::Result<()> {
    let o = options()?;
    holds(rustix::process::geteuid().is_root(), || {
        "the soak mounts: run it as root".into()
    })?;
    no_write_out()?;
    // A server's successor after an upgrade becomes this process's child.
    rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;
    fs::create_dir_all(&o.work)?;
    drop_old_run(&o.work, &o.state.folder)?;
    let seed = o.state.get("seed");
    let run = Run(o.work.join(format!("{seed}-{}", std::process::id())));
    fs::create_dir_all(&run.0)?;
    put(
        &o.state.folder.join("run"),
        run.0.display().to_string().as_bytes(),
    )?;
    o.state.save()?;
    println!(
        "soak: {} s (0: until stopped), seed {seed}, part {}, load {}, lending {}, faults {:?}\nrun {}\nstate {} (copy it off; --resume goes on from it)",
        o.seconds,
        o.state.get("parts"),
        o.load.name,
        if o.lends { "on" } else { "off" },
        o.faults,
        run.0.display(),
        o.state.folder.display()
    );
    report::status(&o.state.folder, [("verdict", text("starting"))])?;
    let folder = o.state.folder.clone();
    let mut harness = Harness::new(o, run).inspect_err(|e| {
        let _ = report::status(
            &folder,
            [
                ("verdict", text("FAILED")),
                (
                    "failure",
                    map([("what", text(format!("could not start: {e}")))]),
                ),
            ],
        );
    })?;
    let done = harness.soak().and_then(|()| harness.summary());
    match done {
        Ok(said) => {
            let early =
                harness.o.seconds == 0 || harness.totals()?.get("seconds") < harness.o.seconds;
            harness.report(
                if early {
                    "STOPPED early, nothing wrong until then"
                } else {
                    "PASSED"
                },
                None,
            )?;
            println!("{said}\nSOAK PASSED");
            harness.end();
            fs::remove_file(harness.run.0.join("volume.img"))?;
            Ok(())
        }
        Err(e) => {
            let seed = harness.o.state.get("seed");
            let failure = format!("SOAK FAILED, seed {seed}: {e}\n");
            println!("{failure}");
            // As things are, before anything is ended.
            let stacks = harness.stacks();
            fs::write(harness.run.0.join("stacks.txt"), stacks)?;
            fs::write(harness.run.0.join("failure.txt"), &failure)?;
            fs::write(harness.o.state.folder.join("failure.txt"), &failure)?;
            harness.report("FAILED", Some(&e.to_string()))?;
            if let Ok(said) = harness.summary() {
                println!("{said}");
            }
            harness.end();
            println!("everything is kept in {}", harness.run.0.display());
            Err(fail("the soak failed"))
        }
    }
}

fn program() -> io::Result<()> {
    rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let variable = |name| std::env::var(name).map_err(io::Error::other);
    let run = Run(variable(rig::RUN)?.into());
    let number = |name| -> io::Result<u64> { variable(name)?.parse().map_err(io::Error::other) };
    let id = u32::try_from(number(rig::MOUNT)?).map_err(io::Error::other)?;
    let index = u32::try_from(number(INDEX)?).map_err(io::Error::other)?;
    let seed = number(SEED)?;
    let load = Load::named(&variable(LOAD)?).ok_or_else(|| fail("no such load"))?;
    let kind = variable(KIND)?;
    let &(_, _, mount) = PROGRAMS
        .get(usize::try_from(id).map_err(io::Error::other)?)
        .ok_or_else(|| fail("no such program"))?;
    let kinds = match kind.as_str() {
        "files" => files::KINDS,
        "shared" => shared::KINDS,
        "locks" => locks::KINDS,
        "sqlite" => outside::SQLITE_KINDS,
        _ => outside::TREE_KINDS,
    };
    let mut program = Program::new(id, run.clone(), seed, kinds)?;
    program.rests = mount < BUSY;
    let done = match kind.as_str() {
        "files" => files::run(program, mount, load),
        "shared" => shared::run(program, load),
        "locks" => locks::run(program, index),
        "sqlite" => outside::sqlite(program, mount),
        _ => outside::tree(program, mount),
    };
    done.inspect_err(|e| {
        let _ = common::put(&run.ctl(&format!("failed.{id}")), e.to_string().as_bytes());
    })
}

fn main() -> io::Result<()> {
    match std::env::var(rig::ROLE).as_deref() {
        Ok("client") => rig::client(),
        Ok("program") => program(),
        _ => parent(),
    }
}

//! What the harness and its programs share: the clock, the random numbers, the
//! bytes that say who wrote them, the fault windows and which errors they
//! excuse, and one program's side of the run.
use rustix::time::{ClockId, clock_gettime};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{fd::OwnedFd, unix::fs::FileExt},
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

/// Mounts of one export. 0, 2 and 4 live the whole run; [`DIES`] are killed and
/// mounted again. [`borrows`] says which are lent folders when lending is on.
pub(crate) const MOUNTS: usize = 6;

/// Mounts below this run the programs that share and lock. Their calls give
/// grants back all the time, and after such a one a mount asks for nothing for
/// five seconds: with only these, next to no work is done in a lent folder.
/// The mounts from this one up have one program each, in a folder of its own,
/// which only a look from below takes back.
pub(crate) const BUSY: usize = 4;

/// The mounts that are killed and mounted again.
pub(crate) const DIES: [usize; 3] = [1, 3, 5];

/// Whether mount `m` borrows folders in a run with lending on.
pub(crate) const fn borrows(m: usize) -> bool {
    m < 2 || m >= BUSY
}

/// One minute in three the programs below [`BUSY`] do nothing: the server
/// lends no folder while their renames and links keep it from knowing where
/// files are, and the programs alone on their mounts then work in lent ones.
pub(crate) fn resting() -> bool {
    now_ms() / 1000 % 180 >= 120
}

pub(crate) fn fail(what: impl Into<String>) -> io::Error {
    io::Error::other(what.into())
}

pub(crate) fn check(held: bool, what: impl FnOnce() -> String) -> io::Result<()> {
    held.then_some(()).ok_or_else(|| fail(what()))
}

/// An error that says what it was about, and keeps its number.
pub(crate) fn at(path: &Path) -> impl FnOnce(io::Error) -> io::Error {
    let path = path.display().to_string();
    move |e| io::Error::new(e.kind(), format!("{path}: {e}"))
}

/// Milliseconds of the machine's monotonic clock: every process reads one.
pub(crate) fn now_ms() -> u64 {
    let now = clock_gettime(ClockId::Monotonic);
    let seconds = u64::try_from(now.tv_sec).unwrap_or_default();
    let nanos = u64::try_from(now.tv_nsec).unwrap_or_default();
    seconds
        .saturating_mul(1000)
        .saturating_add(nanos / 1_000_000)
}

pub(crate) fn sleep_ms(ms: u64) {
    thread::sleep(Duration::from_millis(ms));
}

/// SplitMix64: the same seed, the same choices.
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64, stream: u64) -> Self {
        let mut rng = Self(seed ^ stream.wrapping_mul(0xd1b5_4a32_d192_ed03));
        rng.next();
        rng
    }

    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `n`; 0 for `n` 0.
    pub(crate) fn below(&mut self, n: u64) -> u64 {
        self.next().checked_rem(n).unwrap_or(0)
    }

    pub(crate) fn index(&mut self, n: usize) -> usize {
        usize::try_from(self.below(u64::try_from(n).unwrap_or(0))).unwrap_or(0)
    }

    pub(crate) fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    pub(crate) fn pick<'a, T>(&mut self, of: &'a [T]) -> Option<&'a T> {
        of.get(self.index(of.len()))
    }
}

/// The bytes of a record.
const RECORD: u64 = 32;

/// Which write made a byte.
#[derive(Clone, Copy)]
pub(crate) struct Stamp {
    pub(crate) program: u32,
    pub(crate) object: u32,
    pub(crate) version: u32,
}

/// The bytes a write of `stamp` puts at `offset..offset + len`: records of 32
/// bytes, aligned in the file, each naming the program, the file, the version
/// and its own offset.
pub(crate) fn pattern(stamp: Stamp, offset: u64, len: usize) -> Vec<u8> {
    let end = offset.saturating_add(u64::try_from(len).unwrap_or(0));
    let skip = usize::try_from(offset % RECORD).unwrap_or(0);
    let mut all = Vec::with_capacity(len.saturating_add(64));
    let mut record = offset - offset % RECORD;
    while record < end {
        all.extend_from_slice(b"GNSK");
        all.extend_from_slice(&stamp.program.to_le_bytes());
        all.extend_from_slice(&stamp.object.to_le_bytes());
        all.extend_from_slice(&stamp.version.to_le_bytes());
        all.extend_from_slice(&record.to_le_bytes());
        let sum = Rng::new(
            record,
            u64::from(stamp.object) << 32 | u64::from(stamp.version),
        )
        .next();
        all.extend_from_slice(&sum.to_le_bytes());
        record = record.saturating_add(RECORD);
    }
    all.drain(..skip.min(all.len()));
    all.truncate(len);
    all
}

/// Who the bytes at `at` of `data`, a file from its start, say wrote them.
fn author(data: &[u8], at: usize) -> String {
    let start = at - at % 32;
    let Some(record) = data.get(start..start.saturating_add(24)) else {
        return format!("a short record {:?}", data.get(start..));
    };
    let word = |from: usize| {
        let bytes = record.get(from..from + 4).and_then(|b| b.try_into().ok());
        bytes.map_or(0, u32::from_le_bytes)
    };
    if record.starts_with(b"GNSK") {
        let offset = record.get(16..24).and_then(|b| b.try_into().ok());
        format!(
            "program {} file {} version {} offset {}",
            word(4),
            word(8),
            word(12),
            offset.map_or(0, u64::from_le_bytes)
        )
    } else if record.iter().all(|b| *b == 0) {
        "zeros".into()
    } else {
        format!("no writer: {record:?}")
    }
}

/// `seen` is `want`, or an error that says who wrote the first byte that is not.
pub(crate) fn same(what: &str, seen: &[u8], want: &[u8]) -> io::Result<()> {
    if seen == want {
        return Ok(());
    }
    let differ = seen.iter().zip(want).position(|(a, b)| a != b);
    let at = differ.unwrap_or_else(|| seen.len().min(want.len()));
    Err(fail(format!(
        "WRONG BYTES {what}: {} bytes, expected {}; first difference at {at}: read {}, expected {}",
        seen.len(),
        want.len(),
        author(seen, at),
        author(want, at),
    )))
}

/// A fault under way or past: what it may excuse.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Trouble {
    /// The server was killed.
    ServerDeath,
    /// The client of one mount was killed.
    ClientDeath(usize),
    /// The volume had no room.
    Full,
}

impl Trouble {
    fn word(self) -> String {
        match self {
            Self::ServerDeath => "server".into(),
            Self::ClientDeath(m) => format!("client{m}"),
            Self::Full => "full".into(),
        }
    }
}

/// The fault windows, one line a change, in a file every process reads.
pub(crate) struct Windows(pub(crate) PathBuf);

impl Windows {
    fn say(&self, what: &str, trouble: Trouble) -> io::Result<()> {
        let mut file = OpenOptions::new().append(true).create(true).open(&self.0)?;
        file.write_all(format!("{what} {} {}\n", trouble.word(), now_ms()).as_bytes())
    }

    pub(crate) fn open(&self, trouble: Trouble) -> io::Result<()> {
        self.say("open", trouble)
    }

    pub(crate) fn close(&self, trouble: Trouble) -> io::Result<()> {
        self.say("close", trouble)
    }

    /// Whether `trouble` was there at some time from `from` until now.
    pub(crate) fn during(&self, trouble: Trouble, from: u64) -> bool {
        let Ok(said) = fs::read_to_string(&self.0) else {
            return false;
        };
        let word = trouble.word();
        let mut open = false;
        let mut last_close = 0;
        for line in said.lines() {
            let mut words = line.split(' ');
            let (Some(what), Some(of), Some(at)) = (words.next(), words.next(), words.next())
            else {
                continue;
            };
            if of == word {
                open = what == "open";
                if !open {
                    last_close = at.parse().unwrap_or(0);
                }
            }
        }
        open || last_close >= from
    }
}

/// How a call may fail, after `Call::after` in `sim/story/src/mount/check.rs`,
/// which holds the simulator to ARCHITECTURE.md, "What a program may see of a
/// death". The simulator's checker itself is a search for an order of a few
/// calls over six names and three blocks, which no history of hours fits: here
/// every expected answer is known by who alone may change it, or by a lock.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Class {
    /// Lookups, reads, plain writes, fsyncs, sizes and listings: made again,
    /// and never fail for a death.
    Repeats,
    /// Anything else that may not be made twice: EIO where the server died.
    Once,
    /// An `O_APPEND` write: also EIO where its client died.
    Append,
}

const EIO: i32 = 5;
const NOSPC: i32 = 28;
const DQUOT: i32 = 122;
const STALE: i32 = 116;

/// Whether a call of `class` on `mount` that began at `from` may fail with
/// `errno`. `unnamed`: since when the file it is of has had no name.
pub(crate) fn excused(
    windows: &Windows,
    class: Class,
    mount: usize,
    from: u64,
    errno: i32,
    unnamed: Option<u64>,
) -> bool {
    let server = || windows.during(Trouble::ServerDeath, from);
    match errno {
        NOSPC | DQUOT => windows.during(Trouble::Full, from),
        EIO if class == Class::Once && server() => true,
        EIO if class == Class::Append => {
            server() || windows.during(Trouble::ClientDeath(mount), from)
        }
        // A file with no name left does not survive a server's crash.
        EIO | STALE => unnamed.is_some_and(|since| windows.during(Trouble::ServerDeath, since)),
        _ => false,
    }
}

/// The folders of a run, which every process of it is told.
#[derive(Clone)]
pub(crate) struct Run(pub(crate) PathBuf);

impl Run {
    /// Flags, status and witnesses.
    pub(crate) fn ctl(&self, name: &str) -> PathBuf {
        self.0.join("ctl").join(name)
    }
    pub(crate) fn log(&self, name: &str) -> PathBuf {
        self.0.join("logs").join(name)
    }
    pub(crate) fn mount(&self, m: usize) -> PathBuf {
        self.0.join(format!("mnt{m}"))
    }
    /// The export's root on the server's own disk.
    pub(crate) fn volume(&self) -> PathBuf {
        self.0.join("volume")
    }
    /// The export as the server's disk has it.
    pub(crate) fn served(&self) -> PathBuf {
        self.volume().join("v000")
    }
    pub(crate) fn windows(&self) -> Windows {
        Windows(self.ctl("windows"))
    }
}

/// A log, rotated: at most twice its most bytes are kept.
pub(crate) struct Log {
    most: u64,
    path: PathBuf,
    file: File,
    size: u64,
}

impl Log {
    pub(crate) fn new(path: PathBuf, most: u64) -> io::Result<Self> {
        let file = OpenOptions::new().append(true).create(true).open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            most,
            path,
            file,
            size,
        })
    }

    pub(crate) fn line(&mut self, line: &str) -> io::Result<()> {
        if self.size > self.most {
            fs::rename(&self.path, self.path.with_extension("old"))?;
            self.file = OpenOptions::new()
                .append(true)
                .create(true)
                .open(&self.path)?;
            self.size = 0;
        }
        let line = format!("{} {line}\n", now_ms());
        self.size = self
            .size
            .saturating_add(u64::try_from(line.len()).unwrap_or(0));
        self.file.write_all(line.as_bytes())
    }
}

/// A line of one size at the start of a file: what a program is in.
const STATUS: usize = 200;

/// One program's side of the run.
pub(crate) struct Program {
    pub(crate) id: u32,
    pub(crate) run: Run,
    pub(crate) rng: Rng,
    pub(crate) windows: Windows,
    pub(crate) log: Log,
    status: File,
    /// Its mount is below [`BUSY`]: it rests now and then, see [`resting`].
    pub(crate) rests: bool,
    counts: BTreeMap<&'static str, u64>,
    counted: u64,
}

impl Program {
    pub(crate) fn new(id: u32, run: Run, seed: u64, kinds: &[&'static str]) -> io::Result<Self> {
        let mut program = Self {
            id,
            rng: Rng::new(seed, u64::from(id) + 100),
            windows: run.windows(),
            log: Log::new(run.log(&format!("p{id}.log")), 4 << 20)?,
            status: File::create(run.ctl(&format!("status.{id}")))?,
            rests: false,
            counts: kinds.iter().map(|k| (*k, 0)).collect(),
            counted: 0,
            run,
        };
        program.say(0, "starting")?;
        program.flush_counts()?;
        Ok(program)
    }

    fn say(&mut self, since: u64, what: &str) -> io::Result<()> {
        let mut line = format!("{since} {what}").into_bytes();
        line.resize(STATUS - 1, b' ');
        line.push(b'\n');
        self.status.write_all_at(&line, 0)
    }

    pub(crate) fn count(&mut self, kind: &'static str) -> io::Result<()> {
        *self.counts.entry(kind).or_insert(0) += 1;
        if now_ms() >= self.counted.saturating_add(2000) {
            self.flush_counts()?;
        }
        Ok(())
    }

    pub(crate) fn flush_counts(&mut self) -> io::Result<()> {
        self.counted = now_ms();
        let all: String = self
            .counts
            .iter()
            .map(|(kind, n)| format!("{kind} {n}\n"))
            .collect();
        put(
            &self.run.ctl(&format!("counts.{}", self.id)),
            all.as_bytes(),
        )
    }

    /// Run `work`, which the harness holds to its deadline.
    pub(crate) fn step<T>(
        &mut self,
        what: &str,
        work: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let began = now_ms();
        self.say(began, what)?;
        let done = work();
        self.say(0, what)?;
        done
    }

    /// One call on `mount`. `None`: it failed as a fault allows, and may or
    /// may not have happened.
    pub(crate) fn call<T>(
        &mut self,
        class: Class,
        mount: usize,
        what: &str,
        work: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        self.call_unnamed(class, mount, None, what, work)
    }

    pub(crate) fn call_unnamed<T>(
        &mut self,
        class: Class,
        mount: usize,
        unnamed: Option<u64>,
        what: &str,
        work: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        let from = now_ms();
        let done = self.step(&format!("m{mount} {what}"), work);
        match done {
            Ok(value) => {
                self.log.line(&format!("m{mount} {what} ok"))?;
                Ok(Some(value))
            }
            Err(e) => {
                self.log.line(&format!("m{mount} {what} failed: {e}"))?;
                let errno = e.raw_os_error();
                if errno
                    .is_some_and(|errno| excused(&self.windows, class, mount, from, errno, unnamed))
                {
                    self.count("errors_a_fault_allows")?;
                    Ok(None)
                } else {
                    Err(fail(format!(
                        "ERROR a program may not see: m{mount} {what} ({class:?}, {} ms): {e}",
                        now_ms() - from
                    )))
                }
            }
        }
    }

    /// Wait as the load asks, `steps` times as long as after a small step.
    pub(crate) fn pace(&mut self, steps: u64) {
        let wait: u64 = self
            .flag("pace")
            .and_then(|said| said.parse().ok())
            .unwrap_or(0);
        // Not all at once, and never so long that a pause waits on it.
        let most = wait.saturating_mul(steps).min(10_000);
        let mut left = most / 2 + self.rng.below(most + 1);
        while left > 0 && self.flag("pause").is_none() && self.flag("idle").is_none() {
            sleep_ms(left.min(200));
            left = left.saturating_sub(200);
        }
        while self.rests && resting() && self.flag("pause").is_none() && self.flag("idle").is_none()
        {
            sleep_ms(200);
        }
    }

    pub(crate) fn flag(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.run.ctl(name)).ok()
    }

    /// The last pause: say so, and end.
    pub(crate) fn finish(&mut self) -> io::Result<()> {
        self.flush_counts()?;
        let said = self.flag("pause").unwrap_or_default();
        put(
            &self.run.ctl(&format!("paused.{}", self.id)),
            said.as_bytes(),
        )
    }

    /// Say `name` to the harness and wait until it takes the flag `flag` away.
    pub(crate) fn held(&mut self, flag: &str, name: &str) -> io::Result<()> {
        let ack = self.run.ctl(&format!("{name}.{}", self.id));
        let said = self.flag(flag).unwrap_or_default();
        self.flush_counts()?;
        put(&ack, said.as_bytes())?;
        while self.flag(flag).as_ref() == Some(&said) {
            sleep_ms(50);
        }
        match fs::remove_file(ack) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// Write `path` whole: who reads it sees all of it or what was there.
pub(crate) fn put(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut new = path.as_os_str().to_owned();
    new.push(".new");
    fs::write(&new, bytes)?;
    fs::rename(new, path)
}

/// Close, and hear what the close says: dropping a file does not.
pub(crate) fn close(file: File) -> io::Result<()> {
    nix::unistd::close(OwnedFd::from(file)).map_err(io::Error::from)
}

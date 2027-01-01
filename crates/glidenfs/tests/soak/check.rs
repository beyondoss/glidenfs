//! What the harness judges while every program is paused: the tree through
//! every mount against the server's disk, what the shared folders' programs
//! were told against what is there, and whether anything grows.
use crate::{
    common::{MOUNTS, Run, at, check, fail, same, sleep_ms},
    files::STAGED,
    locks,
    shared::{LOGS, records},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
};

#[derive(PartialEq, Eq, Debug)]
pub(crate) struct Entry {
    mode: u32,
    size: u64,
    links: u64,
    digest: [u8; 32],
}

fn walk_into(root: &Path, under: &str, all: &mut BTreeMap<String, Entry>) -> io::Result<()> {
    let folder = root.join(under);
    for entry in fs::read_dir(&folder).map_err(at(&folder))? {
        let entry = entry?;
        let last = entry.file_name().to_string_lossy().into_owned();
        // The server's own names for deleted files still open.
        if last.starts_with(STAGED) {
            continue;
        }
        let name = if under.is_empty() {
            last
        } else {
            format!("{under}/{last}")
        };
        let path = root.join(&name);
        let meta = fs::symlink_metadata(&path).map_err(at(&path))?;
        let dir = meta.is_dir();
        let digest = if meta.is_file() {
            *blake3::hash(&fs::read(&path).map_err(at(&path))?).as_bytes()
        } else {
            [0; 32]
        };
        all.insert(
            name.clone(),
            Entry {
                mode: meta.mode(),
                size: if dir { 0 } else { meta.len() },
                links: if dir { 0 } else { meta.nlink() },
                digest,
            },
        );
        if dir {
            walk_into(root, &name, all)?;
        }
    }
    Ok(())
}

pub(crate) fn walk(root: &Path) -> io::Result<BTreeMap<String, Entry>> {
    let mut all = BTreeMap::new();
    walk_into(root, "", &mut all)?;
    Ok(all)
}

fn differences(a: &BTreeMap<String, Entry>, b: &BTreeMap<String, Entry>) -> Vec<String> {
    let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    names
        .into_iter()
        .filter(|n| a.get(*n) != b.get(*n))
        .take(5)
        .map(|n| {
            let show = |e: Option<&Entry>| match e {
                None => "absent".into(),
                Some(e) => format!(
                    "mode {:o} size {} links {} digest {:02x?}",
                    e.mode,
                    e.size,
                    e.links,
                    e.digest.get(..4).unwrap_or_default()
                ),
            };
            format!("{n}: {} / {}", show(a.get(n)), show(b.get(n)))
        })
        .collect()
}

/// Every mount shows one tree, and the server's disk has it.
pub(crate) fn trees(run: &Run) -> io::Result<usize> {
    let mut last = String::new();
    // A lent folder's changes reach the server once another has looked.
    for _ in 0..90 {
        let mut mounts = Vec::new();
        for m in 0..MOUNTS {
            mounts.push(walk(&run.mount(m))?);
        }
        let served = walk(&run.served())?;
        let wrong = mounts.iter().enumerate().find(|(_, tree)| **tree != served);
        let Some((m, tree)) = wrong else {
            return Ok(served.len());
        };
        last = format!(
            "mount {m} / the server's disk: {:?}",
            differences(tree, &served)
        );
        sleep_ms(1000);
    }
    Err(fail(format!(
        "DIFFERENT TREES, still after 90 s with nothing running: {last}"
    )))
}

/// Every locked counter on the server's disk is what its last holder wrote.
pub(crate) fn counters(run: &Run) -> io::Result<()> {
    for (name, range) in locks::counters() {
        let file = run.served().join("shared/locks").join(&name);
        let mut held = [0; 8];
        let mut there = [0; 8];
        fs::File::open(run.ctl(&format!("w.{name}.{range}")))?.read_exact_at(&mut held, 0)?;
        fs::File::open(&file)?.read_exact_at(&mut there, u64::from(range) * 16)?;
        same(
            &format!("counter of {name} range {range} on the server"),
            &there,
            &held,
        )?;
    }
    Ok(())
}

/// The queue's messages not yet consumed, across checkpoints.
#[derive(Default)]
pub(crate) struct Ledger {
    outstanding: BTreeSet<(u32, u32)>,
}

/// An append: its writer's number for it, its log, and whether it was told.
type Appended = (u32, u32, u32, bool);

impl Ledger {
    /// What the shared programs reported, against what the server has. The
    /// logs are then removed through a mount, so that they stay small.
    pub(crate) fn shared(&mut self, run: &Run, programs: &[u32]) -> io::Result<()> {
        let mut consumed = Vec::new();
        let mut appended: Vec<Appended> = Vec::new();
        for id in programs {
            let path = run.ctl(&format!("shared.{id}"));
            for line in fs::read_to_string(&path).map_err(at(&path))?.lines() {
                let words: Vec<&str> = line.split(' ').collect();
                let number = |i: usize| -> io::Result<u32> {
                    words
                        .get(i)
                        .and_then(|w| w.parse().ok())
                        .ok_or_else(|| fail(format!("a report: {line}")))
                };
                match words.first() {
                    Some(&"P") => {
                        self.outstanding.insert((number(1)?, number(2)?));
                    }
                    Some(&"C") => consumed.push((number(1)?, number(2)?)),
                    Some(&"A") => {
                        appended.push((number(1)?, number(2)?, number(3)?, number(4)? == 1));
                    }
                    _ => return Err(fail(format!("a report: {line}"))),
                }
            }
            fs::remove_file(&path)?;
        }
        for message in consumed {
            check(self.outstanding.remove(&message), || {
                format!("CONSUMED twice, or never published: {message:?}")
            })?;
        }
        let queue = run.served().join("shared/q");
        let mut waiting = BTreeSet::new();
        for entry in fs::read_dir(&queue)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name.starts_with(STAGED) {
                continue;
            }
            let message = name.strip_prefix("m-").and_then(|n| {
                let (p, s) = n.split_once('-')?;
                Some((p.parse::<u32>().ok()?, s.parse::<u32>().ok()?))
            });
            waiting.insert(message.ok_or_else(|| fail(format!("LEFT in the queue: {name}")))?);
        }
        check(waiting == self.outstanding, || {
            let lost: Vec<_> = self.outstanding.difference(&waiting).take(5).collect();
            let extra: Vec<_> = waiting.difference(&self.outstanding).take(5).collect();
            format!("QUEUE: published and gone {lost:?}, there and not published {extra:?}")
        })?;
        for k in 0..LOGS {
            let path = run.served().join(format!("shared/log{k}"));
            let data = match fs::read(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
                data => data.map_err(at(&path))?,
            };
            appends(&records(&data)?, &appended, k)?;
            match fs::remove_file(run.mount(0).join(format!("shared/log{k}"))) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }
}

/// Every confirmed append is in the log once, each writer's in its order, and
/// nothing else is but what may have been appended.
fn appends(found: &[(u32, u32)], appended: &[Appended], k: u32) -> io::Result<()> {
    let mut last: BTreeMap<u32, u32> = BTreeMap::new();
    let may: BTreeSet<(u32, u32)> = appended
        .iter()
        .filter(|a| a.2 == k)
        .map(|a| (a.0, a.1))
        .collect();
    for (writer, seq) in found {
        let before = last.insert(*writer, *seq).unwrap_or(0);
        check(*seq > before, || {
            format!("APPEND twice or out of order in log{k}: writer {writer}, {seq} after {before}")
        })?;
        check(may.contains(&(*writer, *seq)), || {
            format!("APPEND nobody made in log{k}: writer {writer} seq {seq}")
        })?;
    }
    let there: BTreeSet<(u32, u32)> = found.iter().copied().collect();
    let lost: Vec<_> = appended
        .iter()
        .filter(|a| a.2 == k && a.3 && !there.contains(&(a.0, a.1)))
        .take(5)
        .collect();
    check(lost.is_empty(), || {
        format!("LOST APPEND in log{k}, (writer, seq): {lost:?}")
    })
}

/// Growth is judged per process and per thing counted, only on samples taken
/// with every program paused, everything closed and 12 s gone by (the pool's
/// spare threads end after 10): the load is then the same, none, at every
/// sample, and what differs is what is kept. A process's first two samples are
/// its warm-up and left out. Of the rest, at least nine, the thirds are
/// compared: growth is every sample of the last third above every sample of
/// the first by more than the slack, with the middle third's median half way
/// there. Noise, a cache that fills once and a step do not do that: a step
/// leaves the middle and last thirds level. A leak of `r` a sample is seen
/// once `2 r n / 3` passes the slack, however small `r` is, as `n` grows with
/// the run; the slack is what bounds how soon, and each is well above what a
/// clean run moves by. A process that is killed or upgraded starts a new
/// series, so a leak must outgrow the slack between two of those: mounts 0 and
/// 2 are never killed, and calm stretches leave the server alone. The volume's
/// series are the whole run's.
#[derive(Default)]
pub(crate) struct Growth {
    series: BTreeMap<(&'static str, String), Vec<u64>>,
}

const WARM: usize = 2;
const JUDGED: usize = 9;

fn slack(metric: &str, of: &str) -> u64 {
    match metric {
        "fds" => 12,
        // A cache that lags or leads the tree by a little.
        "fds_beyond_names" => 128,
        "threads" => 12,
        // Clean runs: after its first ten minutes the server moved by under
        // 3 MiB, a client by under 7 MiB as its caches filled.
        "anon_kb" if of.starts_with("server ") => 8 << 10,
        "anon_kb" => 16 << 10,
        "inodes_beyond_tree" => 100,
        "staged_names" => 20,
        // Bytes on disk.
        _ => 48 << 20,
    }
}

fn median(of: &[u64]) -> u64 {
    let mut sorted = of.to_vec();
    sorted.sort_unstable();
    sorted.get(sorted.len() / 2).copied().unwrap_or(0)
}

pub(crate) fn grows(metric: &str, of: &str, samples: &[u64]) -> bool {
    let judged = samples.get(WARM..).unwrap_or_default();
    let third = judged.len() / 3;
    if judged.len() < JUDGED {
        return false;
    }
    let first = judged.get(..third).unwrap_or_default();
    let middle = judged.get(third..judged.len() - third).unwrap_or_default();
    let last = judged.get(judged.len() - third..).unwrap_or_default();
    let (high, low) = (
        first.iter().copied().max().unwrap_or(0),
        last.iter().copied().min().unwrap_or(0),
    );
    let slack = slack(metric, of);
    low > high.saturating_add(slack)
        && median(middle) > median(first).saturating_add(slack / 2)
        && median(last) > median(middle).saturating_add(slack / 2)
}

impl Growth {
    /// Add a sample, and fail if its series grows.
    pub(crate) fn add(&mut self, metric: &'static str, of: &str, value: u64) -> io::Result<()> {
        let series = self.series.entry((metric, of.to_owned())).or_default();
        series.push(value);
        check(!grows(metric, of, series), || {
            format!("GROWTH of {metric} of {of}: {series:?}")
        })
    }

    /// A sample kept to be read and not judged.
    pub(crate) fn note(&mut self, metric: &'static str, of: &str, value: u64) {
        self.series
            .entry((metric, of.to_owned()))
            .or_default()
            .push(value);
    }

    /// What a series held when its warm-up ended.
    pub(crate) fn warm(&self, metric: &'static str, of: &str) -> Option<u64> {
        self.series
            .get(&(metric, of.to_owned()))?
            .get(WARM)
            .copied()
    }

    pub(crate) fn most(&self) -> String {
        let mut most: BTreeMap<&str, u64> = BTreeMap::new();
        for ((metric, _), series) in &self.series {
            let top = series.iter().copied().max().unwrap_or(0);
            let entry = most.entry(metric).or_default();
            *entry = (*entry).max(top);
        }
        format!("{most:?}")
    }
}

/// `(anonymous resident KiB, descriptors, threads)` of a process.
pub(crate) fn process(pid: u32) -> io::Result<(u64, u64, u64)> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| {
                l.strip_prefix(name)?
                    .split_whitespace()
                    .next()?
                    .parse()
                    .ok()
            })
            .unwrap_or(0)
    };
    let fds = fs::read_dir(format!("/proc/{pid}/fd"))?.count();
    Ok((
        // What it allocated: not its code or the files it maps.
        field("RssAnon:"),
        u64::try_from(fds).unwrap_or(0),
        field("Threads:"),
    ))
}

/// `(unreclaimable slab KiB, FUSE inodes)` of the whole machine: what the
/// kernel holds, recorded and not judged, since others' work is in it too.
pub(crate) fn kernel() -> io::Result<(u64, u64)> {
    let word = |file: &str, line: &str| -> io::Result<u64> {
        Ok(fs::read_to_string(file)?
            .lines()
            .find_map(|l| {
                l.strip_prefix(line)?
                    .split_whitespace()
                    .next()?
                    .parse()
                    .ok()
            })
            .unwrap_or(0))
    };
    Ok((
        word("/proc/meminfo", "SUnreclaim:")?,
        word("/proc/slabinfo", "fuse_inode ")?,
    ))
}

#[derive(Default)]
struct Held {
    inodes: BTreeMap<u64, u64>,
    staged: u64,
}

fn held(folder: &Path, under: &mut Held) -> io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        under.inodes.insert(meta.ino(), meta.blocks() * 512);
        if entry.file_name().to_string_lossy().starts_with(STAGED) {
            under.staged += 1;
        }
        if meta.is_dir() {
            held(&entry.path(), under)?;
        }
    }
    Ok(())
}

/// What the volume's file system holds beyond the export's tree: the server's
/// own files and whatever was deleted and not let go; the server's own names
/// in the tree.
pub(crate) fn volume(run: &Run) -> io::Result<(u64, u64, u64)> {
    let mut tree = Held::default();
    held(&run.served(), &mut tree)?;
    rustix::fs::sync();
    let fs_of: PathBuf = run.volume();
    let of = rustix::fs::statvfs(&fs_of)?;
    let used = of.f_blocks.saturating_sub(of.f_bfree) * of.f_frsize;
    let inodes = of.f_files.saturating_sub(of.f_ffree);
    let bytes: u64 = tree.inodes.values().sum();
    Ok((
        used.saturating_sub(bytes),
        inodes.saturating_sub(u64::try_from(tree.inodes.len()).unwrap_or(0)),
        tree.staged,
    ))
}

/// Bytes of the files of `folder`, or of the one file it is.
pub(crate) fn bytes(folder: &Path) -> io::Result<u64> {
    let meta = match fs::symlink_metadata(folder) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        meta => meta?,
    };
    if !meta.is_dir() {
        return Ok(meta.blocks() * 512);
    }
    let mut all = 0;
    for entry in fs::read_dir(folder)? {
        all += bytes(&entry?.path())?;
    }
    Ok(all)
}

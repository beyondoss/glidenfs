//! The log on the guest's disk: the one commit of a change. Before its entry is
//! whole the change did not happen; after, it did.
//!
//! A queue of segment files, not a cache. Each is preallocated, written in
//! whole pages and unlinked once the server holds all of it durably, which
//! drops its dirty pages without writing them. No entry is ever flushed: the
//! page cache outlives the worker, and a guest that dies keeps a prefix. Only
//! what names the log, its owner and boot, is synced.
//!
//! The index (where each entry is, and which bytes of which file it holds) is
//! memory, rebuilt by reading the segments. How much the log may hold is
//! [`holder::call`](glidenfs_kernels::ownership::holder)'s to decide, not
//! this module's.
//!
//! The guest's disk may be full: [`no_room`]. Then no entry is made, and what
//! the log holds stays.
mod disk;
mod files;
mod format;

pub use disk::{Booted, client_name, folder, identity, keep_client_name, new_client_name, no_room};
pub use files::Plan;

use glidenfs_kernels::ownership::{
    Boot, GrantId, NodeId, OwnerId, Position,
    room::{Disk, takes},
};
use glidenfs_wire::{
    attr::Time,
    codec::Xdr,
    owner::Change,
    xdr::{Input, Output},
};
use std::{
    collections::{HashMap, VecDeque},
    fs::{File, OpenOptions},
    io,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::Arc,
};

/// The length of one segment. An entry never crosses one.
const SEGMENT: u64 = 8 << 20;
const SUFFIX: &str = "ring";
/// Where a segment's first entry is.
const PAGE: u64 = format::PAGE as u64;

/// One mount of the file system: FUSE's `unique` starts again at each.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Mount(pub u64);

/// What an entry says beside its change.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stamp {
    /// Its number in the log.
    pub position: Position,
    /// The guest boot that wrote it.
    pub boot: Boot,
    /// The mount that wrote it.
    pub mount: Mount,
    /// The FUSE request it answers.
    pub unique: u64,
    /// What that request is told: see the holder shell.
    pub result: u64,
    /// The grant it was made under.
    pub grant: GrantId,
    /// The node whose data or attributes it changes.
    pub node: NodeId,
    /// That node's size before this change.
    pub size_before: u64,
    /// The file has several names.
    pub linked: bool,
}

/// One entry read back.
#[derive(Debug)]
pub struct Entry {
    /// What it says of itself.
    pub stamp: Stamp,
    bytes: Vec<u8>,
}

impl Entry {
    /// When the program made the change, and what it was.
    pub fn change(&self) -> io::Result<(Time, Change<'_>)> {
        let mut input = Input(&self.bytes);
        let both = Time::decode(&mut input).and_then(|time| {
            let change = Change::decode(&mut input)?;
            input.end()?;
            Ok((time, change))
        });
        both.map_err(|_malformed| {
            io::Error::new(io::ErrorKind::InvalidData, "a whole entry does not decode")
        })
    }
}

/// What an entry leaving the log still has to say.
pub enum Leaving {
    /// A write, from what the index keeps: its data is not read back.
    Write {
        /// What it says of itself.
        stamp: Stamp,
        /// When the program made it.
        time: Time,
        /// The byte its data starts at.
        offset: u64,
        /// The byte its data ends before.
        end: u64,
    },
    /// Any other change, read back.
    Read(Entry),
}

/// What the index keeps of one entry.
#[derive(Clone, Copy, Debug)]
struct Meta {
    stamp: Stamp,
    /// The segment, by the position of its first entry.
    segment: u64,
    /// Where in it.
    at: u64,
    /// Header and change, without the padding.
    length: usize,
    /// When the program made it.
    time: Time,
    effect: files::Effect,
    /// The server keeps a file for it ([`Change::keeps`]).
    keeps: bool,
    /// What it takes of its grant's room ([`Change::takes`]).
    takes: Disk,
}

/// Where one entry is. It can be read without the log: a segment is never
/// written over, and one unlinked since stays readable through this.
pub struct Located {
    file: Arc<File>,
    at: u64,
    length: usize,
}

impl Located {
    /// Read the entry and check it is whole.
    pub fn read(&self) -> io::Result<Entry> {
        let mut bytes = vec![0; self.length];
        self.file.read_exact_at(&mut bytes, self.at)?;
        let Some((stamp, _)) = format::read(&bytes) else {
            let why = "an indexed entry is no longer whole";
            return Err(io::Error::new(io::ErrorKind::InvalidData, why));
        };
        bytes.drain(..format::HEADER);
        Ok(Entry { stamp, bytes })
    }
}

/// One owner's log.
pub struct Ring {
    folder: PathBuf,
    owner: OwnerId,
    /// The segments that hold an entry still wanted, oldest first, by the
    /// position of their first entry.
    segments: VecDeque<(u64, Arc<File>)>,
    /// Where the next entry goes in the newest.
    end: u64,
    /// The entries not yet released, oldest first, with no gap.
    entries: VecDeque<Meta>,
    /// Of each node, the entries that change its data.
    data: HashMap<NodeId, VecDeque<Position>>,
    /// How often entries have left.
    released: u64,
    /// Where the next entry is put together, kept so that none allocates.
    scratch: Vec<u8>,
    /// The boot to keep beside the log.
    boot: Option<Booted>,
    /// The owner and the boot are on disk.
    named: bool,
    /// The ids kept here are another machine's ([`Ring::disown`]).
    disowned: bool,
}

fn name(folder: &Path, first: u64) -> PathBuf {
    folder.join(format!("{first:016x}.{SUFFIX}"))
}

/// The segments of `folder`, oldest first.
fn found(folder: &Path) -> io::Result<Vec<u64>> {
    let mut all = Vec::new();
    let entries = match std::fs::read_dir(folder) {
        // Not made yet, for want of room.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(all),
        entries => entries?,
    };
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == SUFFIX)
            && let Some(first) = path.file_stem().and_then(|s| s.to_str())
            && let Ok(first) = u64::from_str_radix(first, 16)
        {
            all.push(first);
        }
    }
    all.sort_unstable();
    Ok(all)
}

impl Ring {
    /// Take up the log in `folder`, which ends before the first entry that is
    /// torn or missing; what lies past it is removed. An empty folder is an
    /// empty log.
    pub fn open(folder: &Path, owner: OwnerId) -> io::Result<Self> {
        let mut ring = Self {
            folder: folder.to_owned(),
            owner,
            segments: VecDeque::new(),
            end: PAGE,
            entries: VecDeque::new(),
            data: HashMap::new(),
            released: 0,
            scratch: Vec::new(),
            boot: None,
            named: false,
            disowned: disk::disowned(folder)?,
        };
        let mut over = false;
        for first in found(folder)? {
            // After the end, and after a gap, nothing counts.
            over = over || ring.next().is_some_and(|next| next.0 != first);
            over = over || !ring.scan(first)?;
            if over && ring.segments.back().is_none_or(|(at, _)| *at != first) {
                std::fs::remove_file(name(folder, first))?;
            }
        }
        Ok(ring)
    }

    /// Index the segment that starts at `first`. False: the log ends in it.
    fn scan(&mut self, first: u64) -> io::Result<bool> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(name(&self.folder, first))?;
        let length = file.metadata()?.len();
        let mut page = vec![0; format::PAGE];
        let read = file.read_at(&mut page, 0)?;
        if !format::check_segment(page.get(..read).unwrap_or_default(), self.owner)? {
            return Ok(false);
        }
        let mut at = PAGE;
        let mut expected = first;
        let whole_to_its_end = loop {
            if at >= length {
                break true;
            }
            let Some(bytes) = entry_at(&file, at, length - at)? else {
                // Zeros: the room left when the next segment was begun.
                let mut header = [0; format::HEADER];
                let read = file.read_at(&mut header, at)?;
                break header.iter().take(read).all(|byte| *byte == 0);
            };
            let Some((stamp, change)) = format::read(&bytes) else {
                break false;
            };
            if stamp.position.0 != expected {
                break false;
            }
            let (effect, taken) = files::Effect::of(change)?;
            self.index(stamp, first, at, bytes.len(), effect, takes(taken));
            expected += 1;
            at += (bytes.len() as u64).next_multiple_of(PAGE);
        };
        if expected == first {
            return Ok(false);
        }
        if !whole_to_its_end {
            crate::log(format_args!(
                "the log ends at a torn entry, position {expected}: it was not made"
            ));
            // What lies past a torn entry must not be read as one once new
            // entries end where it starts.
            file.set_len(at)?;
            match preallocate(&file) {
                // A write that finds no block says so then.
                Err(e) if no_room(&e) => crate::log(format_args!("no room for the log: {e}")),
                done => done?,
            }
        }
        self.segments.push_back((first, Arc::new(file)));
        self.end = at;
        Ok(whole_to_its_end)
    }

    fn index(
        &mut self,
        stamp: Stamp,
        segment: u64,
        at: u64,
        length: usize,
        (time, effect, keeps): (Time, files::Effect, bool),
        takes: Disk,
    ) {
        if effect.is_data() {
            let positions = self.data.entry(stamp.node).or_default();
            positions.push_back(stamp.position);
        }
        self.entries.push_back(Meta {
            stamp,
            segment,
            at,
            length,
            time,
            effect,
            keeps,
            takes,
        });
    }

    /// The position the next entry must have, if the log holds one.
    fn next(&self) -> Option<Position> {
        self.entries
            .back()
            .map(|m| Position(m.stamp.position.0 + 1))
    }

    /// The last entry's position, if the log holds one.
    pub fn last(&self) -> Option<Position> {
        self.entries.back().map(|m| m.stamp.position)
    }

    /// The boot of the last entry's writer, if the log holds one.
    pub fn latest_boot(&self) -> Option<Boot> {
        self.entries.back().map(|m| m.stamp.boot)
    }

    /// The owner id the log is under.
    pub fn owner(&self) -> OwnerId {
        self.owner
    }

    /// The stamps of the entries held, oldest first.
    pub fn stamps(&self) -> impl DoubleEndedIterator<Item = &Stamp> {
        self.entries.iter().map(|m| &m.stamp)
    }

    /// Of each entry held, oldest first, its stamp, how many bytes of data it
    /// writes, whether the server keeps a file for it, and what it takes of
    /// its grant's room.
    pub fn sizes(&self) -> impl Iterator<Item = (&Stamp, u64, bool, Disk)> {
        self.entries
            .iter()
            .map(|m| (&m.stamp, m.effect.counted(), m.keeps, m.takes))
    }

    /// Commit one change. When this returns it has happened.
    pub fn append(&mut self, stamp: Stamp, time: Time, change: &Change<'_>) -> io::Result<()> {
        if self.next().is_some_and(|next| next != stamp.position) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a position that is not the next",
            ));
        }
        let mut out = Output(std::mem::take(&mut self.scratch));
        let written = self.write(&mut out, stamp, time, change);
        self.scratch = out.0;
        written
    }

    /// Put the entry together in `out` and write it.
    fn write(
        &mut self,
        out: &mut Output,
        stamp: Stamp,
        time: Time,
        change: &Change<'_>,
    ) -> io::Result<()> {
        out.0.clear();
        out.0.resize(format::HEADER, 0);
        time.encode(out)
            .and_then(|()| change.encode(out))
            .map_err(|_malformed| {
                io::Error::new(io::ErrorKind::InvalidInput, "a change too long to log")
            })?;
        let length = out.0.len();
        let effect = files::Effect::written_as(change, length - format::HEADER);
        let keeps = change.keeps();
        let taken = takes(change.takes());
        format::seal(&stamp, &mut out.0)?;
        let pages = out.0.len() as u64;
        if self.segments.is_empty() || self.end + pages > SEGMENT {
            self.begin(stamp.position.0)?;
        }
        let Some((segment, file)) = self.segments.back() else {
            return Err(io::Error::other("no segment to write"));
        };
        file.write_all_at(&out.0, self.end)?;
        let (segment, at) = (*segment, self.end);
        self.end += pages;
        self.index(stamp, segment, at, length, (time, effect, keeps), taken);
        Ok(())
    }

    fn begin(&mut self, first: u64) -> io::Result<()> {
        let path = name(&self.folder, first);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        let made = preallocate(&file)
            .and_then(|()| file.write_all_at(&format::segment_header(self.owner), 0));
        if let Err(e) = made {
            // What it was given of its blocks goes back.
            std::fs::remove_file(&path)?;
            return Err(e);
        }
        self.segments.push_back((first, Arc::new(file)));
        self.end = PAGE;
        Ok(())
    }

    fn meta(&self, position: Position) -> Option<&Meta> {
        let first = self.entries.front()?.stamp.position.0;
        let at = usize::try_from(position.0.checked_sub(first)?).ok()?;
        self.entries.get(at)
    }

    fn file(&self, segment: u64) -> io::Result<&Arc<File>> {
        let found = self.segments.iter().find(|(first, _)| *first == segment);
        found
            .map(|(_, file)| file)
            .ok_or_else(|| io::Error::other("the index names a segment that has gone"))
    }

    /// Where the entry at `position` is, if the log holds it.
    pub fn locate(&self, position: Position) -> io::Result<Option<Located>> {
        let Some(meta) = self.meta(position) else {
            return Ok(None);
        };
        Ok(Some(Located {
            file: Arc::clone(self.file(meta.segment)?),
            at: meta.at,
            length: meta.length,
        }))
    }

    /// The entry at `position`, if the log holds it.
    pub fn entry(&self, position: Position) -> io::Result<Option<Entry>> {
        let found = self.locate(position)?;
        found.map(|found| found.read()).transpose()
    }

    /// What the entry at `position` says as it leaves, if the log holds it.
    pub fn leaving(&self, position: Position) -> io::Result<Option<Leaving>> {
        if let Some(meta) = self.meta(position)
            && let files::Effect::Write { offset, length, .. } = meta.effect
        {
            return Ok(Some(Leaving::Write {
                stamp: meta.stamp,
                time: meta.time,
                offset,
                end: offset.saturating_add(length as u64),
            }));
        }
        Ok(self.entry(position)?.map(Leaving::Read))
    }

    /// The entry that request `unique` of this boot and mount wrote, if it
    /// wrote one that is still held.
    pub fn answered(&self, boot: Boot, mount: Mount, unique: u64) -> Option<Stamp> {
        let mut newest_first = self.entries.iter().rev().map(|m| m.stamp);
        newest_first.find(|s| s.boot == boot && s.mount == mount && s.unique == unique)
    }

    /// The files that will keep this log if it is lost, as a pattern.
    pub fn aside(&self) -> PathBuf {
        self.folder.join(format!("*.lost-{:032x}", self.owner.0))
    }

    /// What this log was lost with is kept beside it, and a new one begins
    /// under a new owner id: the server may still get an old change under the
    /// old one. Returns the new id.
    /// Only the latest lost log is kept: a disk that fills with them would
    /// stop the next one.
    pub fn set_aside(&mut self) -> io::Result<OwnerId> {
        let lost = format!("lost-{:032x}", self.owner.0);
        for entry in std::fs::read_dir(&self.folder)? {
            let path = entry?.path();
            let suffix = path.extension().and_then(|e| e.to_str());
            // This owner's own are what a death during this left behind.
            if suffix.is_some_and(|s| s.starts_with("lost-") && s != lost) {
                std::fs::remove_file(path)?;
            }
        }
        // Beside the new one under another suffix: no folder to make on a disk
        // that may be full.
        // Newest first, so that what a death leaves behind is a prefix.
        while let Some((first, _)) = self.segments.pop_back() {
            let from = name(&self.folder, first);
            std::fs::rename(&from, from.with_extension(&lost))?;
        }
        self.entries.clear();
        self.data.clear();
        self.released += 1;
        self.end = PAGE;
        self.owner = disk::new_identity(&self.folder, Some(self.owner))?;
        self.disowned = false;
        Ok(self.owner)
    }

    /// The owner id set aside whose grants the server has not all got back.
    pub fn spent(&self) -> io::Result<Option<OwnerId>> {
        disk::spent(&self.folder)
    }

    /// This machine is a copy: no id it has now is said again.
    pub fn disown(&mut self) -> io::Result<()> {
        disk::disown(&self.folder, self.owner)?;
        self.disowned = true;
        Ok(())
    }

    /// Whether the ids kept here are another machine's.
    pub fn disowned(&self) -> bool {
        self.disowned
    }

    /// The server has back every grant it gave `owner`.
    pub fn returned(&self, owner: OwnerId) -> io::Result<()> {
        disk::returned(&self.folder, owner)
    }

    /// Forget every entry and take a new owner id: the server holds nothing of
    /// this log that is still wanted.
    pub fn begin_again(&mut self) -> io::Result<OwnerId> {
        // Newest first, so that what a death leaves behind is a prefix.
        while let Some((first, _)) = self.segments.pop_back() {
            std::fs::remove_file(name(&self.folder, first))?;
        }
        self.entries.clear();
        self.data.clear();
        self.released += 1;
        self.end = PAGE;
        self.owner = disk::new_identity(&self.folder, None)?;
        self.disowned = false;
        Ok(self.owner)
    }

    /// The server holds everything up to `upto` durably: forget those entries,
    /// and unlink each segment that has none left.
    pub fn release(&mut self, upto: Position) -> io::Result<()> {
        while let Some(meta) = self.entries.front().copied()
            && meta.stamp.position <= upto
        {
            self.entries.pop_front();
            self.released += 1;
            if let Some(positions) = self.data.get_mut(&meta.stamp.node) {
                while positions.front().is_some_and(|p| *p <= upto) {
                    positions.pop_front();
                }
                if positions.is_empty() {
                    self.data.remove(&meta.stamp.node);
                }
            }
        }
        let wanted = self.entries.front().map(|m| m.segment);
        while let Some((first, _)) = self.segments.front()
            && wanted.is_none_or(|wanted| *first < wanted)
        {
            std::fs::remove_file(name(&self.folder, *first))?;
            self.segments.pop_front();
        }
        Ok(())
    }
}

/// The whole entry at `at`, if one starts there and fits in `most` bytes.
fn entry_at(file: &File, at: u64, most: u64) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; format::HEADER];
    if most < header.len() as u64 {
        return Ok(None);
    }
    file.read_exact_at(&mut header, at)?;
    let Some(length) = format::length(&header, most) else {
        return Ok(None);
    };
    let mut bytes = vec![0; length];
    file.read_exact_at(&mut bytes, at)?;
    Ok(Some(bytes))
}

/// Give a segment all its blocks now, so that a write does not allocate.
fn preallocate(file: &File) -> io::Result<()> {
    let flags = rustix::fs::FallocateFlags::empty();
    Ok(rustix::fs::fallocate(file, flags, 0, SEGMENT)?)
}

#[cfg(test)]
mod tests;

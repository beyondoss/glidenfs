//! The guest's disk may be full. What the log needs before it is used, and the
//! one test of whether an error says there is no room for it.
use super::{PAGE, Ring, SEGMENT, preallocate};
use crate::log;
use glidenfs_kernels::ownership::{Boot, OwnerId};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::unix::fs::FileExt,
    path::Path,
};

/// The file of the owner id, in the ring's folder.
const IDENTITY: &str = "owner";
/// The file that numbers the guest's boots.
const BOOT: &str = "boot";
/// The file [`Ring::room`] tries a segment's room with.
const PROBE: &str = "room";
/// The longest entry: a write of the FUSE `max_write` with its header.
const LARGEST: u64 = (1 << 20) + 2 * PAGE;

/// Whether `e` says the guest's disk has no room, in blocks, inodes or quota.
/// Never a word about the volume.
pub fn no_room(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    )
}

/// Write a record of 16 bytes over itself: a file that has its block needs no
/// more, and one page is written whole or not at all when a worker dies.
fn keep(path: &Path, record: [u8; 16]) -> io::Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    file.write_all_at(&record, 0)
}

/// [`keep`], or carry on without: [`Ring::room`] keeps it before the log is
/// used.
fn keep_if_room(path: &Path, record: [u8; 16]) -> io::Result<()> {
    match keep(path, record) {
        Err(e) if no_room(&e) => {
            log(format_args!("{}: not kept yet: {e}", path.display()));
            Ok(())
        }
        done => done,
    }
}

/// What `path` holds; `None` if it was never written.
fn kept(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(found) => Ok((!found.is_empty()).then_some(found)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Make the ring's folder, if the disk has room for one.
pub fn folder(folder: &Path) -> io::Result<()> {
    match std::fs::create_dir_all(folder) {
        Err(e) if no_room(&e) => {
            log(format_args!("no folder for the log yet: {e}"));
            Ok(())
        }
        done => done,
    }
}

/// The owner id kept in `folder`; `first` if it has none.
pub fn identity(folder: &Path, first: OwnerId) -> io::Result<OwnerId> {
    let path = folder.join(IDENTITY);
    let Some(found) = kept(&path)? else {
        keep_if_room(&path, first.0.to_le_bytes())?;
        return Ok(first);
    };
    let bytes = found
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "an owner id of another length"))?;
    Ok(OwnerId(u128::from_le_bytes(bytes)))
}

/// Replace the owner id of `folder` with a fresh one.
pub(super) fn new_identity(folder: &Path) -> io::Result<OwnerId> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    keep(&folder.join(IDENTITY), bytes)?;
    Ok(OwnerId(u128::from_le_bytes(bytes)))
}

/// This boot of the guest, as the log's folder numbers it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Booted {
    /// A name no other boot has.
    pub name: u64,
    /// Rises at every boot the folder has seen.
    pub number: Boot,
}

impl Booted {
    fn record(self) -> [u8; 16] {
        let mut record = [0; 16];
        let both = [self.name.to_le_bytes(), self.number.0.to_le_bytes()];
        for (to, from) in record.iter_mut().zip(both.into_iter().flatten()) {
            *to = from;
        }
        record
    }

    /// The boot that the file `id` names, numbered in `folder`.
    pub fn of(folder: &Path, id: &Path) -> io::Result<Self> {
        let name = std::fs::read_to_string(id)?;
        let hash = blake3::hash(name.trim().as_bytes());
        let name = hash
            .as_bytes()
            .first_chunk()
            .map_or(0, |b| u64::from_le_bytes(*b));
        let file = folder.join(BOOT);
        let before = kept(&file)?.and_then(|found| {
            let (last, number) = found.first_chunk::<16>()?.split_at(8);
            Some(Self {
                name: u64::from_le_bytes(last.try_into().ok()?),
                number: Boot(u64::from_le_bytes(number.try_into().ok()?)),
            })
        });
        if let Some(before) = before
            && before.name == name
        {
            return Ok(before);
        }
        let number = Boot(before.map_or(1, |before| before.number.0 + 1));
        let now = Self { name, number };
        keep_if_room(&file, now.record())?;
        Ok(now)
    }
}

impl Ring {
    /// The boot this log is written in, to be on disk before the log is used.
    pub fn booted(&mut self, boot: Booted) {
        self.boot = Some(boot);
    }

    /// Whether the log can take the next entry, however long: what names it is
    /// on disk, and a segment has or can be given the room.
    pub fn room(&mut self) -> io::Result<bool> {
        match self.make_room() {
            Ok(()) => Ok(true),
            Err(e) if no_room(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn make_room(&self) -> io::Result<()> {
        std::fs::create_dir_all(&self.folder)?;
        keep(&self.folder.join(IDENTITY), self.owner.0.to_le_bytes())?;
        if let Some(boot) = self.boot {
            keep(&self.folder.join(BOOT), boot.record())?;
        }
        if !self.segments.is_empty() && self.end + LARGEST <= SEGMENT {
            return Ok(());
        }
        let probe = self.folder.join(PROBE);
        let tried = File::create(&probe).and_then(|file| preallocate(&file));
        match std::fs::remove_file(&probe) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => tried,
        }
    }
}

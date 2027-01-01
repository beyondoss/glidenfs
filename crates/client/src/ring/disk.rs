//! The guest's disk may be full. What the log needs before it is used, and the
//! one test of whether an error says there is no room for it.
use super::{Mount, PAGE, Ring, SEGMENT, format, preallocate};
use crate::log;
use glidenfs_kernels::ownership::{
    Boot, OwnerId,
    holder::{Mounted, boot_number},
};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::unix::fs::FileExt,
    path::Path,
};

/// The file of the owner id, in the ring's folder: the id, and after it the
/// one given up whose grants the server may still have, zero for none.
const IDENTITY: &str = "owner";
/// Where the id given up is in it.
const SPENT: u64 = 16;
/// The file of the name a copy of a machine took at the server.
const CLIENT: &str = "client";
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

fn sync_folder(folder: &Path) -> io::Result<()> {
    File::open(folder)?.sync_all()
}

/// Write a record over the start of its file, or at `at`, and put it on disk: a
/// file that has its block needs no more, and one sector is written whole or
/// not at all.
///
/// Unlike the log, what names it must outlive a power cut before the log is
/// used: under another owner, or an older boot number, the server refuses what
/// the log still holds. So once when a worker takes the log up, never per call.
fn keep(folder: &Path, file: &str, record: &[u8]) -> io::Result<()> {
    keep_at(folder, file, 0, record)
}

fn keep_at(folder: &Path, file: &str, at: u64, record: &[u8]) -> io::Result<()> {
    let kept = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(folder.join(file))?;
    kept.write_all_at(record, at)?;
    kept.sync_data()?;
    sync_folder(folder)
}

/// [`keep`], or carry on without: [`Ring::keep_names`] keeps it before it is
/// used. A folder that found no inode is not there.
fn keep_if_room(folder: &Path, file: &str, record: &[u8]) -> io::Result<()> {
    match keep(folder, file, record) {
        Err(e) if no_room(&e) || e.kind() == io::ErrorKind::NotFound => {
            let path = folder.join(file);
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

/// The owner the oldest segment of the log in `folder` names.
fn logged_owner(folder: &Path) -> io::Result<Option<OwnerId>> {
    let Some(&first) = super::found(folder)?.first() else {
        return Ok(None);
    };
    let mut page = Vec::new();
    File::open(super::name(folder, first))?
        .take(format::PAGE as u64)
        .read_to_end(&mut page)?;
    Ok(format::segment_owner(&page))
}

/// The owner id kept in `folder`. With none kept it is the log's, so that what
/// is logged is never another's; `first` if there is no log either.
pub fn identity(folder: &Path, first: OwnerId) -> io::Result<OwnerId> {
    let owner = match owners(folder)? {
        Some((owner, _)) => owner,
        None => logged_owner(folder)?.unwrap_or(first),
    };
    // Kept again: the worker that wrote it may have died before its sync.
    keep_if_room(folder, IDENTITY, &owner.0.to_le_bytes())?;
    Ok(owner)
}

/// The name `folder`'s machine took at the server, if it is a copy.
pub fn client_name(folder: &Path) -> io::Result<Option<[u8; 16]>> {
    let Some(found) = kept(&folder.join(CLIENT))? else {
        return Ok(None);
    };
    let found = found.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "a client name of another length",
        )
    })?;
    Ok(Some(found))
}

/// A name no other machine has.
pub fn new_client_name() -> io::Result<[u8; 16]> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Keep `name` in `folder` as this copy's, if the disk has room.
pub fn keep_client_name(folder: &Path, name: &[u8; 16]) -> io::Result<()> {
    keep_if_room(folder, CLIENT, name)
}

/// The owner id kept in `folder`, and the one given up there.
fn owners(folder: &Path) -> io::Result<Option<(OwnerId, Option<OwnerId>)>> {
    let Some(found) = kept(&folder.join(IDENTITY))? else {
        return Ok(None);
    };
    let (ids, rest) = found.as_chunks::<16>();
    let id = |bytes: &[u8; 16]| OwnerId(u128::from_le_bytes(*bytes));
    match ids {
        [owner] if rest.is_empty() => Ok(Some((id(owner), None))),
        [owner, spent] if rest.is_empty() => {
            let spent = Some(id(spent)).filter(|spent| spent.0 != 0);
            Ok(Some((id(owner), spent)))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "an owner id of another length",
        )),
    }
}

/// The owner id of `folder` that was given up and whose grants the server has
/// not yet all got back. It outlives the worker that gave it up.
pub(super) fn spent(folder: &Path) -> io::Result<Option<OwnerId>> {
    let owners = owners(folder)?;
    Ok(owners.and_then(|(owner, spent)| spent.filter(|spent| *spent != owner)))
}

/// Whether the ids in `folder` are another machine's ([`disown`]).
pub(super) fn disowned(folder: &Path) -> io::Result<bool> {
    let owners = owners(folder)?;
    Ok(owners.is_some_and(|(owner, spent)| spent == Some(owner)))
}

/// This machine is a copy, and `owner` and whatever was given up before it are
/// the original's: nothing is ever said under them again. Written as `owner`
/// given up for itself, in one write of the record that holds them, until
/// [`new_identity`] replaces it.
pub(super) fn disown(folder: &Path, owner: OwnerId) -> io::Result<()> {
    std::fs::create_dir_all(folder)?;
    keep(folder, IDENTITY, &[owner.0.to_le_bytes(); 2].concat())
}

/// The server has back every grant it gave `owner`.
pub(super) fn returned(folder: &Path, owner: OwnerId) -> io::Result<()> {
    if spent(folder)? != Some(owner) {
        return Ok(());
    }
    keep_at(folder, IDENTITY, SPENT, &[0; 16])
}

/// Replace the owner id of `folder` with a fresh one. `held`: the old id, if
/// the server may still have grants of it. It is written with the new one, in
/// one write. One already noted there stays: no id made after it was ever
/// said to the server. Of a folder [`disown`]ed, nothing is noted.
pub(super) fn new_identity(folder: &Path, held: Option<OwnerId>) -> io::Result<OwnerId> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    // The segments that left are gone on disk before the new name is.
    sync_folder(folder)?;
    let note = if disowned(folder)? {
        Some(OwnerId(0))
    } else {
        match held {
            Some(held) => Some(spent(folder)?.unwrap_or(held)),
            None => None,
        }
    };
    match note {
        Some(note) => {
            let record = [bytes, note.0.to_le_bytes()].concat();
            keep(folder, IDENTITY, &record)?;
        }
        None => keep(folder, IDENTITY, &bytes)?,
    }
    Ok(OwnerId(u128::from_le_bytes(bytes)))
}

/// This mount in this boot of the guest, as the log's folder numbers it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Booted {
    /// A name no other boot has: the NFS client's verifier.
    pub name: u64,
    mount: Mount,
    /// Rises at every boot and every new mount the folder has seen.
    pub number: Boot,
}

/// The boot's name, the mount's and the number.
const RECORD: usize = 24;

impl Booted {
    fn record(self) -> [u8; RECORD] {
        let mut record = [0; RECORD];
        let all = [self.name, self.mount.0, self.number.0].map(u64::to_le_bytes);
        for (to, from) in record.iter_mut().zip(all.into_iter().flatten()) {
            *to = from;
        }
        record
    }

    /// The boot that the file `id` names and the mount `mount`, numbered in
    /// `folder` ([`boot_number`]), whose log's latest entry is of the number
    /// `logged`.
    pub fn of(folder: &Path, id: &Path, mount: Mount, logged: Option<Boot>) -> io::Result<Self> {
        let name = std::fs::read_to_string(id)?;
        let name = crate::hash64(name.trim().as_bytes());
        let before = kept(&folder.join(BOOT))?.and_then(|found| {
            let (boot, rest) = found.split_first_chunk::<8>()?;
            let (mount, rest) = rest.split_first_chunk::<8>()?;
            let at = Mounted {
                boot: u64::from_le_bytes(*boot),
                mount: u64::from_le_bytes(*mount),
            };
            let number = u64::from_le_bytes(*rest.first_chunk::<8>()?);
            Some((at, Boot(number)))
        });
        let at = Mounted {
            boot: name,
            mount: mount.0,
        };
        let now = Self {
            name,
            mount,
            number: boot_number(before, at, logged),
        };
        keep_if_room(folder, BOOT, &now.record())?;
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

    /// Put the owner and the boot number on disk, if they are not there yet.
    /// Until this succeeds neither may be used: a later mount could take the
    /// same number again, and the server would take it for this one.
    pub fn keep_names(&mut self) -> io::Result<()> {
        if !self.named {
            std::fs::create_dir_all(&self.folder)?;
            keep(&self.folder, IDENTITY, &self.owner.0.to_le_bytes())?;
            if let Some(boot) = self.boot {
                keep(&self.folder, BOOT, &boot.record())?;
            }
            self.named = true;
        }
        Ok(())
    }

    fn make_room(&mut self) -> io::Result<()> {
        self.keep_names()?;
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

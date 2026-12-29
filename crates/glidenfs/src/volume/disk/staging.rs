//! The record of the private names of the tree (`STAGED_PREFIX`): an empty
//! file in the server's own directory for each name being staged at one time,
//! whose attribute holds the folder's handle and the name. Recording is one
//! `fsetxattr` on a file held open. A slot is used again once its name has
//! been renamed or removed, so there are never more files than names staged at
//! once, and what a free slot still says names nothing: no private name is
//! ever drawn twice.
//!
//! No flush. The attribute is set before the name is made, and ext4 commits
//! changes of metadata in the order they were made: after a power cut a staged
//! name that is there has its record.
use super::*;
use crate::identity::{As, Identity};
use crate::sync::{Rank, Ranked};
use std::{collections::HashMap, sync::OnceLock};

const FOLDER: &str = ".glidenfs-staged";
const RECORD: &str = "user.glidenfs.staged";
/// The most names staged and not yet renamed or removed. Far above the threads
/// that create; only names that could not be removed add up to it.
const SLOTS: usize = 4096;
/// The private directory keeps everyone out. Within it, any identity the
/// server acts as may record through a slot it already holds, with no switch.
const SLOT_MODE: Mode = Mode::RUSR
    .union(Mode::WUSR)
    .union(Mode::WGRP)
    .union(Mode::WOTH);

#[derive(Default)]
struct Slots {
    free: Vec<File>,
    /// By the name each one records.
    busy: HashMap<Vec<u8>, File>,
    /// Slot files are named below this.
    made: usize,
    /// Numbers below `made` whose file could not be made.
    spare: Vec<usize>,
}

pub(in crate::volume) struct Staging {
    private: File,
    /// Made at the first start that has room for it, or the first create.
    folder: OnceLock<File>,
    slots: Ranked<Slots>,
}

impl Staging {
    pub(in crate::volume) fn new(private: &File) -> io::Result<Self> {
        Ok(Self {
            private: private.try_clone()?,
            folder: OnceLock::new(),
            slots: Ranked::new(Rank::Leaf, Slots::default()),
        })
    }

    fn folder(&self) -> io::Result<&File> {
        if let Some(folder) = self.folder.get() {
            return Ok(folder);
        }
        let folder = AsPrivate::private().run(|| -> io::Result<File> {
            match fs::mkdirat(&self.private, FOLDER, Mode::RWXU) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            Ok(fs::openat(&self.private, FOLDER, flags, Mode::empty())?.into())
        })?;
        Ok(self.folder.get_or_init(|| folder))
    }

    fn slot(&self, number: usize, flags: OFlags) -> io::Result<File> {
        let folder = self.folder()?;
        AsPrivate::private().run(|| {
            let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let name = number.to_string();
            let file = fs::openat(folder, name, flags, SLOT_MODE)?;
            // The mode asked, whatever the umask.
            fs::fchmod(&file, SLOT_MODE)?;
            Ok(file.into())
        })
    }

    fn number(&self) -> io::Result<usize> {
        let mut slots = crate::sync::lock_io(&self.slots)?;
        if let Some(number) = slots.spare.pop() {
            return Ok(number);
        }
        if slots.made == SLOTS {
            return Err(rustix::io::Errno::NOSPC.into());
        }
        let number = slots.made;
        slots.made = number.saturating_add(1);
        Ok(number)
    }

    /// A slot file nothing is in. A file already there is one of an earlier
    /// run that this start did not read: its record stays.
    fn new_slot(&self) -> io::Result<File> {
        loop {
            let number = self.number()?;
            match self.slot(number, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL) {
                Ok(slot) => return Ok(slot),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    crate::sync::lock_io(&self.slots)?.spare.push(number);
                    return Err(e);
                }
            }
        }
    }

    /// Record that `name` is about to be made in the folder `dir` names. It
    /// runs as `who`, the identity that makes the name.
    pub(in crate::volume) fn note<I: Identity>(
        &self,
        who: &As<I>,
        dir: &[u8],
        name: &[u8],
    ) -> io::Result<()> {
        let free = crate::sync::lock_io(&self.slots)?.free.pop();
        let slot = match free {
            Some(slot) => slot,
            None => self.new_slot()?,
        };
        let mut value = Vec::with_capacity(dir.len().saturating_add(name.len()).saturating_add(1));
        value.push(u8::try_from(dir.len()).map_err(io::Error::other)?);
        value.extend_from_slice(dir);
        value.extend_from_slice(name);
        let set = who.run(|| fs::fsetxattr(&slot, RECORD, &value, fs::XattrFlags::empty()));
        let mut slots = crate::sync::lock_io(&self.slots)?;
        match set {
            Ok(()) => {
                slots.busy.insert(name.to_vec(), slot);
                Ok(())
            }
            Err(e) => {
                slots.free.push(slot);
                Err(e.into())
            }
        }
    }

    /// `name` was renamed or removed: its slot is free. No system call.
    pub(in crate::volume) fn forget(&self, name: &[u8]) {
        if let Ok(mut slots) = crate::sync::lock_io(&self.slots)
            && let Some(slot) = slots.busy.remove(name)
        {
            slots.free.push(slot);
        }
    }

    /// Read one slot an earlier run left: taken if it records a name.
    fn read(&self, number: usize) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
        let file = self.slot(number, OFlags::RDWR)?;
        let mut value = [0; 512];
        let length = AsPrivate::private().run(|| fs::fgetxattr(&file, RECORD, &mut value));
        let record = match length {
            Ok(length) => value.get(..length).and_then(|value| {
                let (&dir, rest) = value.split_first()?;
                let (dir, name) = rest.split_at_checked(usize::from(dir))?;
                Some((dir.to_vec(), name.to_vec()))
            }),
            Err(rustix::io::Errno::NODATA) => None,
            Err(e) => return Err(e.into()),
        };
        let mut slots = crate::sync::lock_io(&self.slots)?;
        slots.made = slots.made.max(number.saturating_add(1));
        match &record {
            Some((_, name)) => {
                slots.busy.insert(name.clone(), file);
            }
            None => slots.free.push(file),
        }
        Ok(record)
    }

    /// Read the slots an earlier run left, before anything is staged: every
    /// recorded folder handle and name. Each stays taken until [`Self::forget`].
    pub(in crate::volume) fn recorded(&self) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let folder = self.folder()?;
        let numbers: Vec<usize> = AsPrivate::private().run(|| -> io::Result<_> {
            let mut numbers = Vec::new();
            for entry in fs::Dir::read_from(folder)? {
                let entry = entry?;
                let name = entry.file_name().to_str().ok();
                numbers.extend(name.and_then(|name| name.parse::<usize>().ok()));
            }
            Ok(numbers)
        })?;
        let mut found = Vec::new();
        for number in numbers {
            match self.read(number) {
                Ok(Some(record)) => found.push(record),
                Ok(None) => {}
                Err(e) => crate::report::report(format_args!(
                    "staged slot {number} not read, its record stays: {e}"
                )),
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volume::ext4::Ext4;

    // Kept: a start that could not read the slots cannot be made over the
    // wire.
    #[test]
    fn a_slot_this_start_did_not_read_is_never_written_over() -> io::Result<()> {
        let disk = Ext4::new()?;
        let private = File::open(disk.export())?;
        let who = AsServer::server();
        Staging::new(&private)?.note(&who, b"dir", b"earlier")?;
        let unread = Staging::new(&private)?;
        unread.note(&who, b"dir", b"later")?;
        let mut found = Staging::new(&private)?.recorded()?;
        found.sort();
        let record = |name: &[u8]| (b"dir".to_vec(), name.to_vec());
        assert_eq!(found, [record(b"earlier"), record(b"later")]);
        Ok(())
    }
}

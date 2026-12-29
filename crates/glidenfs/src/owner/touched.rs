//! The files an owner's writes went to that no sync has covered, and how they
//! are written out. A sync starts the write-out of all of them, waits for all,
//! then moves the owner's mark and syncs that one file. On ext4 with
//! `data=ordered` (a store in another mode is refused at start) the journal
//! commits in order: the mark's commit carries every earlier name, mode and
//! size, and its cache flush the data already written. The mark must lie on
//! the file system of the export.
use crate::{
    account::Data,
    core::ObjectId,
    sync::{Rank, Ranked},
};
use std::{
    collections::HashMap,
    fs::File,
    io,
    ops::Deref,
    os::fd::{AsFd, BorrowedFd},
    sync::Arc,
};

/// The most files held open for one owner. A write to one more writes these
/// out first.
pub(crate) const HELD: usize = 64;

/// A file an owner's writes went to. Its descriptor's charge is given back
/// only when the last holder of the file drops it, so none is ever open
/// uncharged.
pub(crate) struct Written {
    file: File,
    /// A write-out of the file failed and no sync of its owner has been told:
    /// the kernel answers a failed write-out once, to whoever asked. Locked
    /// while the file is written out.
    lost: Ranked<bool>,
    _charge: Data,
}

impl Written {
    pub(super) fn new(file: File, charge: Data) -> Arc<Self> {
        Arc::new(Self {
            file,
            lost: Ranked::new(Rank::Leaf, false),
            _charge: charge,
        })
    }

    pub(super) fn start(&self) {
        if let Ok(mut lost) = self.lost.lock() {
            *lost |= glidenfs_writeout::start(&self.file).is_err();
        }
    }

    /// Wait for the file's pages. An error stays until [`Written::told`].
    pub(super) fn wait(&self) -> io::Result<()> {
        let mut lost = self
            .lost
            .lock()
            .map_err(|_poisoned| io::Error::other("a written file's lock"))?;
        if let Err(e) = glidenfs_writeout::wait(&self.file) {
            *lost = true;
            return Err(e);
        }
        if *lost {
            return Err(io::Error::other("an earlier write-out of the file failed"));
        }
        Ok(())
    }

    pub(crate) fn descriptor(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }

    /// Whether a sync is still to be told of a failed write-out.
    pub(super) fn unheard(&self) -> io::Result<bool> {
        self.lost
            .lock()
            .map(|lost| *lost)
            .map_err(|_poisoned| io::Error::other("a written file's lock"))
    }

    /// The same open file description in the server that took over, charged
    /// anew.
    pub(super) fn adopted(file: File, lost: bool, charge: Data) -> Arc<Self> {
        Arc::new(Self {
            file,
            lost: Ranked::new(Rank::Leaf, lost),
            _charge: charge,
        })
    }

    /// The owner's sync has failed for what was lost.
    pub(super) fn told(&self) {
        if let Ok(mut lost) = self.lost.lock() {
            *lost = false;
        }
    }
}

impl Deref for Written {
    type Target = File;

    fn deref(&self) -> &File {
        &self.file
    }
}

/// Each file, opened before its first write so that a failed write-out is
/// reported to it, and the position of its last write.
#[derive(Default)]
pub(super) struct Touched(HashMap<ObjectId, Held>);

struct Held {
    file: Arc<Written>,
    at: u64,
}

/// A held file nothing but the table refers to, as it was found.
pub(super) struct Idle {
    pub(super) id: ObjectId,
    at: u64,
    pub(super) file: Arc<Written>,
}

impl Touched {
    /// Change `at` writes to `id`: the file, if it is held already.
    pub(super) fn again(&mut self, id: ObjectId, at: u64) -> Option<Arc<Written>> {
        self.0.get_mut(&id).map(|held| {
            held.at = at;
            Arc::clone(&held.file)
        })
    }

    pub(super) fn hold(&mut self, id: ObjectId, file: Arc<Written>, at: u64) {
        self.0.insert(id, Held { file, at });
    }

    /// Each file with the position of its last write.
    pub(super) fn held(&self) -> impl Iterator<Item = (ObjectId, u64, &Arc<Written>)> {
        self.0.iter().map(|(id, held)| (*id, held.at, &held.file))
    }

    pub(super) fn full(&self) -> bool {
        self.0.len() >= HELD
    }

    pub(super) fn files(&self) -> Vec<(ObjectId, Arc<Written>)> {
        self.0
            .iter()
            .map(|(id, held)| (*id, Arc::clone(&held.file)))
            .collect()
    }

    /// The files no write and no sync is using.
    pub(super) fn idle(&self) -> impl Iterator<Item = Idle> {
        self.0
            .iter()
            .filter(|(_, held)| Arc::strong_count(&held.file) == 1)
            .map(|(id, held)| Idle {
                id: *id,
                at: held.at,
                file: Arc::clone(&held.file),
            })
    }

    /// `idle` is written out: close it, unless it was written again or is in
    /// use since.
    pub(super) fn close(&mut self, idle: Idle) {
        let same = self.0.get(&idle.id).is_some_and(|held| {
            // The table's reference and the one in `idle`.
            held.at == idle.at && Arc::strong_count(&held.file) == 2
        });
        if same {
            self.0.remove(&idle.id);
        }
    }

    /// Everything up to `upto` is written out: a file written again since
    /// stays.
    pub(super) fn written(&mut self, upto: u64) {
        self.0.retain(|_, held| held.at > upto);
    }
}

/// Write out `files`: all are started before any is waited for, and all are
/// waited for.
pub(super) fn write_out(files: &[Arc<Written>]) -> io::Result<()> {
    files.iter().for_each(|file| file.start());
    let mut all = Ok(());
    for file in files {
        all = all.and(file.wait());
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::Account;

    // Kept: what a sync may forget is a race between a sync and a write that
    // no wire test can time.
    #[test]
    #[allow(
        clippy::unreachable,
        reason = "one byte is a handle, and the pool is empty"
    )]
    fn a_file_written_during_a_sync_is_kept() -> io::Result<()> {
        let id = |byte| ObjectId::new(&[byte]).unwrap_or_else(|| unreachable!());
        let mut touched = Touched::default();
        let account = Account::solo().unwrap_or_else(|| unreachable!());
        for (byte, at) in [(1, 4), (2, 5)] {
            let charge = account.data().unwrap_or_else(|| unreachable!());
            let file = Written::new(File::open("/dev/null")?, charge);
            touched.hold(id(byte), file, at);
        }
        assert!(touched.again(id(1), 7).is_some());
        touched.written(5);
        assert!(touched.again(id(1), 8).is_some());
        assert!(touched.again(id(2), 9).is_none());
        Ok(())
    }
}

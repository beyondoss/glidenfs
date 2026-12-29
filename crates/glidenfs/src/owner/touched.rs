//! The files an owner's writes went to that no sync has covered, and how they
//! are written out. A sync starts the write-out of all of them, waits for all,
//! then moves the owner's mark and syncs that one file. On ext4 with
//! `data=ordered` (a store in another mode is refused at start) the journal
//! commits in order: the mark's commit carries every earlier name, mode and
//! size, and its cache flush the data already written. The mark must lie on
//! the file system of the export.
use crate::{account::Data, core::ObjectId};
use std::{collections::HashMap, fs::File, io, sync::Arc};

/// The most files held open for one owner. A write to one more writes these
/// out first, and so does one the volume has no descriptor for: an owner then
/// holds one file, which nothing was charged for.
pub(crate) const HELD: usize = 64;

/// Each file, opened before its first write so that a failed write-out is
/// reported to it, and the position of its last write.
#[derive(Default)]
pub(super) struct Touched(HashMap<ObjectId, Held>);

struct Held {
    file: Arc<File>,
    at: u64,
    _charge: Option<Data>,
}

impl Touched {
    /// Change `at` writes to `id`: the file, if it is held already.
    pub(super) fn again(&mut self, id: ObjectId, at: u64) -> Option<Arc<File>> {
        self.0.get_mut(&id).map(|held| {
            held.at = at;
            Arc::clone(&held.file)
        })
    }

    pub(super) fn hold(&mut self, id: ObjectId, file: Arc<File>, at: u64, charge: Option<Data>) {
        let held = Held {
            file,
            at,
            _charge: charge,
        };
        self.0.insert(id, held);
    }

    pub(super) fn any(&self) -> bool {
        !self.0.is_empty()
    }

    pub(super) fn full(&self) -> bool {
        self.0.len() >= HELD
    }

    pub(super) fn files(&self) -> Vec<Arc<File>> {
        self.0.values().map(|held| Arc::clone(&held.file)).collect()
    }

    /// Everything up to `upto` is written out: a file written again since
    /// stays.
    pub(super) fn written(&mut self, upto: u64) {
        self.0.retain(|_, held| held.at > upto);
    }
}

/// Write out `files`: all are started before any is waited for.
pub(super) fn write_out(files: &[Arc<File>]) -> io::Result<()> {
    files.iter().try_for_each(glidenfs_writeout::start)?;
    files.iter().try_for_each(glidenfs_writeout::wait)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Kept: what a sync may forget is a race between a sync and a write that
    // no wire test can time.
    #[test]
    #[allow(clippy::unreachable, reason = "one byte is a handle")]
    fn a_file_written_during_a_sync_is_kept() -> io::Result<()> {
        let id = |byte| ObjectId::new(&[byte]).unwrap_or_else(|| unreachable!());
        let mut touched = Touched::default();
        touched.hold(id(1), Arc::new(File::open("/dev/null")?), 4, None);
        touched.hold(id(2), Arc::new(File::open("/dev/null")?), 5, None);
        assert!(touched.again(id(1), 7).is_some());
        touched.written(5);
        assert!(touched.again(id(1), 8).is_some());
        assert!(touched.again(id(2), 9).is_none());
        Ok(())
    }
}

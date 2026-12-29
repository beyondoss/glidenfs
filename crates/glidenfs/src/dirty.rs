//! The bytes a volume wrote that are not yet known to be on disk, and the wait
//! of a volume that holds too many (ARCHITECTURE.md, "Unwritten pages"). The
//! decision is [`glidenfs_kernels::dirty`]; this keeps the counts and writes
//! out the volume's own files.
use crate::{
    core::{Core, ObjectId},
    owner::Ownership,
    report::Counter,
    sync::{Rank, Ranked, lock},
    volume::Volume,
};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// The unwritten bytes of all volumes of one server.
pub(crate) struct Total {
    held: AtomicU64,
    /// Above this many, every volume's share shrinks.
    pool: u64,
}

impl Total {
    pub(crate) fn new(pool: u64) -> Arc<Self> {
        Arc::new(Self {
            held: AtomicU64::new(0),
            pool,
        })
    }
}

#[derive(Default)]
struct Files {
    of: HashMap<ObjectId, u64>,
    held: u64,
}

/// One volume's unwritten bytes, by file.
pub(crate) struct Unwritten {
    total: Arc<Total>,
    files: Ranked<Files>,
    /// One write-out of the volume at a time; the others wait for it.
    turn: Ranked<()>,
    /// Writes that waited for their volume's pages.
    waited: Counter,
}

impl Unwritten {
    pub(crate) fn new(total: Arc<Total>) -> Self {
        Self {
            total,
            files: Ranked::new(Rank::Leaf, Files::default()),
            turn: Ranked::new(Rank::WriteOut, ()),
            waited: Counter::new(),
        }
    }

    /// `bytes` of `file` were written and no flush has covered them.
    pub(crate) fn wrote(&self, file: ObjectId, bytes: usize) {
        let bytes = bytes as u64;
        let Ok(mut files) = lock(&self.files) else {
            return;
        };
        let of = files.of.entry(file).or_default();
        *of = of.saturating_add(bytes);
        files.held = files.held.saturating_add(bytes);
        self.total.held.fetch_add(bytes, Ordering::Relaxed);
    }

    /// What `file` holds now. Asked before a flush of it, and handed to
    /// [`Unwritten::flushed`] after: what was written meanwhile stays counted.
    pub(crate) fn seen(&self, file: ObjectId) -> u64 {
        lock(&self.files).map_or(0, |files| files.of.get(&file).copied().unwrap_or(0))
    }

    /// `bytes` of `file` are on disk.
    pub(crate) fn flushed(&self, file: ObjectId, bytes: u64) {
        let Ok(mut files) = lock(&self.files) else {
            return;
        };
        let Some(of) = files.of.get_mut(&file) else {
            return;
        };
        let gone = bytes.min(*of);
        *of = of.saturating_sub(gone);
        if *of == 0 {
            files.of.remove(&file);
        }
        files.held = files.held.saturating_sub(gone);
        self.total.held.fetch_sub(gone, Ordering::Relaxed);
    }

    fn due(&self) -> bool {
        lock(&self.files).is_ok_and(|files| {
            let total = self.total.held.load(Ordering::Relaxed);
            glidenfs_kernels::dirty::writes_out(files.held, files.of.len(), total, self.total.pool)
        })
    }

    /// Run `write_out` if the volume holds more than its share; it writes out
    /// every file of the volume, and what was counted before it is then gone.
    fn hold_back(&self, write_out: impl FnOnce()) {
        if !self.due() {
            return;
        }
        self.waited
            .bump("write_held_back", &"a volume wrote out its own pages");
        let Ok(_turn) = lock(&self.turn) else {
            return;
        };
        // Another's write-out may have covered this write.
        if !self.due() {
            return;
        }
        let seen: Vec<(ObjectId, u64)> = lock(&self.files).map_or_else(
            |_poisoned| Vec::new(),
            |files| {
                files
                    .of
                    .iter()
                    .map(|(file, bytes)| (*file, *bytes))
                    .collect()
            },
        );
        write_out();
        for (file, bytes) in seen {
            self.flushed(file, bytes);
        }
    }
}

impl Drop for Unwritten {
    fn drop(&mut self) {
        if let Ok(files) = lock(&self.files) {
            self.total.held.fetch_sub(files.held, Ordering::Relaxed);
        }
    }
}

/// Before a write is answered: a volume past its share waits for its own
/// files, the ones plain writes and owners' changes left unwritten.
pub(crate) fn hold_back(volume: &Volume, core: &Core, owners: Option<&Ownership>) {
    volume.account().unwritten().hold_back(|| {
        volume.write_out(&core.unflushed());
        if let Some(owners) = owners {
            owners.write_out_pages();
        }
    });
}

#[cfg(test)]
impl Unwritten {
    /// (bytes held, writes that waited).
    pub(crate) fn counts(&self) -> (u64, u64) {
        let held = lock(&self.files).map_or(0, |files| files.held);
        (held, self.waited.get())
    }

    /// As if the other volumes held `bytes` more.
    pub(crate) fn others_hold(&self, bytes: u64) {
        self.total.held.fetch_add(bytes, Ordering::Relaxed);
    }
}

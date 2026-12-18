//! Linux reports writeback errors to file descriptions open at the time
//! of failure. Keep an independent one from before the first UNSTABLE
//! write until a whole-file sync. A duplicate FD shares the error cursor.
use super::*;
use std::sync::{MutexGuard, atomic::AtomicUsize};

const IO: Status = Status(5);
const PER_EXPORT: usize = 128;
const PROCESS: usize = 1024;
static AVAILABLE: AtomicUsize = AtomicUsize::new(PROCESS);

pub(super) struct Writeback {
    available: Arc<AtomicUsize>,
    failed: AtomicBool,
}

impl Default for Writeback {
    fn default() -> Self {
        Self {
            available: Arc::new(AtomicUsize::new(PER_EXPORT)),
            failed: AtomicBool::new(false),
        }
    }
}

impl Writeback {
    pub(super) fn ready(&self) -> Result<()> {
        if self.failed.load(Ordering::Acquire) {
            Err(IO)
        } else {
            Ok(())
        }
    }

    // fsync can consume an error just once. Never return a new success
    // under this export's write verifier after a failed durability barrier.
    pub(super) fn sync(&self, file: &File) -> Result<()> {
        if let Err(err) = file.sync_all() {
            if !self.failed.swap(true, Ordering::AcqRel) {
                crate::server::report(format_args!(
                    "export writeback failed, recovery required: {err}"
                ));
            }
            return Err(err.into());
        }
        self.ready()
    }
}

struct Permit(Arc<AtomicUsize>);
impl Permit {
    fn reserve(left: &AtomicUsize) -> bool {
        left.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
    }

    fn acquire(export: &Writeback) -> Option<Self> {
        if !Self::reserve(&export.available) {
            return None;
        }
        if !Self::reserve(&AVAILABLE) {
            export.available.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(Self(Arc::clone(&export.available)))
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        AVAILABLE.fetch_add(1, Ordering::Relaxed);
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct Witness {
    file: File,
    _permit: Permit,
}

impl Witness {
    fn open(node: &Node, export: &Writeback) -> Option<Self> {
        let permit = Permit::acquire(export)?;
        // The writer can already hold a valid OPEN despite a later chmod.
        // An unavailable extra descriptor forces a synchronous write.
        let file = reopen(node, 2).ok()?;
        Some(Self {
            file,
            _permit: permit,
        })
    }
}

#[derive(Default)]
pub(super) struct Pending(Option<Witness>);
impl Pending {
    fn drain(&mut self, export: &Writeback) -> Result<()> {
        if let Some(witness) = self.0.take() {
            export.sync(&witness.file)?;
        }
        Ok(())
    }
}

impl Node {
    // Lock order is namespace, anonymous, opens, writeback, generation. Release
    // writeback before retire() takes the open table again.
    pub(super) fn barrier(&self, export: &Writeback) -> Result<MutexGuard<'_, Pending>> {
        let mut pending = lock(&self.pending)?;
        export.ready()?;
        pending.drain(export)?;
        Ok(pending)
    }
}

impl Volume {
    // All connection workers have joined. No mutex is held over storage I/O.
    pub(crate) fn drain(&self) -> io::Result<()> {
        let handles = self
            .handles
            .lock()
            .map_err(|_| io::Error::other("handle table poisoned"))?;
        let nodes: Vec<_> = handles.objects.values().cloned().collect();
        drop(handles);
        let mut failed = false;
        for node in nodes {
            let pending = lock(&node.pending).map(|mut p| p.0.take());
            match pending {
                Ok(Some(w)) => failed |= self.writeback.sync(&w.file).is_err(),
                Ok(None) => {}
                Err(_) => failed = true,
            }
        }
        if failed || self.writeback.ready().is_err() {
            return Err(io::Error::other(
                "export writeback failed during service or shutdown",
            ));
        }
        Ok(())
    }
}

impl Files<'_> {
    pub(super) fn commit(&self, x: &mut Input<'_>, out: &mut Output, budget: Budget) -> Result<()> {
        x.take(12)?; // A whole-file flush covers every requested byte range.
        budget.check(x, 8)?;
        let node = self.node()?;
        let mut pending = lock(&node.pending)?;
        let export = &self.volume.writeback;
        export.ready()?;
        if pending.0.is_some() {
            pending.drain(export)?;
        } else {
            export.sync(&reopen(&node, 2)?)?;
        }
        out.0.extend_from_slice(&self.volume.verifier);
        Ok(())
    }

    pub(super) fn write(&self, x: &mut Input<'_>, out: &mut Output, budget: Budget) -> Result<()> {
        let fd = self.fd(x, 2)?;
        let offset = x.quad()?;
        let requested = x.word()?;
        if requested > 2 {
            return Err(INVAL);
        }
        let bytes = x.opaque(65536)?;
        budget.check(x, 16)?;
        let node = self.node()?;
        let export = &self.volume.writeback;
        let mut pending = lock(&node.pending)?;
        export.ready()?;

        let mut committed = requested;
        let count = if bytes.is_empty() {
            0
        } else {
            // Reserve first. Publish the witness only if bytes were written.
            let witness = if requested == 0 && pending.0.is_none() && !node.detached() {
                Witness::open(&node, export)
            } else {
                None
            };
            let n = {
                let mut generation = lock(&node.generation)?;
                let n = fd.write_at(bytes, offset)?;
                if n == 0 {
                    return Err(IO);
                }
                *generation = generation.wrapping_add(1);
                n
            };
            if let Some(witness) = witness {
                pending.0 = Some(witness);
            }
            if pending.0.is_none() {
                committed = 2;
            }
            n
        };
        if committed != 0 {
            // Return FILE_SYNC4 for either stable request. A prior witness
            // can report an older error even if this writer is newly opened.
            export.sync(&fd)?;
            pending.drain(export)?;
            committed = 2;
        }
        export.ready()?;
        out.words(&[u32::try_from(count).map_err(|_| BAD_XDR)?, committed]);
        out.0.extend_from_slice(&self.volume.verifier);
        Ok(())
    }
}

#[cfg(test)]
mod tests;

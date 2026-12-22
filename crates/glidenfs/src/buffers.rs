//! One export's request and reply buffers: all the same size, lent out and
//! returned on drop. A leaf.
use crate::{
    limits::{BUFFER, EXPORT_BUFFER_BYTES},
    sync::lock,
    xdr::Output,
};
use std::{
    ops::{Deref, DerefMut},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

#[derive(Default)]
pub(crate) struct Buffers {
    free: Mutex<Vec<Vec<u8>>>,
    lent: AtomicUsize,
}

/// A buffer of [`BUFFER`] bytes' capacity, returned to its pool on drop.
pub(crate) struct Buffer {
    bytes: Output,
    home: Arc<Buffers>,
}

impl Buffers {
    pub(crate) fn take(self: &Arc<Self>) -> Buffer {
        // A poisoned list is reported by `lock`; a new buffer serves as well.
        let spare = lock(&self.free).ok().and_then(|mut free| free.pop());
        self.lent.fetch_add(1, Ordering::Relaxed);
        Buffer {
            bytes: Output(spare.unwrap_or_else(|| Vec::with_capacity(BUFFER))),
            home: Arc::clone(self),
        }
    }

    /// Whether the export has lent its byte limit: its readers stop reading.
    pub(crate) fn exhausted(&self) -> bool {
        self.lent.load(Ordering::Relaxed).saturating_mul(BUFFER) >= EXPORT_BUFFER_BYTES
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        self.home.lent.fetch_sub(1, Ordering::Relaxed);
        let mut bytes = std::mem::take(&mut self.bytes.0);
        // One that grew past the size is freed: nothing larger is ever kept.
        if bytes.capacity() > BUFFER {
            return;
        }
        let Ok(mut free) = lock(&self.home.free) else {
            return;
        };
        if free.len() < EXPORT_BUFFER_BYTES / BUFFER {
            bytes.clear();
            free.push(bytes);
        }
    }
}

impl Deref for Buffer {
    type Target = Output;
    fn deref(&self) -> &Output {
        &self.bytes
    }
}

impl DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut Output {
        &mut self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Unit: the record limit refuses anything that could grow a buffer past
    // its size, so only growing one by hand shows it is not kept.
    #[test]
    fn a_buffer_that_outgrew_its_size_is_not_kept() {
        let pool = Arc::<Buffers>::default();
        pool.take().0.reserve(BUFFER + 1);
        assert_eq!(pool.take().0.capacity(), BUFFER);
    }
}

//! One export's request and reply buffers, lent out and returned on drop, in
//! two sizes: small ones for everything, large ones only for a transfer that
//! does not fit a small one. A leaf.
use crate::{
    limits::{
        BUFFER, CONNECTION_LARGE_BUFFERS, EXPORT_BUFFER_BYTES, EXPORT_LARGE_BYTES, LARGE_BUFFER,
    },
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

/// Large buffers lent at once, at most.
pub(crate) const LARGE_BUFFERS: usize = EXPORT_LARGE_BYTES / LARGE_BUFFER;

#[derive(Default)]
pub(crate) struct Buffers {
    pool: Mutex<Pool>,
}

#[derive(Default)]
struct Pool {
    small: Vec<Vec<u8>>,
    large: Vec<Vec<u8>>,
    lent: Lent,
}

#[derive(Default)]
struct Lent {
    small: usize,
    large: usize,
}

impl Lent {
    fn bytes(&self) -> usize {
        self.small * BUFFER + self.large * LARGE_BUFFER
    }
}

impl Pool {
    fn free_bytes(&self) -> usize {
        self.small.len() * BUFFER + self.large.len() * LARGE_BUFFER
    }
}

/// The large buffers one connection holds. Changed only under the pool's lock.
#[derive(Default)]
pub(crate) struct Share(AtomicUsize);

/// A buffer of [`BUFFER`] or [`LARGE_BUFFER`] bytes' capacity, returned to its
/// pool on drop.
pub(crate) struct Buffer {
    bytes: Output,
    /// The connection a large buffer is charged to; none for a small one.
    large: Option<Arc<Share>>,
    home: Arc<Buffers>,
}

impl Buffers {
    /// A small buffer. Readers stop at the byte limit
    /// ([`Buffers::exhausted`]), so this never refuses.
    pub(crate) fn take(self: &Arc<Self>) -> Buffer {
        // A poisoned pool is reported by `lock`; a new buffer serves as well.
        let spare = lock(&self.pool).ok().and_then(|mut pool| {
            pool.lent.small += 1;
            pool.small.pop()
        });
        Buffer {
            bytes: Output(spare.unwrap_or_else(|| Vec::with_capacity(BUFFER))),
            large: None,
            home: Arc::clone(self),
        }
    }

    /// A large buffer charged to `share`, or `None` while the large ones or
    /// the export's bytes are all lent. A connection is sure of
    /// [`CONNECTION_LARGE_BUFFERS`] of them; it takes more only while that
    /// many stay free, for a connection that has none.
    fn take_large(&self, share: &Share) -> Option<Vec<u8>> {
        let mut pool = lock(&self.pool).ok()?;
        let borrowing = share.0.load(Ordering::Relaxed) >= CONNECTION_LARGE_BUFFERS;
        let kept = if borrowing {
            CONNECTION_LARGE_BUFFERS
        } else {
            0
        };
        let full = pool.lent.large + kept >= LARGE_BUFFERS
            || pool.lent.bytes() + LARGE_BUFFER > EXPORT_BUFFER_BYTES;
        if full {
            return None;
        }
        pool.lent.large += 1;
        share.0.fetch_add(1, Ordering::Relaxed);
        let spare = pool.large.pop();
        Some(spare.unwrap_or_else(|| Vec::with_capacity(LARGE_BUFFER)))
    }

    /// Whether the export has lent its byte limit: its readers stop reading.
    pub(crate) fn exhausted(&self) -> bool {
        lock(&self.pool).is_ok_and(|pool| pool.lent.bytes() >= EXPORT_BUFFER_BYTES)
    }

    /// Take a buffer back, keeping it if it kept its size and the pool is not
    /// holding the export's limit already.
    fn give_back(&self, mut bytes: Vec<u8>, large: Option<&Share>) {
        let Ok(mut pool) = lock(&self.pool) else {
            return;
        };
        let size = if let Some(share) = large {
            share.0.fetch_sub(1, Ordering::Relaxed);
            pool.lent.large -= 1;
            LARGE_BUFFER
        } else {
            pool.lent.small -= 1;
            BUFFER
        };
        // One that grew past its size is freed: nothing larger is ever kept.
        if bytes.capacity() > size || pool.free_bytes() + size > EXPORT_BUFFER_BYTES {
            return;
        }
        bytes.clear();
        if large.is_some() {
            pool.large.push(bytes);
        } else {
            pool.small.push(bytes);
        }
    }
}

impl Buffer {
    pub(crate) fn is_large(&self) -> bool {
        self.large.is_some()
    }

    /// Become a large buffer with the same contents, charged to `share`;
    /// `false` if none can be lent to it now.
    pub(crate) fn enlarge(&mut self, share: &Arc<Share>) -> bool {
        if self.large.is_some() {
            return true;
        }
        let Some(mut bytes) = self.home.take_large(share) else {
            return false;
        };
        bytes.extend_from_slice(&self.bytes.0);
        let small = std::mem::replace(&mut self.bytes.0, bytes);
        self.home.give_back(small, None);
        self.large = Some(Arc::clone(share));
        true
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        let bytes = std::mem::take(&mut self.bytes.0);
        self.home.give_back(bytes, self.large.as_deref());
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

    // Unit: the bound itself, which over the wire takes dozens of READs held
    // in flight by two connections to see.
    #[test]
    fn a_connection_borrows_only_what_leaves_another_its_share() {
        let pool = Arc::<Buffers>::default();
        let take = |share: &Arc<Share>| {
            let taken = std::iter::from_fn(|| {
                let mut buffer = pool.take();
                buffer.enlarge(share).then_some(buffer)
            });
            taken.take(LARGE_BUFFERS + 1).collect::<Vec<_>>()
        };
        let first = take(&Arc::default());
        assert_eq!(first.len(), LARGE_BUFFERS - CONNECTION_LARGE_BUFFERS);
        let second = take(&Arc::default());
        assert_eq!(second.len(), CONNECTION_LARGE_BUFFERS);
        assert_eq!(take(&Arc::default()).len(), 0);
    }

    // Unit: the record limit refuses anything that could grow a buffer past
    // its size, so only growing one by hand shows it is not kept.
    #[test]
    fn a_buffer_that_outgrew_its_size_is_not_kept() {
        let pool = Arc::<Buffers>::default();
        pool.take().0.reserve(BUFFER + 1);
        assert_eq!(pool.take().0.capacity(), BUFFER);
    }
}

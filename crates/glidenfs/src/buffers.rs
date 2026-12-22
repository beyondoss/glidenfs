//! One export's request and reply buffers, lent out and returned on drop, in
//! two sizes: small ones for everything, large ones only for a transfer that
//! does not fit a small one. A leaf.
use crate::{
    limits::{BUFFER, EXPORT_BUFFER_BYTES, EXPORT_LARGE_BYTES, LARGE_BUFFER},
    sync::lock,
    xdr::Output,
};
use std::{
    ops::{Deref, DerefMut},
    sync::{Arc, Mutex},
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

/// A buffer of [`BUFFER`] or [`LARGE_BUFFER`] bytes' capacity, returned to its
/// pool on drop.
pub(crate) struct Buffer {
    bytes: Output,
    large: bool,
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
            large: false,
            home: Arc::clone(self),
        }
    }

    /// A large buffer, or `None` while the large ones or the export's bytes
    /// are all lent.
    fn take_large(&self) -> Option<Vec<u8>> {
        let mut pool = lock(&self.pool).ok()?;
        let full = pool.lent.large >= LARGE_BUFFERS
            || pool.lent.bytes() + LARGE_BUFFER > EXPORT_BUFFER_BYTES;
        if full {
            return None;
        }
        pool.lent.large += 1;
        let spare = pool.large.pop();
        Some(spare.unwrap_or_else(|| Vec::with_capacity(LARGE_BUFFER)))
    }

    /// Whether the export has lent its byte limit: its readers stop reading.
    pub(crate) fn exhausted(&self) -> bool {
        lock(&self.pool).is_ok_and(|pool| pool.lent.bytes() >= EXPORT_BUFFER_BYTES)
    }

    /// Take a buffer back, keeping it if it kept its size and the pool is not
    /// holding the export's limit already.
    fn give_back(&self, mut bytes: Vec<u8>, large: bool) {
        let Ok(mut pool) = lock(&self.pool) else {
            return;
        };
        let size = if large {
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
        if large {
            pool.large.push(bytes);
        } else {
            pool.small.push(bytes);
        }
    }
}

impl Buffer {
    pub(crate) fn is_large(&self) -> bool {
        self.large
    }

    /// Become a large buffer with the same contents; `false` if none can be
    /// lent now.
    pub(crate) fn enlarge(&mut self) -> bool {
        if self.large {
            return true;
        }
        let Some(mut bytes) = self.home.take_large() else {
            return false;
        };
        bytes.extend_from_slice(&self.bytes.0);
        let small = std::mem::replace(&mut self.bytes.0, bytes);
        self.home.give_back(small, false);
        self.large = true;
        true
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        let bytes = std::mem::take(&mut self.bytes.0);
        self.home.give_back(bytes, self.large);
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

    // Unit: ARCHITECTURE "What one tenant can make the server hold": large
    // buffers are capped, keep their contents, and come back on drop.
    #[test]
    fn large_buffers_are_capped_and_returned() {
        let pool = Arc::<Buffers>::default();
        let mut held: Vec<Buffer> = (0..LARGE_BUFFERS)
            .map(|_| {
                let mut buffer = pool.take();
                buffer.0.push(7);
                assert!(buffer.enlarge());
                assert_eq!(buffer.0, [7]);
                buffer
            })
            .collect();
        let mut one_more = pool.take();
        assert!(!one_more.enlarge());
        assert!(!pool.exhausted(), "small requests keep their share");
        held.pop();
        assert!(one_more.enlarge());
    }
}

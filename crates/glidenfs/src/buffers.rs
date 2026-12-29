//! One export's request and reply buffers, lent out and returned on drop, in
//! two sizes: small ones for everything, large ones only for a transfer that
//! does not fit a small one. A leaf.
use crate::account::Account;
use crate::sync::{Rank, Ranked};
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
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

/// Large buffers lent at once, at most.
pub(crate) const LARGE_BUFFERS: usize = EXPORT_LARGE_BYTES / LARGE_BUFFER;

pub(crate) struct Buffers {
    pool: Ranked<Pool>,
    /// What bounds these beside the export's own cap; none in a fixture of one
    /// export.
    account: Option<Arc<Account>>,
}

impl Default for Buffers {
    fn default() -> Self {
        Self {
            pool: Ranked::new(Rank::Shared, Pool::default()),
            account: None,
        }
    }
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
        self.small
            .saturating_mul(BUFFER)
            .saturating_add(self.large.saturating_mul(LARGE_BUFFER))
    }
}

impl Pool {
    fn held_bytes(&self) -> usize {
        self.lent.bytes().saturating_add(self.free_bytes())
    }

    fn free_bytes(&self) -> usize {
        Lent {
            small: self.small.len(),
            large: self.large.len(),
        }
        .bytes()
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

/// Buffers an export keeps for the next request, at most: what it lends
/// beyond this goes back to the machine when it returns.
const SPARE_BYTES: usize = 16 << 20;

impl Buffers {
    /// Those of a volume that holds `account`.
    pub(crate) fn charged(account: Arc<Account>) -> Self {
        Self {
            account: Some(account),
            ..Self::default()
        }
    }

    /// Whether the machine has room for `bytes` of this export's buffers,
    /// and with less than it had, the rest back. Asked with no lock held.
    fn room(&self, bytes: usize) -> bool {
        self.account.as_ref().is_none_or(|a| a.buffers(bytes))
    }

    /// A small buffer. Readers stop at the byte limit
    /// ([`Buffers::exhausted`]), so this never refuses.
    pub(crate) fn take(self: &Arc<Self>) -> Buffer {
        // A poisoned pool is reported by `lock`; a new buffer serves as well.
        let (spare, held) = lock(&self.pool).ok().map_or((None, 0), |mut pool| {
            pool.lent.small = pool.lent.small.saturating_add(1);
            (pool.small.pop(), pool.held_bytes())
        });
        // Never refused: each connection is owed one, and the connections are
        // counted.
        self.room(held);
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
        let held = lock(&self.pool).ok()?.held_bytes();
        if !self.room(held.saturating_add(LARGE_BUFFER)) {
            return None;
        }
        let mut pool = lock(&self.pool).ok()?;
        let borrowing = share.0.load(Ordering::Relaxed) >= CONNECTION_LARGE_BUFFERS;
        let kept = if borrowing {
            CONNECTION_LARGE_BUFFERS
        } else {
            0
        };
        let full = pool.lent.large.saturating_add(kept) >= LARGE_BUFFERS
            || pool.lent.bytes().saturating_add(LARGE_BUFFER) > EXPORT_BUFFER_BYTES;
        if full {
            return None;
        }
        pool.lent.large = pool.lent.large.saturating_add(1);
        share.0.fetch_add(1, Ordering::Relaxed);
        let spare = pool.large.pop();
        Some(spare.unwrap_or_else(|| Vec::with_capacity(LARGE_BUFFER)))
    }

    #[cfg(test)]
    pub(crate) fn lent_bytes(&self) -> usize {
        lock(&self.pool).map_or(0, |pool| pool.lent.bytes())
    }

    /// Whether the export has lent its byte limit, or all the machine lends
    /// it: its readers stop reading.
    pub(crate) fn exhausted(&self) -> bool {
        let Ok((lent, held)) = lock(&self.pool).map(|p| (p.lent.bytes(), p.held_bytes())) else {
            return false;
        };
        lent >= EXPORT_BUFFER_BYTES || !self.room(held.saturating_add(BUFFER))
    }

    /// Take a buffer back, keeping it if it kept its size and the pool is not
    /// holding the export's limit already.
    fn give_back(&self, mut bytes: Vec<u8>, large: Option<&Share>) {
        let Ok(mut pool) = lock(&self.pool) else {
            return;
        };
        let size = if let Some(share) = large {
            share.0.fetch_sub(1, Ordering::Relaxed);
            pool.lent.large = pool.lent.large.saturating_sub(1);
            LARGE_BUFFER
        } else {
            pool.lent.small = pool.lent.small.saturating_sub(1);
            BUFFER
        };
        // One that grew past its size is freed: nothing larger is ever kept.
        if bytes.capacity() <= size && pool.free_bytes().saturating_add(size) <= SPARE_BYTES {
            bytes.clear();
            if large.is_some() {
                pool.large.push(bytes);
            } else {
                pool.small.push(bytes);
            }
        }
        let held = pool.held_bytes();
        drop(pool);
        self.room(held);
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

    // Unit: the record limit refuses anything that could grow a buffer past
    // its size, so only growing one by hand shows it is not kept.
    #[test]
    fn a_buffer_that_outgrew_its_size_is_not_kept() {
        let pool = Arc::<Buffers>::default();
        pool.take().0.reserve(BUFFER + 1);
        assert_eq!(pool.take().0.capacity(), BUFFER);
    }
}

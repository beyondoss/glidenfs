//! Reserve the maximum retained replay payload and slot state at session
//! negotiation. The registry lock serializes all grants for one export.
//! Final session release can happen outside that lock.
use super::*;
use crate::status::NO_SPACE;
use std::sync::atomic::AtomicUsize;

const PROCESS_BYTES: usize = 512 << 20;
const EXPORT_BYTES: usize = 64 << 20;
static AVAILABLE: AtomicUsize = AtomicUsize::new(PROCESS_BYTES);

// Covers all listeners for one invocation of serve_until, including the
// case where a library caller runs several servers in the same process.
pub(crate) struct Partition {
    remaining: usize,
    per_export: usize,
    total: usize,
}
impl Partition {
    pub(crate) fn new(exports: usize) -> io::Result<Self> {
        let per_export = PROCESS_BYTES
            .checked_div(exports)
            .ok_or(io::ErrorKind::InvalidInput)?
            .min(EXPORT_BYTES);
        let total = per_export * exports;
        AVAILABLE
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(total)
            })
            .map_err(|left| {
                io::Error::other(format!(
                    "insufficient process replay budget: {left} bytes left, {total} wanted"
                ))
            })?;
        Ok(Self {
            remaining: exports,
            per_export,
            total,
        })
    }
    pub(crate) fn sessions(&mut self) -> io::Result<Sessions> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(io::ErrorKind::InvalidInput)?;
        Sessions::with_space(self.per_export)
    }
}
impl Drop for Partition {
    fn drop(&mut self) {
        AVAILABLE.fetch_add(self.total, Ordering::Relaxed);
    }
}

pub(super) struct Charge {
    free: Arc<AtomicUsize>,
    bytes: AtomicUsize,
}
impl Charge {
    pub(super) fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }

    // Only under the session's recall lock, after dropping all retired
    // buffers. Boxed slot metadata stays charged for the session lifetime.
    pub(super) fn release_payload(&self, bytes: usize) {
        self.bytes.fetch_sub(bytes, Ordering::Relaxed);
        self.free.fetch_add(bytes, Ordering::Relaxed);
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.free
            .fetch_add(*self.bytes.get_mut(), Ordering::Relaxed);
    }
}

/// Most slots one session is granted: the requests of one connection that can
/// execute at once (RFC 8881 §2.10.6.1: the server picks `ca_maxrequests`).
/// Each slot reserves its request and cached reply bytes from the export's
/// replay budget, so doubling this halves how many sessions a 64 MiB export
/// can fully grant (about 28 at 2.3 MiB each).
pub(in crate::session) const SLOTS: usize = 32;

#[derive(Default)]
pub(super) struct Space {
    free: Arc<AtomicUsize>,
    // Thread and transport limits are separate. Bound the number of
    // session objects even when a client negotiates tiny replay buffers.
    pub(super) sessions: usize,
    /// Session creations refused for want of replay-cache bytes or positions.
    pub(super) refused: crate::server::Counter,
}

impl Space {
    pub(super) fn new(bytes: usize) -> Self {
        Self {
            free: Arc::new(AtomicUsize::new(bytes)),
            sessions: (bytes / 8192).min(2048),
            refused: crate::server::Counter::new(),
        }
    }
    // Only the registry holding this budget can spend it. Between planning
    // and charging, the only possible concurrent update is a refund.
    pub(super) fn plan(&self, fore: &mut Channel, reclaim: usize, live: usize) -> Result<usize> {
        let each = fore.request as usize + fore.cached as usize + size_of::<Mutex<Slot>>();
        let available = self.free.load(Ordering::Relaxed) + reclaim;
        let capacity = available / each;
        // Preserve parallelism on lightly shared exports. Under pressure,
        // divide remaining capacity across the remaining session positions.
        // A grant always needs enough space for one entire slot.
        let remaining = self.sessions.saturating_sub(live);
        if remaining == 0 {
            self.refuse(&format_args!("{live} sessions of {}", self.sessions));
            return Err(NO_SPACE);
        }
        let limit = if live < 64 {
            SLOTS
        } else {
            (capacity / remaining).clamp(1, SLOTS)
        };
        let slots = (fore.slots as usize).min(limit).min(capacity);
        if slots == 0 {
            self.refuse(&format_args!("{available} bytes free, {each} per slot"));
            return Err(NO_SPACE);
        }
        // discard: TryFromIntError carries no information; the size is the caller's
        fore.slots = u32::try_from(slots).map_err(|_| NO_SPACE)?;
        Ok(each * slots)
    }

    fn refuse(&self, cause: &dyn std::fmt::Display) {
        self.refused.bump("session_space_refused", cause);
    }

    pub(super) fn charge(&self, bytes: usize) -> Result<Charge> {
        self.free
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(bytes)
            })
            .map_err(|left| {
                self.refuse(&format_args!("{left} bytes free, {bytes} wanted"));
                NO_SPACE
            })?;
        Ok(Charge {
            free: Arc::clone(&self.free),
            bytes: AtomicUsize::new(bytes),
        })
    }
}

#[cfg(test)]
impl Sessions {
    pub(crate) fn new() -> io::Result<Self> {
        Self::with_space(EXPORT_BYTES)
    }
}

#[test]
fn grants_stop_at_the_partition_and_shutdown_returns_it() -> io::Result<()> {
    let mut partition = Partition::new(256)?;
    assert_eq!(partition.per_export, 2 << 20);
    for _ in 0..256 {
        partition.sessions()?;
    }
    assert!(partition.sessions().is_err());
    assert!(Partition::new(1).is_err());
    drop(partition);
    let single = Partition::new(1)?;
    assert_eq!(single.per_export, 64 << 20);
    Ok(())
}

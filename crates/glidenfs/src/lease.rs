//! RFC 8881 §8.3. The lease time every client is given; `Core` counts it.
use std::time::Duration;

pub(crate) const LEASE_SECONDS: u32 = 90;

/// A test's lease in seconds, 0 for the real one. Only the `fixture` feature
/// can set it, so a release build always leases for [`LEASE_SECONDS`].
#[cfg(feature = "fixture")]
static FIXTURE_LEASE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Shorten the lease of every export in this process, so a wire test can
/// outlive one in seconds. Zero restores [`LEASE_SECONDS`]. Fixture builds only.
#[cfg(feature = "fixture")]
pub fn set_fixture_lease_seconds(seconds: u32) {
    FIXTURE_LEASE.store(seconds, std::sync::atomic::Ordering::Release);
}

/// The lease a client is told (lease_time, RFC 8881 §5.8.1.11): the one in
/// force.
pub(crate) fn told_seconds() -> u32 {
    u32::try_from(lease().as_secs()).unwrap_or(LEASE_SECONDS)
}

/// The lease as State's clock counts it: whole seconds, one more than the
/// client was told, so that none lapses early.
pub(crate) fn lease_units() -> u64 {
    lease().as_secs().saturating_add(1)
}

/// The lease in force (RFC 8881 §8.3).
pub(crate) fn lease() -> Duration {
    #[cfg(feature = "fixture")]
    {
        let short = FIXTURE_LEASE.load(std::sync::atomic::Ordering::Acquire);
        if short != 0 {
            return Duration::from_secs(u64::from(short));
        }
    }
    Duration::from_secs(u64::from(LEASE_SECONDS))
}

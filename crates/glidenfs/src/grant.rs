//! A listener's grant: entered by each request, revoked once and for good. A
//! leaf.
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const REVOKED: usize = 1 << (usize::BITS - 1);

#[derive(Default)]
pub(crate) struct Grant(Arc<AtomicUsize>);
/// One request inside the grant. Its reply takes it along until it has left.
pub(crate) struct Permit(Arc<AtomicUsize>);

impl Grant {
    pub(crate) fn enter(&self) -> Option<Permit> {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state < REVOKED - 1).then(|| state + 1)
            })
            .ok()
            .map(|_| Permit(Arc::clone(&self.0)))
    }
    pub(crate) fn revoke(&self) {
        self.0.fetch_or(REVOKED, Ordering::AcqRel);
    }
    pub(crate) fn drained(&self) -> bool {
        self.0.load(Ordering::Acquire) == REVOKED
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    #[test]
    fn revoke_stops_admission_before_the_last_send_finishes() -> io::Result<()> {
        let grant = Grant::default();
        let a = grant.enter().ok_or(std::io::ErrorKind::Other)?;
        let b = grant.enter().ok_or(std::io::ErrorKind::Other)?;
        grant.revoke();
        assert!(grant.enter().is_none());
        drop(a);
        assert!(!grant.drained());
        grant.revoke();
        drop(b);
        assert!(grant.drained());
        assert!(grant.enter().is_none());
        Ok(())
    }
}

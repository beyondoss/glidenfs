//! The one lock policy. A leaf: it imports only other leaves.
use crate::{report::report, status::SERVERFAULT, xdr::Result};
use std::{
    io,
    sync::{Mutex, MutexGuard, PoisonError},
};

/// Lock policy, one for the whole crate: a poisoned mutex means a holder
/// panicked with its invariants half-updated, so nothing may continue on that
/// state. Report it on stderr and fail the request with SERVERFAULT (RFC 8881
/// §15.1.1.4). Never recover with `into_inner`. Code that cannot return a
/// status (a `Drop`) calls this and returns, leaving the poisoned state alone:
/// every later `lock` of it fails the same way.
pub(crate) fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    m.lock().map_err(|e| {
        poisoned(&e);
        SERVERFAULT
    })
}

/// `lock` for code that answers with an `io::Error`, not a status.
pub(crate) fn lock_io<T>(m: &Mutex<T>) -> io::Result<MutexGuard<'_, T>> {
    m.lock().map_err(|e| {
        poisoned(&e);
        io::Error::other("a lock holder panicked")
    })
}

/// Report a poisoned lock met by code that does not take it through [`lock`].
pub(crate) fn poisoned<G>(e: &PoisonError<G>) {
    report(format_args!("poisoned lock, failing closed: {e}"));
}

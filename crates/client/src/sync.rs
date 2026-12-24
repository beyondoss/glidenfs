//! One rule for a poisoned lock: take it. Every critical section of this crate
//! leaves what it guards whole (a push, a pop, one assignment), and a panic on
//! a thread that serves the mount ends the process all the same.
use std::sync::{Mutex, MutexGuard, PoisonError};

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

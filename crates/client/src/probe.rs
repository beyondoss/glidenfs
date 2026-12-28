//! The points between logging a change and answering it, for a test that kills
//! the worker at each of them. Nothing watches them otherwise.
use std::{cell::Cell, sync::OnceLock};

/// Where a change is on its way from the log to its program.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Point {
    /// The entry is in the ring; the holder has not heard.
    Logged,
    /// The holder has heard; the tree does not show it.
    Written,
    /// The tree shows it; the request is not over.
    Shown,
    /// The reply is about to be sent.
    Replying,
    /// The reply is sent; the ring has not been told.
    Replied,
    /// The server answered an APPLY: entries of the log are with it.
    Applied,
    /// A change is about to be asked of the server the plain way.
    Plain,
}

impl Point {
    /// Every point a logged change passes, in order.
    pub const ALL: [Self; 5] = [
        Self::Logged,
        Self::Written,
        Self::Shown,
        Self::Replying,
        Self::Replied,
    ];
}

/// What is told of each point, with the FUSE `unique` of the request; 0 for an
/// entry that does not finish its request.
pub type Watch = fn(Point, u64);

static WATCH: OnceLock<Watch> = OnceLock::new();

/// Have `watch` run at every point from now on. Only the first call counts.
pub fn watch(watch: Watch) {
    let _first = WATCH.set(watch);
}

pub(crate) fn at(point: Point, unique: u64) {
    if let Some(watch) = WATCH.get() {
        watch(point, unique);
    }
}

thread_local!(static LOCKS: Cell<u64> = const { Cell::new(0) });

/// The owner's lock is about to be taken by this thread.
pub(crate) fn locked() {
    LOCKS.set(LOCKS.get() + 1);
}

/// How often this thread has taken the owner's lock: what a request costs of
/// the one lock every worker thread shares.
pub fn locks() -> u64 {
    LOCKS.get()
}

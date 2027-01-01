//! The program's side of a call the server goes on putting off. The call is
//! never given up for the time it takes; it is said once that it takes long,
//! and only a kill ends it.
use super::{Client, counted};
use crate::log;
use std::{
    sync::atomic::{AtomicU8, Ordering},
    time::Duration,
};

/// Waiting this long on a server that only says to ask again is said.
pub(super) const LONG: Duration = Duration::from_secs(30);

/// Who waits, and for what.
#[derive(Clone, Copy, Debug)]
pub struct Waiter {
    /// The kernel's name for the request.
    pub unique: u64,
    /// Its operation, and the node it is on.
    pub opcode: u32,
    /// The node's id on this mount.
    pub node: u64,
    /// The thread that asked.
    pub pid: u32,
    /// Set by the transport when the program is signalled.
    pub interrupted: Option<&'static AtomicU8>,
}

impl Waiter {
    /// The program was signalled in a way that ends its wait.
    pub(super) fn gave_up(&self) -> bool {
        self.interrupted
            .is_some_and(|flag| flag.load(Ordering::Relaxed) != 0)
            && crate::fuse::ends_wait(self.opcode, self.pid)
    }
}

impl Client {
    /// Say and count, once per call, that the server has put it off for long.
    /// `told` is the call's own memory of having been said.
    pub fn put_off_for(&self, waiter: &Waiter, waited: Duration, told: &mut bool) {
        if *told || waited < LONG {
            return;
        }
        *told = true;
        // The server's answer names no grant.
        log(format_args!(
            "put_off_long_total={}: the server has only said to wait for {}s: request {}, \
             opcode {}, node {}, grant unknown",
            counted(&self.counts.put_off_long),
            waited.as_secs(),
            waiter.unique,
            waiter.opcode,
            waiter.node,
        ));
    }
}

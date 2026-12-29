//! The event loop's idle threads: one waits for the next event, the others are
//! parked here until it hands that over. Threads that all waited on the set
//! together spent most of their time on its lock in the kernel.

use crate::sync::{Rank, Ranked};
use std::{
    thread::{self, Thread},
    time::{Duration, Instant},
};

pub(super) struct Idle(Ranked<Turns>);

#[derive(Default)]
struct Turns {
    /// A thread waits for the next event, or was just chosen to.
    led: bool,
    /// Who else is idle, the last to arrive on top: it is chosen next, so
    /// those a burst made and no longer needs stay below and leave.
    parked: Vec<Thread>,
}

impl Idle {
    pub(super) fn new() -> Self {
        Self(Ranked::vital(Rank::Shared, Turns::default()))
    }

    /// Wait to be the thread that waits for events. After `quiet` without
    /// being chosen, `may_leave` is asked; `false`: it said yes.
    pub(super) fn lead(&self, quiet: Duration, may_leave: impl Fn() -> bool) -> bool {
        let me = thread::current();
        {
            let mut turns = self.0.lock_or_die();
            if !turns.led {
                turns.led = true;
                return true;
            }
            turns.parked.push(me.clone());
        }
        let mut since = Instant::now();
        loop {
            thread::park_timeout(quiet.saturating_sub(since.elapsed()));
            let mut turns = self.0.lock_or_die();
            if !turns.parked.iter().any(|t| t.id() == me.id()) {
                return true;
            }
            if since.elapsed() >= quiet {
                if may_leave() {
                    turns.parked.retain(|t| t.id() != me.id());
                    return false;
                }
                since = Instant::now();
            }
        }
    }

    /// The thread that waited has an event: the next one waits.
    pub(super) fn pass(&self) {
        let mut turns = self.0.lock_or_die();
        match turns.parked.pop() {
            Some(next) => next.unpark(),
            None => turns.led = false,
        }
    }
}

//! What a panic ends: one volume, not the process. A leaf.
//!
//! Every request of a volume runs inside [`Fence::run`]. One that panics trips
//! the fence: nothing more of the volume is answered, saved or written from
//! memory, and whoever serves it (`Fence::on_trip`) drops it and opens it
//! again from disk, as after a kill: its clients reclaim in a grace period.
use crate::{
    report::{Counter, labelled, panicked, report},
    sync::serving,
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

/// Volumes a panic has ended since the process started.
static VOLUMES_FENCED: Counter = Counter::new();

/// Volumes this process has ended for a panic.
pub(crate) fn fenced() -> u64 {
    VOLUMES_FENCED.get()
}

#[derive(Default)]
pub(crate) struct Fence {
    down: AtomicBool,
    told: OnceLock<Box<dyn Fn() + Send + Sync>>,
    signalled: AtomicBool,
    /// The port its diagnostics are named after.
    port: OnceLock<u16>,
}

impl Fence {
    /// Run `request`, which `name` names in the report. `None`: the volume is
    /// fenced, by this request or before it ended. Whatever it made must not
    /// be sent, so send a reply only after this returns `Some`.
    pub(crate) fn run<R>(&self, name: &'static str, request: impl FnOnce() -> R) -> Option<R> {
        if self.down() {
            return None;
        }
        let _label = labelled(self.port.get().copied());
        let _serving = serving(std::ptr::from_ref(self).addr());
        // What a panic leaves broken is never looked at again: the volume is
        // dropped whole, and a lock held through it is poisoned.
        match catch_unwind(AssertUnwindSafe(request)) {
            Ok(answer) => (!self.down()).then_some(answer),
            Err(payload) => {
                self.trip(&format_args!("{name} panicked: {}", panicked(&*payload)));
                None
            }
        }
    }

    /// Name what is reported of the volume's requests after `port`.
    pub(crate) fn name(&self, port: u16) {
        self.port.get_or_init(|| port);
    }

    /// Whether the volume is fenced.
    pub(crate) fn down(&self) -> bool {
        self.down.load(Ordering::SeqCst)
    }

    /// End the volume.
    pub(crate) fn trip(&self, why: &dyn std::fmt::Display) {
        if !self.down.swap(true, Ordering::SeqCst) {
            // Every one, not the counter's sample: an operator acts on each.
            report(format_args!("volume fenced: {why}"));
            VOLUMES_FENCED.bump("volumes_fenced_by_panic", why);
        }
        self.tell();
    }

    /// `told` is called once when the volume is fenced, or now if it is
    /// already, on the thread that found out: it may only signal. The first
    /// one set stays.
    pub(crate) fn on_trip(&self, told: impl Fn() + Send + Sync + 'static) {
        self.told.get_or_init(|| Box::new(told));
        if self.down() {
            self.tell();
        }
    }

    fn tell(&self) {
        if let Some(told) = self.told.get()
            && !self.signalled.swap(true, Ordering::SeqCst)
        {
            told();
        }
    }
}

#[cfg(test)]
mod tests;

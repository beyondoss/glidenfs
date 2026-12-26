//! How many CREATEs are told apart ([`Made`](super::applied::Made)), summed
//! over every log: of each sandbox, and of the export. A holder that never
//! says what it has written down keeps every one, and a sandbox has many logs,
//! so the cap of one log bounds nothing.
use super::held::NAMES_HELD;
use crate::{sync::lock, xdr::Result};
use glidenfs_kernels::ownership::{
    Most, Principal, TOLD, Told, may_name, may_tell, server::MAX_LOGS,
};
use glidenfs_wire::owner as wire;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

/// What one create told apart takes at most: a bucket of 40 bytes and its
/// control byte, in a table no emptier than 7 in 16.
const BYTES: u64 = 96;

/// The most held at once: the export's budget, what every log is sure of past
/// it, and what the NAMES let in under it may still add.
const _: () = assert!(
    (TOLD.export + MAX_LOGS as u64 * TOLD.sure + NAMES_HELD as u64 * wire::NAME_ENTRIES as u64)
        * BYTES
        <= 160 << 20
);

/// The creates of all logs together. Its lock is taken last of all.
pub(crate) struct Tally(Mutex<Counts>);

struct Counts {
    most: Most,
    export: u64,
    /// Those with any.
    sandboxes: HashMap<Principal, u64>,
}

impl Default for Tally {
    fn default() -> Self {
        Self(Mutex::new(Counts {
            most: TOLD,
            export: 0,
            sandboxes: HashMap::new(),
        }))
    }
}

impl Counts {
    fn now(&self, log: u64, sandbox: Principal) -> Told {
        Told {
            log,
            sandbox: self.sandboxes.get(&sandbox).copied().unwrap_or(0),
            export: self.export,
        }
    }
}

impl Tally {
    /// Whether a log of `sandbox` that has `log` of them runs one more CREATE.
    pub(super) fn may_tell(&self, log: u64, sandbox: Principal) -> Result<bool> {
        let counts = lock(&self.0)?;
        Ok(may_tell(counts.most, counts.now(log, sandbox)))
    }

    /// Whether the NAMES of a log of `sandbox` are taken: what it made is told
    /// apart too.
    pub(super) fn may_name(&self, sandbox: Principal) -> Result<bool> {
        let counts = lock(&self.0)?;
        Ok(may_name(counts.most, counts.now(0, sandbox)))
    }

    #[cfg(test)]
    pub(crate) fn most_for_test(&self, most: Most) -> Result<()> {
        lock(&self.0)?.most = most;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn told_for_test(&self) -> Result<u64> {
        Ok(lock(&self.0)?.export)
    }
}

/// What one log has in the tally; gone with it.
pub(super) struct Charge {
    tally: Arc<Tally>,
    sandbox: Principal,
    told: u64,
}

impl Charge {
    pub(super) fn new(tally: Arc<Tally>, sandbox: Principal) -> Self {
        Self {
            tally,
            sandbox,
            told: 0,
        }
    }

    /// The log has `told` of them now.
    pub(super) fn set(&mut self, told: u64) {
        // A poisoned lock is reported by `lock`, and every later create fails.
        let Ok(mut counts) = lock(&self.tally.0) else {
            return;
        };
        counts.export = counts.export.saturating_sub(self.told).saturating_add(told);
        let sandbox = counts.sandboxes.entry(self.sandbox).or_default();
        *sandbox = sandbox.saturating_sub(self.told).saturating_add(told);
        if *sandbox == 0 {
            counts.sandboxes.remove(&self.sandbox);
        }
        self.told = told;
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.set(0);
    }
}

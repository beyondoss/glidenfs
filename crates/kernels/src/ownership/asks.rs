//! When a holder asks for a folder it may ask for. The client and the fair
//! runs of its model call this; not asking only ever has less lent, so there is
//! nothing here to prove.

use super::{NodeId, OWN_COOL_MS};
use alloc::collections::BTreeMap;
use core::{ops::Sub, time::Duration};

/// A folder is asked for at most once in this long.
pub const ASKED: Duration = Duration::from_millis(OWN_COOL_MS);

/// What a holder remembers of asking, by the clock `T` of its shell.
#[derive(Debug)]
pub struct Asks<T> {
    /// When each folder was last asked for, and how many grants had been given
    /// back then.
    folders: BTreeMap<NodeId, (T, u64)>,
    /// The grants given back for a call of our own that were seen here, and
    /// when the latest of them was.
    own: (u64, Option<T>),
}

impl<T> Default for Asks<T> {
    fn default() -> Self {
        Self {
            folders: BTreeMap::new(),
            own: (0, None),
        }
    }
}

impl<T: Copy + Sub<Output = Duration>> Asks<T> {
    /// Whether nothing is to be asked for now, `own` grants having been given
    /// back for calls of our own. A folder that was due when it was queued is
    /// put to this again as it is sent: sent regardless, each of those queued
    /// would be lent and taken back in turn.
    pub fn paused(&mut self, own: u64, now: T) -> bool {
        if own != self.own.0 {
            self.own = (own, Some(now));
        }
        self.own.1.is_some_and(|at| now - at < ASKED)
    }

    /// Whether `folder` was last asked for less than `within` ago.
    pub fn lately(&self, folder: NodeId, within: Duration, now: T) -> bool {
        let before = self.folders.get(&folder);
        before.is_some_and(|&(at, _)| now - at < within)
    }

    /// Whether `folder` is to be asked for now, `given` grants having been
    /// given back, `own` of them for calls of our own. It is noted if so.
    ///
    /// After a grant given back for our own call nothing is asked for: the
    /// next such call would give it back again, and a program that keeps
    /// making them would be lent and take back without end.
    pub fn due(&mut self, folder: NodeId, given: u64, own: u64, now: T) -> bool {
        if self.paused(own, now) {
            return false;
        }
        let recent = |at: T| now - at < ASKED;
        let before = self.folders.get(&folder);
        if before.is_some_and(|&(at, before)| recent(at) && before == given) {
            return false;
        }
        self.folders.retain(|_, (at, _)| recent(*at));
        self.folders.insert(folder, (now, given));
        true
    }
}

//! What the guest kernel is to forget. Whoever finds it says so and goes on;
//! one job at a time tells the kernel, because doing that can wait on a page a
//! program holds while it waits for us.
use crate::sync::lock;
use glidenfs_kernels::ownership::NodeId;
use std::{
    collections::BTreeSet,
    sync::{Mutex, OnceLock},
};

/// Nodes whose kept listings, attributes and pages are to go. A set: saying it twice is one
/// notice, so it never holds more than there are nodes and no one waits for
/// room.
#[derive(Default)]
pub struct Notices {
    pending: Mutex<BTreeSet<NodeId>>,
    /// Rung when the set stops being empty.
    bell: OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl Notices {
    /// Have the kernel forget each of `nodes`.
    pub fn forget(&self, nodes: impl IntoIterator<Item = NodeId>) {
        let first = {
            let mut pending = lock(&self.pending);
            let empty = pending.is_empty();
            pending.extend(nodes);
            empty && !pending.is_empty()
        };
        if first && let Some(bell) = self.bell.get() {
            bell();
        }
    }

    /// Have `bell` rung when there is something to take, now if there is. Once.
    pub(crate) fn ring(&self, bell: impl Fn() + Send + Sync + 'static) {
        let bell = self.bell.get_or_init(|| Box::new(bell));
        if !lock(&self.pending).is_empty() {
            bell();
        }
    }

    /// The next one to tell the kernel of.
    pub fn take(&self) -> Option<NodeId> {
        lock(&self.pending).pop_first()
    }
}

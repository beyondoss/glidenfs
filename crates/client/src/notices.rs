//! What the guest kernel is to forget. Whoever finds it says so and goes on;
//! one thread of its own tells the kernel, because doing that can wait on a
//! page a program holds while it waits for us.
use crate::sync::lock;
use glidenfs_kernels::ownership::NodeId;
use std::{
    collections::BTreeSet,
    sync::{Condvar, Mutex, PoisonError},
};

/// Nodes whose kept listings, attributes and pages are to go. A set: saying it twice is one
/// notice, so it never holds more than there are nodes and no one waits for
/// room.
#[derive(Default)]
pub struct Notices {
    pending: Mutex<BTreeSet<NodeId>>,
    more: Condvar,
}

impl Notices {
    /// Have the kernel forget each of `nodes`.
    pub fn forget(&self, nodes: impl IntoIterator<Item = NodeId>) {
        lock(&self.pending).extend(nodes);
        self.more.notify_one();
    }

    /// The next one to tell the kernel of, waiting for it.
    pub fn next(&self) -> NodeId {
        let mut pending = lock(&self.pending);
        loop {
            if let Some(node) = pending.pop_first() {
                return node;
            }
            pending = self
                .more
                .wait(pending)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

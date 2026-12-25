//! The kernel's pages of a file around a lock held at the server: forgotten
//! before a program is told it has one, and mapped writes written out before
//! the server is told one is gone ([`cache`](crate::cache)).
//!
//! Writing pages out sends WRITE requests to this same mount, so the thread
//! that answers never waits for it: the call is parked, a thread here tells the
//! kernel, and the call is then made again.
use super::later::Later;
use crate::{
    fuse::{self, Notifier},
    log,
    sync::lock,
};
use glidenfs_kernels::ownership::NodeId;
use std::{
    io,
    sync::{
        Arc, Mutex,
        mpsc::{self, Sender},
    },
    thread,
};

/// Enough that a file whose pages are slow to go does not hold up the locks of
/// every other.
const THREADS: usize = 4;

/// The one byte that moves the kernel's length of a file up, and where.
#[derive(Clone, Copy, Debug)]
pub(super) struct Last {
    pub(super) at: u64,
    pub(super) byte: u8,
}

/// One file to forget, and the call that waits for it.
pub(super) struct Forget {
    pub(super) node: NodeId,
    pub(super) grown: Option<Last>,
    pub(super) waiting: fuse::Waiting,
}

/// The way to have it done.
pub(super) struct Pages(Sender<Forget>);

impl Pages {
    pub(super) fn start(notifier: &Arc<Notifier>, later: &Later) -> io::Result<Self> {
        let (send, due) = mpsc::channel::<Forget>();
        let due = Arc::new(Mutex::new(due));
        for _ in 0..THREADS {
            let (due, notifier, later) = (Arc::clone(&due), Arc::clone(notifier), later.clone());
            thread::Builder::new().spawn(move || {
                loop {
                    let next = lock(&due).recv();
                    let Ok(Forget {
                        node,
                        grown,
                        waiting,
                    }) = next
                    else {
                        break;
                    };
                    let told = notifier.inode(node.0).and_then(|()| match grown {
                        Some(last) => notifier.store(node.0, last.at, &[last.byte]),
                        None => Ok(()),
                    });
                    if let Err(e) = told {
                        log(format_args!("the kernel kept pages of {}: {e}", node.0));
                    }
                    later.wake(waiting);
                }
            })?;
        }
        Ok(Self(send))
    }

    pub(super) fn forget(&self, forget: Forget) {
        // A dropped `Waiting` answers its program EIO.
        if self.0.send(forget).is_err() {
            log(format_args!("no thread forgets pages"));
        }
    }
}

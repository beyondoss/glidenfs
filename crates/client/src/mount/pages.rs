//! The kernel's pages of a file around a lock: forgotten before a program is
//! told it has one held at the server, and every write of the file answered
//! before a lock is told gone or weaker ([`cache`](crate::cache)).
//!
//! Writing pages out sends WRITE requests to this same mount, so the thread
//! that answers never waits for it: the call is parked, a thread here tells the
//! kernel, and the call is then made again.
use super::{later::Later, rule::Forgotten};
use crate::{
    fuse::{self, Notifier},
    log,
    sync::lock,
    syncer::{Asking, Line},
};
use glidenfs_kernels::ownership::NodeId;
use std::{
    collections::HashSet,
    io,
    sync::{
        Arc, Mutex,
        mpsc::{self, Sender},
    },
    thread,
    time::Duration,
};

/// Enough that a file whose pages are slow to go does not hold up the locks of
/// every other.
const THREADS: usize = 4;

/// The longest a recall waits for one file's writes.
const RECALLED: Duration = Duration::from_secs(10);

/// The one byte that moves the kernel's length of a file up, and where.
#[derive(Clone, Copy, Debug)]
pub(super) struct Last {
    pub(super) at: u64,
    pub(super) byte: u8,
}

/// One file to wait for and forget, and the call that waits for it.
pub(super) struct Forget {
    pub(super) node: NodeId,
    pub(super) grown: Option<Last>,
    /// With [`Forgotten::Written`], every write of the file is waited for.
    pub(super) then: Forgotten,
    /// Whether the kernel drops the file's pages: not for a lock of a file
    /// that is lent, which nobody else changes.
    pub(super) drop_pages: bool,
    pub(super) waiting: fuse::Waiting,
}

/// The way to have it done.
pub(super) struct Pages {
    send: Sender<Forget>,
    /// Who makes our `fdatasync`s.
    pub(super) asking: Arc<Asking>,
    /// The calls whose file's writes could not be waited for.
    pub(super) unsynced: Arc<Mutex<HashSet<u64>>>,
}

impl Pages {
    pub(super) fn start(notifier: &Arc<Notifier>, later: &Later) -> io::Result<Self> {
        let (send, due) = mpsc::channel::<Forget>();
        let due = Arc::new(Mutex::new(due));
        let asking = Arc::new(Asking::default());
        let unsynced = Arc::new(Mutex::new(HashSet::new()));
        for _ in 0..THREADS {
            let (due, notifier, later) = (Arc::clone(&due), Arc::clone(notifier), later.clone());
            let (asking, unsynced) = (Arc::clone(&asking), Arc::clone(&unsynced));
            thread::Builder::new().spawn(move || {
                let mut line = Line::default();
                loop {
                    let next = lock(&due).recv();
                    let Ok(Forget {
                        node,
                        grown,
                        then,
                        drop_pages,
                        waiting,
                    }) = next
                    else {
                        break;
                    };
                    if then == Forgotten::Written
                        && let Err(e) = line.sync(&asking, node.0, None)
                    {
                        log(format_args!("writes of {} are not waited for: {e}", node.0));
                        lock(&unsynced).insert(waiting.unique());
                    } else if drop_pages {
                        let told = notifier.inode(node.0).and_then(|()| match grown {
                            Some(last) => notifier.store(node.0, last.at, &[last.byte]),
                            None => Ok(()),
                        });
                        if let Err(e) = told {
                            log(format_args!("the kernel kept pages of {}: {e}", node.0));
                        }
                    }
                    later.wake(waiting);
                }
            })?;
        }
        Ok(Self {
            send,
            asking,
            unsynced,
        })
    }

    /// Have every write of `nodes` answered on a thread of its own, which then
    /// calls `done`: also when that is not known after [`RECALLED`].
    pub(super) fn flush(&self, nodes: Vec<NodeId>, done: impl FnOnce() + Send + 'static) {
        let asking = Arc::clone(&self.asking);
        let started = thread::Builder::new().spawn(move || {
            let mut line = Line::default();
            for node in nodes {
                if let Err(e) = line.sync(&asking, node.0, Some(RECALLED)) {
                    // A program's call may hold the file's lock in the kernel
                    // while it waits for the grant: it cannot wait for us too.
                    log(format_args!(
                        "lent: {} is given back with writes not waited for: {e}",
                        node.0
                    ));
                }
            }
            done();
        });
        // `done` went with the closure: the link sees the thread is gone.
        if let Err(e) = started {
            log(format_args!("lent: no thread writes mapped pages out: {e}"));
        }
    }

    pub(super) fn forget(&self, forget: Forget) {
        // A dropped `Waiting` answers its program EIO.
        if self.send.send(forget).is_err() {
            log(format_args!("no thread forgets pages"));
        }
    }
}

//! The kernel's pages of a file around a lock: forgotten before a program is
//! told it has one held at the server, and every write of the file answered
//! before an unlock or a read lock of a file that is not lent, and before a
//! write lock of a lent one is let go or made weaker ([`cache`](crate::cache)).
//!
//! Writing pages out sends WRITE requests to this same mount, so the thread
//! that answers never waits for it: the call is parked, a thread here tells the
//! kernel, and the call is then made again.
use super::{later::Later, rule::Forgotten};
use crate::{
    fuse::{self, Device, Notifier},
    log,
    nfs::{self, Client},
    owner::Owner,
    sync::lock,
    syncer,
};
use glidenfs_kernels::ownership::{GrantId, NodeId, holder::Event};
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

/// Between tries at a writeback that could not be started.
const RETRY: Duration = Duration::from_secs(1);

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

/// Every write of the mount answered, those of `node` among them.
fn write_out(device: &Device, node: NodeId) -> io::Result<()> {
    syncer::write_back(device)?;
    syncer::written(|| {
        log(format_args!(
            "a lock of {} waits: writes are still out",
            node.0
        ));
    })
}

/// The way to have it done.
pub(super) struct Pages {
    send: Sender<Forget>,
    /// The mount's, for its `syncfs`.
    device: Arc<Device>,
    /// The calls whose file's writes could not be waited for.
    pub(super) unsynced: Arc<Mutex<HashSet<u64>>>,
    /// The grants whose writes are being waited for before they are given
    /// back.
    held_back: Arc<Mutex<HashSet<GrantId>>>,
}

impl Pages {
    pub(super) fn start(
        device: &Arc<Device>,
        notifier: &Arc<Notifier>,
        later: &Later,
    ) -> io::Result<Self> {
        let (send, due) = mpsc::channel::<Forget>();
        let due = Arc::new(Mutex::new(due));
        let unsynced = Arc::new(Mutex::new(HashSet::new()));
        for _ in 0..THREADS {
            let (due, notifier, later) = (Arc::clone(&due), Arc::clone(notifier), later.clone());
            let (device, unsynced) = (Arc::clone(device), Arc::clone(&unsynced));
            thread::Builder::new().spawn(move || {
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
                        && let Err(e) = write_out(&device, node)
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
            device: Arc::clone(device),
            unsynced,
            held_back: Arc::default(),
        })
    }

    /// Wait for every write of the mount on a thread of its own, then say the
    /// recalled grant `number` is drained. It does not go back until they are
    /// answered, however long; they are answered here meanwhile. One wait for
    /// a grant at a time.
    pub(super) fn give_after_writes(
        &self,
        owner: &Arc<Owner>,
        client: &Arc<Client>,
        number: GrantId,
    ) -> io::Result<()> {
        if !lock(&self.held_back).insert(number) {
            return Ok(());
        }
        let (device, held_back) = (Arc::clone(&self.device), Arc::clone(&self.held_back));
        let (owner, client) = (Arc::clone(owner), Arc::clone(client));
        let started = thread::Builder::new().spawn(move || {
            let waits = || {
                log(format_args!(
                    "lent: recall_waits_total={}: grant {} is not given back: writes are still out",
                    nfs::counted(&client.counts.recall_waits),
                    number.0
                ));
            };
            let held =
                || owner.holder(|h| h.grants.iter().any(|g| g.number == number && !g.drained));
            let mut tried = 0_u32;
            // Gone: lost or revoked, which is counted where it happens. Or a
            // write of it cannot be answered here.
            while held() {
                let done = syncer::write_back(&device);
                let Err(e) = done.and_then(|()| syncer::written(waits)) else {
                    if let Err(e) = owner.event(Event::Drained { number }, owner.clock()) {
                        log(format_args!("lent: grant {} stays: {e}", number.0));
                    }
                    owner.poke();
                    break;
                };
                if tried.is_multiple_of(10) {
                    waits();
                    log(format_args!("writes are not waited for: {e}"));
                }
                tried = tried.wrapping_add(1);
                thread::sleep(RETRY);
            }
            lock(&held_back).remove(&number);
        });
        match started {
            Ok(_thread) => Ok(()),
            Err(e) => {
                lock(&self.held_back).remove(&number);
                Err(e)
            }
        }
    }

    pub(super) fn forget(&self, forget: Forget) {
        // A dropped `Waiting` answers its program EIO.
        if self.send.send(forget).is_err() {
            log(format_args!("no thread forgets pages"));
        }
    }
}

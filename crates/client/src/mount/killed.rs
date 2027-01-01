//! A call whose program was killed while a thread still had it. The kernel was
//! answered EINTR then; once the call is done, what it got is given back, and
//! the kernel is told of what it changed.
use super::{
    Asked, Caller, LONGEST_PAUSE, Mount, PAUSE, Reply, Step,
    files::{answered, range},
    rule::Forgotten,
};
use crate::{
    fuse::{Call, Lock, LockKind, On, Request},
    log,
    metrics::At,
    nfs::Unique,
    pool, wait,
};
use glidenfs_kernels::ownership::NodeId;
use std::time::Duration;

/// The first word of a reply: the node of an entry, the handle of an open.
fn word(data: &[u8], at: usize) -> Option<u64> {
    let bytes = data.get(at..)?.first_chunk()?;
    Some(u64::from_ne_bytes(*bytes))
}

/// The length of an entry, which an open's answer follows in CREATE's.
const ENTRY: usize = 128;

impl Mount {
    /// `request` was answered before its call was done, and `reply` is what it
    /// came to.
    pub(super) fn give_up(&self, request: Box<Request>, reply: &Reply) {
        let header = request.header();
        let Some(call) = request.call() else { return };
        let node = NodeId(header.nodeid);
        if let Reply::Data(data) = reply {
            self.give_back_reply(&request, &call, data);
        }
        // Whatever it came to: the kernel was told only that it was cut off.
        let named = |parent: NodeId, name: &[u8]| (parent, Some(name.to_vec()));
        let changed = match call {
            Call::Write { .. } | Call::Setattr { .. } => vec![(node, None)],
            Call::Create { name, .. }
            | Call::Mkdir { name, .. }
            | Call::Mknod { name, .. }
            | Call::Symlink { name, .. }
            | Call::Unlink { name }
            | Call::Rmdir { name } => vec![named(node, name)],
            Call::Link { node: object, name } => {
                vec![named(node, name), (NodeId(object), None)]
            }
            Call::Rename {
                name, to, new_name, ..
            } => vec![named(node, name), named(NodeId(to), new_name)],
            _ => return,
        };
        if let Some(pages) = self.pages.get() {
            pages.changed(changed);
        }
    }

    /// What `data` would have handed the program: a node the kernel counts, an
    /// open, a lock.
    fn give_back_reply(&self, request: &Request, call: &Call<'_>, data: &[u8]) {
        let node = NodeId(request.header().nodeid);
        let forget = |node: Option<u64>| {
            if let Some(node) = node.filter(|&node| node != 0) {
                self.forget([(NodeId(node), 1)]);
            }
        };
        let release = |of: NodeId, directory: bool, handle: Option<u64>| {
            if let Some(handle) = handle {
                self.made_for_the_dead(request, of, || Call::Release {
                    directory,
                    handle,
                    flock: None,
                });
            }
        };
        match *call {
            Call::Lookup { .. }
            | Call::Mkdir { .. }
            | Call::Mknod { .. }
            | Call::Symlink { .. }
            | Call::Link { .. } => forget(word(data, 0)),
            Call::Open { directory, .. } => release(node, directory, word(data, 0)),
            Call::Create { .. } => {
                let made = word(data, 0);
                release(made.map_or(node, NodeId), false, word(data, ENTRY));
                forget(made);
            }
            Call::Setlk {
                handle,
                owner,
                lock: asked,
                flock,
                ..
            } if asked.kind != LockKind::Unlock => {
                let unique = request.unique();
                let had = crate::sync::lock(&self.had).remove(&unique);
                let setlk = |lock: Lock| {
                    // Nothing was written under a lock nobody heard of.
                    self.remember(unique, |note| note.forgotten = Some(Forgotten::Written));
                    self.made_for_the_dead(request, node, || Call::Setlk {
                        handle,
                        owner,
                        lock,
                        flock,
                        wait: false,
                    });
                };
                setlk(Lock {
                    kind: LockKind::Unlock,
                    ..asked
                });
                // What the same owner held of these bytes before, which another
                // process with this open may count on.
                let asked = range(asked);
                for held in had.into_iter().flatten() {
                    let (lo, hi) = (held.lo.max(asked.lo), held.hi.min(asked.hi));
                    if lo <= hi {
                        let held = crate::nfs::Range { lo, hi, ..held };
                        let kind = LockKind::Unlock;
                        let pid = 0;
                        let blank = Lock {
                            start: 0,
                            end: 0,
                            kind,
                            pid,
                        };
                        setlk(answered(blank, Some((held, pid))));
                    }
                }
            }
            _ => {}
        }
    }

    /// Make the call `made` of `node` for a program that is gone, until it is
    /// done: what is not given back nobody else ever would.
    fn made_for_the_dead<'c>(&self, request: &Request, node: NodeId, made: impl Fn() -> Call<'c>) {
        let (header, unique) = (request.header(), request.unique());
        let ran = || self.ran(unique);
        let mut pause: Duration = PAUSE;
        let mut waits = None;
        loop {
            let mut asked = Asked {
                node,
                unique,
                caller: Caller::new(header.pid, header.uid, header.gid),
                request,
                once: self.client.request(Unique(unique), &ran),
                at: At::Here,
            };
            let done = self.dispatch(&mut asked, made());
            drop(asked);
            match done {
                // Had: a lock that the kernel's pages were still to be dropped for.
                Ok(_)
                | Err(Step::Pages {
                    then: Forgotten::Locked,
                    ..
                }) => return,
                Err(Step::Done(Reply::Fail(e) | Reply::Said(e))) => {
                    return log(format_args!(
                        "what request {unique} of a killed program got is not given back: {e}"
                    ));
                }
                Err(Step::Done(_) | Step::Leave) => {
                    return log(format_args!(
                        "what request {unique} of a killed program got may not be given back"
                    ));
                }
                Err(Step::Again | Step::Held | Step::Park { .. } | Step::Pages { .. }) => {}
            }
            // The server may be waiting for a folder this request holds.
            self.let_go(unique);
            pool::waits_in_place();
            waits
                .get_or_insert_with(|| wait::on(On::ServerLater))
                .sleep(pause);
            pause = (pause * 2).min(LONGEST_PAUSE);
        }
    }
}

//! What the link asks of the mount: the session, where a lent folder is, and
//! the opens and locks only its grant protects.
use super::Mount;
use crate::{
    link::{self, Adoption, Ended, File, Identity, Link, LocalOpen},
    log,
    nfs::{self, OpenId, Route},
    sync::lock,
    tree::{Handle, ROOT},
};
use glidenfs_kernels::ownership::{
    self, GrantId, Node, NodeId, Position,
    holder::{Clock, log_end},
    is_covered,
};
use glidenfs_wire::owner::{AdoptLock, Adopted, Change, Made, Object, OwnerId, SessionId};
use std::{
    io,
    sync::{Arc, Weak, atomic::Ordering, mpsc},
    thread,
    time::Duration,
};

/// How often a mount without a link looks whether it may have the next.
const RENEWAL: Duration = Duration::from_millis(100);
/// The longest an unmount waits for the server.
const LEAVE: Duration = Duration::from_secs(10);

/// The link must not keep the mount alive.
struct Lent(Weak<Mount>);

impl link::Host for Lent {
    fn session(&self) -> Option<SessionId> {
        self.0.upgrade()?.client.session_id().map(SessionId)
    }

    fn session_gone(&self, old: SessionId) {
        if let Some(mount) = self.0.upgrade()
            && let Err(e) = mount.client.session_gone(old.0)
        {
            log(format_args!("owner link: no new session: {e}"));
        }
    }

    fn clock(&self) -> Clock {
        self.0.upgrade().map_or(
            Clock {
                now: Default::default(),
                generation: 0,
            },
            |mount| mount.owner.clock(),
        )
    }

    fn lent(&self, fileids: &[u64]) -> Node {
        self.0
            .upgrade()
            .map_or_else(Vec::new, |mount| mount.lent_chain(fileids))
    }

    fn adoption(&self, grant: GrantId) -> Adoption {
        self.0
            .upgrade()
            .map_or_else(Adoption::default, |mount| mount.adoption(grant))
    }

    fn place(&self, at: Position) -> io::Result<bool> {
        match self.0.upgrade() {
            Some(mount) => mount.place(at),
            None => Ok(false),
        }
    }

    fn rehandled(&self, old: &Handle, new: &Handle) -> io::Result<()> {
        self.0.upgrade().map_or(Ok(()), |mount| {
            mount
                .client
                .rehandle(&old.0, &new.0)
                .map_err(io::Error::other)
        })
    }

    fn adopted(&self, _grant: GrantId, page: &Adopted) -> io::Result<()> {
        match self.0.upgrade() {
            Some(mount) => mount.adopted(page),
            None => Ok(()),
        }
    }
}

impl Mount {
    /// Borrow folders of the server: run the link of `owner` on its own
    /// connection.
    pub fn lend(self: &Arc<Self>, route: Route, owner: ownership::OwnerId) -> io::Result<()> {
        self.reconcile()?;
        let mut link = self.line(owner);
        let mount = Arc::downgrade(self);
        let mut spent = owner;
        thread::Builder::new().spawn(move || {
            loop {
                let ended = link.run(&route);
                log(format_args!("the owner link ended: {ended:?}"));
                // A link may not go on under an id that is spent; another
                // ending is for good.
                if ended != Ended::NewOwner {
                    return;
                }
                link = loop {
                    let Some(mount) = mount.upgrade() else { return };
                    match mount.next_owner(spent) {
                        Ok(Some(owner)) => {
                            spent = owner;
                            break mount.line(owner);
                        }
                        Ok(None) => {}
                        Err(e) => log(format_args!("no new owner id: {e}")),
                    }
                    drop(mount);
                    thread::sleep(RENEWAL);
                };
            }
        })?;
        Ok(())
    }

    /// The id of the next link, after the one of `spent`: the one a loss made,
    /// once no file it took is open, or with nothing lost a new one at once.
    /// `None`: not yet.
    fn next_owner(&self, spent: ownership::OwnerId) -> io::Result<Option<ownership::OwnerId>> {
        self.clear_if_done();
        if self.owner.id() == spent && !self.owner.renew()? {
            return Ok(None);
        }
        Ok(Some(self.owner.id()))
    }

    /// The file system is unmounted: give what is lent back and end the
    /// session, so that the next mount is answered at once. A server that does
    /// not answer holds this for [`LEAVE`] at most.
    pub fn leave(self: &Arc<Self>) {
        let (done, told) = mpsc::channel();
        let mount = Arc::clone(self);
        let left = thread::Builder::new().spawn(move || {
            let link = lock(&mount.link).clone();
            if link.is_none_or(|link| link.leave(LEAVE)) {
                // Nobody listens once the time is up.
                let _ = done.send(mount.client.depart());
            }
        });
        let why = match left.map(|_thread| told.recv_timeout(LEAVE)) {
            Ok(Ok(Ok(()))) => return,
            Ok(Ok(Err(e))) => e.to_string(),
            Ok(Err(_)) => format!("the server had not taken it all in {LEAVE:?}"),
            Err(e) => e.to_string(),
        };
        self.client
            .counts
            .left_unfinished
            .fetch_add(1, Ordering::Relaxed);
        log(format_args!(
            "unmounted without a goodbye ({why}); the lease ends what is held, \
             and what was not fsynced stays in the log"
        ));
    }

    /// A link for `owner`, which is now the mount's.
    fn line(self: &Arc<Self>, owner: ownership::OwnerId) -> Arc<Link> {
        let identity = Identity {
            owner: OwnerId(owner.0.to_le_bytes()),
            cred: nfs::Cred::default(),
        };
        let host = Arc::new(Lent(Arc::downgrade(self)));
        let link = Arc::new(Link::new(Arc::clone(&self.owner), host, identity));
        *lock(&self.link) = Some(Arc::clone(&link));
        link
    }

    /// Our chain of the folder the server names by these fileids, the export's
    /// root first. A folder above the mount's root covers all of it.
    fn lent_chain(&self, fileids: &[u64]) -> Node {
        let state = self.owner.state();
        let root = state.tree.attr(ROOT).map(|attr| attr.fileid);
        let below = fileids
            .iter()
            .position(|id| Some(*id) == root)
            .and_then(|at| fileids.get(at + 1..))
            .unwrap_or_default();
        let ours = below.iter().map(|id| {
            // A folder this mount does not know covers nothing it does.
            state.tree.of_fileid(*id).unwrap_or(NodeId(0))
        });
        std::iter::once(ROOT).chain(ours).collect()
    }

    /// Look up the file of the change at `at` where the server, which has the
    /// log only up to there, may still name it: by the names it has here, and
    /// by those that later entries take from it.
    fn place(&self, at: Position) -> io::Result<bool> {
        let Some(entry) = self.owner.entry(at)? else {
            return Ok(false);
        };
        let node = entry.stamp.node;
        let (handle, mut names) = {
            let state = self.owner.state();
            let Some(handle) = state.tree.handle(node) else {
                return Ok(false);
            };
            let mut names = Vec::new();
            for chain in state.tree.chains(node) {
                let Some(folder) = chain.iter().rev().nth(1) else {
                    continue;
                };
                let (Some(at), Some(all)) = (state.tree.handle(*folder), state.tree.names(*folder))
                else {
                    continue;
                };
                names.extend(
                    all.filter(|(_, named)| *named == node)
                        .map(|(name, _)| (at, name.to_vec())),
                );
            }
            (handle, names)
        };
        let end = self.owner.holder(log_end);
        for position in at.0 + 1..=end.0 {
            if let Some(later) = self.owner.entry(Position(position))? {
                self.names_taken(&later.change()?.1, &mut names);
            }
        }
        let cred = nfs::Cred::default();
        Ok(names.iter().any(|(folder, name)| {
            let found = self.client.lookup(&cred, &folder.0, name);
            found.is_ok_and(|found| found.handle == handle.0)
        }))
    }

    /// The names `change` takes away or gives to something else.
    fn names_taken(&self, change: &Change<'_>, into: &mut Vec<(Handle, Vec<u8>)>) {
        let at = |folder: &Object<'_>| match folder {
            Object::Held { handle } => crate::mount::handle(handle.0).ok(),
            Object::Created { id } => self.owner.state().tree.handle(NodeId(id.0)),
        };
        let taken = match change {
            Change::Remove { parent, name, .. } => vec![(parent, name)],
            Change::Rename {
                from, old, to, new, ..
            } => vec![(from, old), (to, new)],
            _ => Vec::new(),
        };
        into.extend(
            taken
                .into_iter()
                .filter_map(|(folder, name)| Some((at(folder)?, name.0.to_vec()))),
        );
    }

    fn adoption(&self, number: GrantId) -> Adoption {
        let state = self.owner.state();
        let grants = &state.owned.holder().grants;
        let Some(node) = grants.iter().find(|g| g.number == number).map(|g| &g.node) else {
            return Adoption::default();
        };
        let mut adoption = Adoption::default();
        for open in self.client.locals() {
            if self.client.lost(open.id) {
                continue;
            }
            let of = NodeId(open.node);
            let names = state.tree.named_chains(of);
            // Locks on a file of several names go with the first grant given
            // back, and their opens with them.
            let under = match names.as_slice() {
                [] => open.grant == number.0,
                [one] => is_covered(node, one),
                many => many.iter().any(|chain| is_covered(node, chain)) || !open.locks.is_empty(),
            };
            if !under {
                continue;
            }
            let file = state
                .named(of)
                .map_or(File::Made(Made(open.node)), File::Held);
            adoption.opens.push(LocalOpen {
                id: open.id.0,
                file,
                access: open.access as u32,
            });
            for locks in &open.locks {
                adoption
                    .locks
                    .extend(locks.held.iter().map(|range| AdoptLock {
                        open: open.id.0,
                        owner: locks.owner.0,
                        offset: range.lo,
                        length: (range.hi - range.lo).saturating_add(1),
                        write: range.write,
                    }));
            }
        }
        adoption
    }

    fn adopted(&self, page: &Adopted) -> io::Result<()> {
        for open in page.opens.iter() {
            let id = OpenId(open.id);
            let Some(local) = self.client.local(id) else {
                continue;
            };
            let handle = self.owner.state().tree.handle(NodeId(local.node));
            let handle =
                handle.ok_or_else(|| io::Error::other("an adopted file with no handle"))?;
            self.client
                .adopted_open(id, open.stateid, &handle.0)
                .map_err(io::Error::other)?;
            lock(&self.opens).insert(open.id, NodeId(local.node));
        }
        for locks in page.locks.iter() {
            self.client
                .adopted_lock(
                    OpenId(locks.open),
                    nfs::LockOwner(locks.owner),
                    locks.stateid,
                )
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

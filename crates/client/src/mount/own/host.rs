//! What the link asks of the mount: the session, where a lent folder is, and
//! the opens and locks only its grant protects.
use super::{
    Mount,
    side::{Lent, Side},
};
use crate::mount::{Served, rule};
use crate::platform::{Platform, Word};
use crate::{
    link::{self, Adoption, Ended, File, Identity, Link, LocalOpen, Placed},
    log,
    nfs::{self, Access, OpenId, Route},
    owner::State,
    pool::{self, End},
    ring,
    sync::lock,
    tree::{self, Handle},
};
use glidenfs_kernels::ownership::{
    self, GrantId, Node, NodeId, Position,
    holder::{Clock, log_end},
    is_covered,
};
use glidenfs_wire::{
    attr::FileType,
    owner::{AdoptLock, Adopted, Change, Made, Object, OwnerId, SessionId},
    status::{NOENT, NOTDIR, STALE},
};
use std::{
    collections::HashSet,
    io,
    path::PathBuf,
    sync::{
        Arc, Weak,
        atomic::Ordering,
        mpsc::{self, Receiver, RecvTimeoutError, TryRecvError},
    },
    time::{Duration, Instant},
};

/// How often a mount without a link looks whether it may have the next.
const RENEWAL: Duration = Duration::from_millis(100);
/// The longest an unmount waits on a server that takes nothing more.
const LEAVE: Duration = Duration::from_secs(10);
/// How often an unmount looks whether the server took something more.
const LOOK: Duration = Duration::from_millis(100);

/// Run `link`, of the id `spent`, and when that id is over the next one's.
fn keep_lent(
    mount: Weak<Mount>,
    link: Arc<Link>,
    route: Route,
    spent: ownership::OwnerId,
) -> io::Result<()> {
    link.start(Arc::new(route), move |ended| {
        log(format_args!("the owner link ended: {ended:?}"));
        // A link may not go on under an id that is spent; another ending is
        // for good.
        if ended == Ended::NewOwner {
            next_link(mount, route, spent, Duration::ZERO);
        }
    })
}

/// After `pause`, start the link that follows the one of `spent`, once there
/// may be one.
fn next_link(mount: Weak<Mount>, route: Route, spent: ownership::OwnerId, pause: Duration) {
    let pool = match pool::pool() {
        Ok(pool) => pool,
        Err(e) => return log(format_args!("no thread for a new link: {e}")),
    };
    pool.after(pause, move || {
        let Some(held) = mount.upgrade() else { return };
        match held.next_owner(spent) {
            Ok(Some(owner)) => {
                let link = held.line(owner);
                if let Err(e) = keep_lent(mount, link, route, owner) {
                    log(format_args!("no new link: {e}"));
                }
                return;
            }
            Ok(None) => {}
            Err(e) => log(format_args!("no new owner id: {e}")),
        }
        drop(held);
        next_link(mount, route, spent, RENEWAL);
    });
}

/// How long the link waits for a file to be looked up before it goes on.
const SOON: Duration = Duration::from_millis(100);

/// The change whose file is being looked up, and what will be said of it.
pub(in crate::mount) type Looking = (Position, Receiver<io::Result<Placed>>);

/// The server did not say.
struct Unanswered;

/// What the server said of a name or a folder: `None` when it is not there.
fn answered<T>(said: nfs::Result<T>) -> Result<Option<T>, Unanswered> {
    match said {
        Ok(found) => Ok(Some(found)),
        Err(nfs::Error::Status { status, .. }) if [NOENT, STALE, NOTDIR].contains(&status) => {
            Ok(None)
        }
        Err(_) => Err(Unanswered),
    }
}

impl link::Host for Lent {
    fn session(&self) -> Option<SessionId> {
        let side = self.side()?;
        let made = side.client().made();
        // One left half reclaimed is gone on with, though no program calls.
        if made.is_none_or(|made| !made.reclaimed()) {
            side.make_session(None);
        }
        made.map(|made| SessionId(made.id()))
    }

    fn reclaimed(&self) -> bool {
        let side = self.side();
        side.is_some_and(|s| s.client().made().is_some_and(|made| made.reclaimed()))
    }

    fn session_gone(&self, old: SessionId) {
        if let Some(side) = self.side() {
            side.make_session(Some(old.0));
        }
    }

    fn copied(&self) {
        if let Some(side) = self.side()
            && let Err(e) = side.go_on_as_another()
        {
            log(format_args!("owner link: no name of a copy's own: {e}"));
        }
    }

    fn proceed(&self) {
        if let Some(side) = self.side() {
            side.proceed();
        }
    }

    fn clock(&self) -> Clock {
        self.side().map_or(
            Clock {
                now: Default::default(),
                generation: 0,
            },
            |side| side.owner().clock(),
        )
    }

    fn lent(&self, asked: Handle, fileids: &[u64]) -> Option<Node> {
        self.side()?.owner().state().tree.lent(asked, fileids)
    }

    fn drain(&self, grant: GrantId) -> bool {
        self.side().is_some_and(|side| side.drains(grant))
    }

    fn askable(&self, folder: Handle) -> bool {
        let Some(side) = self.side() else {
            return false;
        };
        // Only what is held and the pause after a give-back for our own call:
        // the rest was looked at when it was queued, and a request of ours
        // under it since does not take the ask back.
        let (held, own) = {
            let state = side.owner().state();
            let holder = state.owned.holder();
            let chain = state.tree.node_of(folder);
            let chain = chain.map(|node| rule::chain(&state, node));
            let held = chain.is_some_and(|chain| {
                let mut grants = holder.grants.iter();
                grants.any(|g| is_covered(&g.node, &chain) || is_covered(&chain, &g.node))
            });
            (held, holder.given.own_call)
        };
        // Not under the state's lock: `ask_for` takes it while it holds this.
        !held && !lock(side.asked()).paused(own, Instant::now())
    }

    fn adoption(&self, grant: GrantId) -> Adoption {
        self.side()
            .map_or_else(Adoption::default, |side| side.adoption(grant))
    }

    fn place(&self, at: Position) -> io::Result<Placed> {
        match self.side() {
            Some(side) => side.place(at),
            // The mount is going: the log stays for the next.
            None => Ok(Placed::Later),
        }
    }

    fn rehandled(&self, old: &Handle, new: &Handle) -> io::Result<()> {
        self.side().map_or(Ok(()), |side| {
            side.client()
                .rehandle(&old.0, &new.0)
                .map_err(io::Error::other)
        })
    }

    fn adopted(&self, _grant: GrantId, page: &Adopted) -> io::Result<()> {
        match self.side() {
            Some(side) => side.adopted(page),
            None => Ok(()),
        }
    }
}

impl Side {
    /// Have the session made on a thread of its own, one at a time: what is
    /// reclaimed under it may wait until the link has said who this is.
    fn make_session(&self, old: Option<[u8; 16]>) {
        if self.making().swap(true, Ordering::AcqRel) {
            return;
        }
        let asked = self.apart(move |mount| {
            let made = mount.client.make_session(old);
            mount.making.store(false, Ordering::Release);
            match made {
                Ok(()) => mount.owner.poke(),
                Err(e) => log(format_args!("owner link: no new session: {e}")),
            }
        });
        if let Err(e) = asked {
            self.making().store(false, Ordering::Release);
            log(format_args!("owner link: no thread for a new session: {e}"));
        }
    }

    /// This machine is a copy: the server's session and the client name it
    /// was made under are the original's.
    fn go_on_as_another(&self) -> io::Result<()> {
        let Some((_, _, ring)) = self.platform() else {
            return Ok(());
        };
        let name = ring::new_client_name()?;
        // The original's session is left whether or not the disk takes the
        // name.
        self.client()
            .copied([b"glidenfs-", name.as_slice()].concat())
            .map_err(io::Error::other)?;
        ring::keep_client_name(ring, &name)
    }

    /// Look for the file of the change at `at`, and where the server no
    /// longer has it, fail every open of it: that change is not made.
    fn place(&self, at: Position) -> io::Result<Placed> {
        let Some(entry) = self.owner().entry(at)? else {
            return Ok(Placed::Later);
        };
        let node = entry.stamp.node;
        let placed = self.look_apart(at, node)?;
        if placed == Placed::Nowhere {
            self.lose_file(at, node)?;
        }
        Ok(placed)
    }

    /// [`Mount::look`] on a thread of its own, one at a time: a lookup may find
    /// the session gone, and what is reclaimed under the next may wait until
    /// the link has said HELLO. One that takes longer is answered when the
    /// server asks about the change again.
    fn look_apart(&self, at: Position, node: NodeId) -> io::Result<Placed> {
        let mut looking = lock(self.looking());
        let said = match looking.take() {
            Some((of, said)) if of == at => said,
            Some((of, said)) if matches!(said.try_recv(), Err(TryRecvError::Empty)) => {
                *looking = Some((of, said));
                return Ok(Placed::Later);
            }
            _ => {
                let (tell, said) = mpsc::channel();
                self.apart(move |mount| {
                    // Nobody hears it where the link has ended.
                    let _ = tell.send(mount.look(at, node));
                    mount.owner.poke();
                })?;
                said
            }
        };
        match said.recv_timeout(SOON) {
            Ok(placed) => placed,
            Err(RecvTimeoutError::Timeout) => {
                *looking = Some((at, said));
                Ok(Placed::Later)
            }
            Err(RecvTimeoutError::Disconnected) => Ok(Placed::Later),
        }
    }

    /// The server no longer has `node`, so its change at `at` cannot be made:
    /// every call through an open of it fails from here on.
    fn lose_file(&self, at: Position, node: NodeId) -> io::Result<()> {
        log(format_args!(
            "LOST: the server no longer has file {}: its change {} is not made",
            node.0, at.0
        ));
        self.owner().state().tree.lose(node)?;
        let served: Vec<u64> = {
            let opens = lock(self.opens());
            let of = opens.iter().filter(|(_, served)| served.node == node);
            of.map(|(id, _)| *id).collect()
        };
        let local = self.client().locals_of(|of| of == node.0);
        for open in served
            .into_iter()
            .map(OpenId)
            .chain(local.iter().map(|o| o.id))
        {
            self.client().lose_open(open);
        }
        Ok(())
    }

    /// Whether the guest kernel may hold writes of a file under the grant
    /// `number`, which is going back: a file under it is open for writing, and
    /// may hold in mapped pages, or on the way from them, what is not in the
    /// log. A file a program closed but still has mapped is still open to the
    /// kernel, and here. True: they are being written back, and the holder
    /// hears when they are answered, or asks again.
    fn drains(&self, number: GrantId) -> bool {
        let writable = {
            let state = self.owner().state();
            let grants = &state.owned.holder().grants;
            let Some(grant) = grants.iter().find(|g| g.number == number) else {
                return false;
            };
            let under = self.under(&state, number, &grant.node);
            under.iter().any(|open| open.access != Access::Read)
        };
        let waits = writable.then(|| self.give_after_writes(number));
        let Some(waits) = waits.flatten() else {
            return false;
        };
        if let Err(e) = waits {
            // It is owed still, and asked again.
            log(format_args!("lent: no thread waits for writes: {e}"));
        }
        true
    }

    /// The opens answered here that only `grant`, of `node`, protects.
    fn under(&self, state: &State, number: GrantId, node: &Node) -> Vec<nfs::Local> {
        let locals = self.client().locals().into_iter();
        let covered = locals.filter(|open| {
            if self.client().lost(open.id) {
                return false;
            }
            let names = state.tree.named_chains(open.node);
            // Locks on a file of several names go with the first grant given
            // back, and their opens with them.
            match names.as_slice() {
                [] => open.grant == number,
                [one] => is_covered(node, one),
                many => many.iter().any(|chain| is_covered(node, chain)) || !open.locks.is_empty(),
            }
        });
        covered.collect()
    }

    fn adoption(&self, number: GrantId) -> Adoption {
        let state = self.owner().state();
        let grants = &state.owned.holder().grants;
        let Some(node) = grants.iter().find(|g| g.number == number).map(|g| &g.node) else {
            return Adoption::default();
        };
        let mut adoption = Adoption::default();
        for open in self.under(&state, number, node) {
            let of = open.node;
            let file = state
                .named(of)
                .map_or(File::Made(Made(open.node.0)), File::Held);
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
        // Locks of an open the server has: those listed under this grant, which
        // the holder unlists when it is told they are adopted.
        let listed: HashSet<u64> = {
            let holder = state.owned.holder();
            let under = holder.locks.iter();
            let under = under.filter(|l| l.number == number || l.linked);
            under.map(|l| l.id.0).collect()
        };
        if listed.is_empty() {
            return adoption;
        }
        for open in self.client().lent_opens(None) {
            if self.client().lost(open.id) {
                continue;
            }
            for locks in open.locks.iter().filter(|l| listed.contains(&l.name)) {
                let ranges = locks.held.iter();
                adoption.locks.extend(ranges.map(|range| AdoptLock {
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
        let mut nodes = Vec::new();
        for open in page.opens.iter() {
            let id = OpenId(open.id);
            let Some(local) = self.client().local(id) else {
                continue;
            };
            let handle = self.owner().state().tree.handle(local.node);
            let handle =
                handle.ok_or_else(|| io::Error::other("an adopted file with no handle"))?;
            self.client()
                .adopted_open(id, open.stateid, &handle.0)
                .map_err(io::Error::other)?;
            lock(self.opens()).insert(open.id, Served::of(local.node));
            nodes.push(local.node);
        }
        for locks in page.locks.iter() {
            self.client()
                .adopted_lock(
                    OpenId(locks.open),
                    nfs::LockOwner(locks.owner),
                    locks.stateid,
                )
                .map_err(io::Error::other)?;
        }
        self.show(nodes);
        Ok(())
    }

    /// Look each of `nodes` up by a name, on a thread of its own: only a LOOKUP
    /// makes the server remember the folder of a file, and while it has a file
    /// open whose folder it does not know it lends nobody anything. Nothing
    /// waits for it, and one that fails is only not known.
    fn show(&self, nodes: Vec<NodeId>) {
        if nodes.is_empty() {
            return;
        }
        let shown = self.apart(move |held| {
            // Not held over the lookups.
            let mount = Arc::downgrade(&held);
            drop(held);
            for node in nodes {
                let Some(mount) = mount.upgrade() else { return };
                let (names, _) = mount.owner.state().tree.seen_at(node);
                if let Some((folder, name)) = names.first() {
                    let _ = mount.client.lookup(&nfs::Cred::default(), &folder.0, name);
                }
            }
        });
        if let Err(e) = shown {
            log(format_args!("lent: no thread to show opened files: {e}"));
        }
    }
}

impl Mount {
    /// Borrow folders of the server: run the link of `owner` on its own
    /// connection.
    pub fn lend(self: &Arc<Self>, route: Route, owner: ownership::OwnerId) -> io::Result<()> {
        self.reconcile()?;
        // An id set aside is said first, until the server has its grants back:
        // the client that carries it lives on, so nothing else ends them.
        let unreturned = self.owner.spent()?;
        let spent = unreturned.unwrap_or(owner);
        let link = self.line(spent);
        if unreturned.is_some() {
            link.renew();
        }
        keep_lent(Arc::downgrade(self), link, route, spent)
    }

    /// Take the platform's word from `platform`, and borrow folders only if
    /// `borrows`. Before [`Mount::lend`].
    pub(in crate::mount) fn hears(&self, platform: Platform, borrows: bool, ring: PathBuf) {
        // Said once, by the worker that made the mount.
        let _ = self.platform.set((platform, borrows, ring));
        let owner = Arc::clone(&self.owner);
        self.client.hold_while(Box::new(move || owner.unworded()));
        let owner = Arc::clone(&self.owner);
        self.client.named_by(Box::new(move |handle| {
            let state = owner.state();
            let node = state.tree.node_of(Handle(handle.try_into().ok()?))?;
            let (folder, name) = state.tree.seen_at(node).0.into_iter().next()?;
            Some((folder.0.to_vec(), name))
        }));
    }

    /// Do what the platform says.
    pub(in crate::mount) fn listen(self: &Arc<Self>, end: &Arc<End>) -> io::Result<()> {
        let Some((platform, ..)) = self.platform.get() else {
            return Ok(());
        };
        let (there, mount) = (Arc::downgrade(self), Arc::downgrade(self));
        platform.listen(
            end,
            move || there.strong_count() > 0,
            move |word| {
                let Some(mount) = mount.upgrade() else {
                    return false;
                };
                let link = lock(&mount.link).clone();
                let Some(link) = link else { return false };
                match word {
                    Word::Sleep(patience) => link.prepare_sleep(patience),
                    Word::Woke { copy, about } => link
                        .woke_about(copy, about)
                        .inspect_err(|e| log(format_args!("the platform's word: {e}")))
                        .is_ok(),
                }
            },
        )
    }

    /// The id of the next link, after the one of `spent`: the one a loss made,
    /// once no file it took is open, or with nothing lost a new one at once.
    /// `None`: not yet.
    fn next_owner(&self, spent: ownership::OwnerId) -> io::Result<Option<ownership::OwnerId>> {
        // Copied again meanwhile: every call waits until that is settled.
        let link = lock(&self.link).clone();
        if let Some(link) = link
            && link.unworded()?
        {
            return Ok(None);
        }
        // Its link ended: the server has nothing of it left.
        self.owner.returned(spent)?;
        self.clear_if_done();
        if self.owner.id() == spent && !self.owner.renew()? {
            return Ok(None);
        }
        Ok(Some(self.owner.id()))
    }

    /// The file system is unmounted: give what is lent back and end the
    /// session, so that the next mount is answered at once. It takes as long
    /// as the server goes on taking it; one that takes nothing more for
    /// [`LEAVE`] is left to the lease.
    pub fn leave(self: &Arc<Self>) {
        self.hand_back(None);
    }

    /// The process is to end and the mount to go on: send the log and give
    /// what is lent back, as [`Mount::leave`] does, and by `by` at the latest.
    /// The session stays, and with it every open and lock, for the next
    /// process.
    pub(crate) fn give_all_back(self: &Arc<Self>, by: Instant) {
        self.hand_back(Some(by));
    }

    /// `stop`: by when a stopping process gives up. `None`: an unmount.
    fn hand_back(self: &Arc<Self>, stop: Option<Instant>) {
        let (done, told) = mpsc::channel();
        let mount = Arc::clone(self);
        let link = lock(&self.link).clone();
        let line = link.clone();
        let left = pool::pool().map(|pool| {
            pool.run(move || {
                if line.is_none_or(|link| link.leave()) {
                    // Nobody listens once it is given up.
                    let _ = done.send(match stop {
                        None => mount.client.depart(),
                        Some(_) => Ok(()),
                    });
                }
            });
        });
        let why = match left {
            Ok(()) => self.while_taken(&told, stop),
            Err(e) => Some(e.to_string()),
        };
        let Some(why) = why else {
            // Nothing is owed: its connection goes too.
            if let Some(link) = link {
                link.stop();
            }
            return;
        };
        if let Some(link) = link {
            link.stop();
        }
        if stop.is_some() {
            log(format_args!(
                "stopped_unfinished: not everything was given back ({why}); the next process \
                 sends what stays in the log, unless the lease ends first and somebody else \
                 is lent the folder"
            ));
            return;
        }
        let total = nfs::counted(&self.client.counts.left_unfinished);
        let given_back = self
            .owner
            .holder(|h| h.grants.is_empty() && h.entries.is_empty());
        let left = if given_back {
            "every change was taken and every grant given back"
        } else {
            "the lease ends what is held, and what was not sent stays in the log"
        };
        log(format_args!(
            "left_unfinished_total={total}: unmounted without a goodbye ({why}); the server keeps this client \
             until its lease ends; {left}"
        ));
    }

    /// Wait for the goodbye as long as something of it gets done. `None`: it
    /// is said; else why not.
    fn while_taken(&self, told: &Receiver<nfs::Result<()>>, by: Option<Instant>) -> Option<String> {
        let left = || {
            let progress = self.owner.progress();
            let grants = self.owner.holder(|h| h.grants.len());
            let opens = self.client.open_count();
            (progress.applied, progress.base, grants, opens)
        };
        let (mut last, mut since) = (left(), Instant::now());
        loop {
            match told.recv_timeout(LOOK) {
                Ok(Ok(())) => return None,
                Ok(Err(e)) => return Some(e.to_string()),
                Err(RecvTimeoutError::Disconnected) => {
                    return Some("the link ended first".to_owned());
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            let now = left();
            if now != last {
                (last, since) = (now, Instant::now());
            } else if since.elapsed() >= LEAVE {
                return Some(format!("the server took nothing more for {LEAVE:?}"));
            }
            if by.is_some_and(|by| Instant::now() >= by) {
                return Some("the stop may take no longer".to_owned());
            }
        }
    }

    /// A link for `owner`, which is now the mount's.
    fn line(self: &Arc<Self>, owner: ownership::OwnerId) -> Arc<Link> {
        let identity = Identity {
            owner: OwnerId(owner.0.to_le_bytes()),
            cred: nfs::Cred::default(),
        };
        let host = Arc::new(Lent::new(self));
        let link = Arc::new(Link::new(Arc::clone(&self.owner), host, identity));
        // A sleep said to an earlier worker or link still stands.
        if self.platform.get().is_some_and(|(p, ..)| p.asleep()) {
            link.sleep();
        }
        *lock(&self.link) = Some(Arc::clone(&link));
        link
    }

    /// Look `node` up where the server, which has the log only up to `at`,
    /// may still name it: by the names it has here and
    /// those that later entries take from it, then in every folder it is known
    /// to be in. A folder need not be listed: what is known of one goes with
    /// its grant and with any node dropped from it. A file in none of them that
    /// still has a name is looked for in every folder: one not found may have
    /// been moved past the walk, so only a file with no name is given up.
    fn look(&self, at: Position, node: NodeId) -> io::Result<Placed> {
        // A file the server had is named by its handle in the change itself.
        let logged = match self.owner.entry(at)? {
            Some(entry) => match entry.change()?.1 {
                Change::Write {
                    file: Object::Held { handle },
                    ..
                }
                | Change::Setattr {
                    object: Object::Held { handle },
                    ..
                }
                | Change::Link {
                    object: Object::Held { handle },
                    ..
                } => Some(crate::mount::handle(handle.0)?),
                _ => None,
            },
            None => None,
        };
        let (handle, mut names, mut folders) = {
            let state = self.owner.state();
            // Its create's answer has not been read: nothing is known yet.
            let Some(handle) = state.handle(node).or(logged) else {
                return Ok(Placed::Later);
            };
            let (names, folders) = state.tree.seen_at(node);
            (handle, names, folders)
        };
        let end = self.owner.holder(log_end);
        for position in at.0 + 1..=end.0 {
            if let Some(later) = self.owner.entry(Position(position))? {
                self.names_taken(&later.change()?.1, &mut names);
            }
        }
        folders.extend(names.iter().map(|(folder, _)| *folder));
        folders.sort_unstable_by_key(|folder| folder.0);
        folders.dedup();
        let cred = nfs::Cred::default();
        // Only a LOOKUP makes the server remember.
        let shows = |folder: &Handle, name: &[u8]| {
            answered(self.client.lookup(&cred, &folder.0, name))
                .map(|found| found.is_some_and(|found| found.handle == handle.0))
        };
        for (folder, name) in &names {
            match shows(folder, name) {
                Ok(true) => return Ok(Placed::Found),
                Ok(false) => {}
                Err(Unanswered) => return Ok(Placed::Later),
            }
        }
        for folder in &folders {
            let Ok(listed) = answered(self.everything(&cred, &folder.0)) else {
                return Ok(Placed::Later);
            };
            for (name, object) in listed.into_iter().flatten() {
                if object.handle != handle.0 {
                    continue;
                }
                match shows(folder, &name) {
                    Ok(true) => return Ok(Placed::Found),
                    Ok(false) => {}
                    Err(Unanswered) => return Ok(Placed::Later),
                }
            }
        }
        match answered(self.client.getattr(&cred, &handle.0)) {
            Ok(Some(attr)) if attr.links > 0 => self.search(&cred, handle),
            Ok(_) => Ok(Placed::Nowhere),
            Err(Unanswered) => Ok(Placed::Later),
        }
    }

    /// Look in every folder of the mount for the file of `handle`, those lent
    /// here first: after a restart of the machine none are known to be. A folder
    /// that does not answer is passed by. `Later`: not found this time.
    fn search(&self, cred: &nfs::Cred, handle: Handle) -> io::Result<Placed> {
        // Walked from the end.
        let mut folders: Vec<Handle> = {
            let state = self.owner.state();
            let lent = state.owned.holder().grants.iter();
            let lent = lent.filter_map(|g| state.tree.handle(*g.node.last()?));
            state
                .tree
                .handle(tree::ROOT)
                .into_iter()
                .chain(lent)
                .collect()
        };
        let mut walked = HashSet::new();
        while let Some(folder) = folders.pop() {
            if !walked.insert(folder.0) {
                continue;
            }
            let Ok(Some(listed)) = answered(self.everything(cred, &folder.0)) else {
                continue;
            };
            for (name, object) in listed {
                if object.handle == handle.0 {
                    // Only a LOOKUP makes the server remember.
                    let found = answered(self.client.lookup(cred, &folder.0, &name));
                    if let Ok(Some(found)) = found
                        && found.handle == handle.0
                    {
                        return Ok(Placed::Found);
                    }
                } else if object.attr.kind == FileType::Directory {
                    folders.push(crate::mount::handle(&object.handle)?);
                }
            }
        }
        Ok(Placed::Later)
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

    /// Whether some program has `node` open, or mapped: the kernel then may
    /// hold writes of it.
    pub(in crate::mount) fn is_open(&self, node: NodeId) -> bool {
        // `opens` is let go before the kept records are locked.
        let served = lock(&self.opens).values().any(|open| open.node == node);
        served || !self.client.locals_of(|of| of == node.0).is_empty()
    }

    /// Whether a file has an open besides one, which a mapping can be of.
    pub(in crate::mount) fn opened_twice(&self, node: NodeId) -> bool {
        // As in `is_open`.
        let served = lock(&self.opens)
            .values()
            .filter(|open| open.node == node)
            .count();
        served > 1 || served + self.client.locals_of(|of| of == node.0).len() > 1
    }
}

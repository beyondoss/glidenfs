//! OPEN and CLOSE (RFC 8881 §§18.16, 18.2), the reclaim of an open, and the
//! opening again of one that could not be. Each open is an open-owner of its
//! own, so closing one leaves the others.
use super::{
    Client, ClientId, Cred, Error, Node, Of, OpenId, OpenState, Opened, Request, Result, SetAttr,
    Stateid, Unique, attr,
    compound::{Ops, Results},
    counted,
    establish::Half,
    files::{describe, described, skip_change},
    locks,
};
use crate::{log, sync::lock};
use glidenfs_kernels::client_call::Class;
use glidenfs_kernels::{opcode::OpCode, ownership::holder::gone};
use glidenfs_wire::xdr::Output;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// The `since` of an open taken by itself ([`Client::lose_open`]): no count of
/// losses reaches it.
const TAKEN: u64 = u64::MAX;

/// How an open by name treats a missing or an existing file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// It must exist.
    Existing,
    /// Make it if it is missing, with this mode.
    Create(u32),
    /// Make it; an existing one is an error. The verifier tells a retry of
    /// this create, also after a restart, from another's file.
    Exclusive(u32, [u8; 8]),
}

/// The open-owners handed out, so that no OPEN looks through the others.
#[derive(Default)]
pub(super) struct Owners {
    /// The last one given.
    last: u64,
    /// Recorded for a request the program has no answer to: by an earlier
    /// process, or by a call of this one that is to be made again.
    unanswered: HashMap<Unique, OpenId>,
}

impl Owners {
    /// `unique` has its answer.
    pub(super) fn unanswered_done(&mut self, unique: Unique) {
        self.unanswered.remove(&unique);
    }

    /// Whether no call had `id` in hand for `unique`; none takes it up now.
    pub(super) fn forget(&mut self, unique: Unique, id: OpenId) -> bool {
        let idle = self.unanswered.get(&unique) == Some(&id);
        if idle {
            self.unanswered.remove(&unique);
        }
        idle
    }

    /// Those recorded by an earlier process.
    pub(super) fn of(opens: &[Opened]) -> Self {
        Self {
            last: opens.iter().map(|open| open.id.0).max().unwrap_or(0),
            unanswered: opens.iter().map(|open| (open.unique, open.id)).collect(),
        }
    }
}

/// An open as a call names it.
pub(super) struct Target {
    pub(super) handle: Vec<u8>,
    pub(super) stateid: Stateid,
    pub(super) cred: Cred,
}

/// How an open may be used: OPEN4_SHARE_ACCESS_READ, _WRITE and _BOTH
/// (RFC 8881 §18.16.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Read.
    Read = 1,
    /// Write.
    Write = 2,
    /// Both.
    Both = 3,
}

/// Which file.
#[derive(Clone, Copy)]
enum Claim<'a> {
    Name(&'a [u8], &'a [u8]),
    Handle(&'a [u8]),
    Previous(&'a [u8]),
}

/// PUTFH, OPEN, GETFH, GETATTR.
fn open_ops(
    client: ClientId,
    id: OpenId,
    access: Access,
    how: How,
    claim: Claim<'_>,
) -> Result<Ops> {
    let (current, name) = match claim {
        Claim::Name(folder, name) => (folder, Some(name)),
        Claim::Handle(file) | Claim::Previous(file) => (file, None),
    };
    let mut ops = Ops::on(current, OpCode::Open)?;
    let out = &mut ops.bytes;
    // seqid, share access, share deny, the owner.
    out.words(&[0, access as u32, 0]);
    out.quad(client.0);
    out.opaque(&id.0.to_be_bytes())?;
    let mode = |mode| SetAttr {
        mode: Some(mode),
        ..SetAttr::default()
    };
    match how {
        How::Existing => out.word(0),
        How::Create(bits) => {
            out.words(&[1, 0]);
            attr::write_set(out, &mode(bits))?;
        }
        How::Exclusive(bits, verifier) => {
            // EXCLUSIVE4_1.
            out.words(&[1, 3]);
            out.0.extend_from_slice(&verifier);
            attr::write_set(out, &mode(bits))?;
        }
    }
    match (claim, name) {
        (_, Some(name)) => {
            out.word(0);
            out.opaque(name)?;
        }
        (Claim::Previous(_), None) => out.words(&[1, 0]),
        (_, None) => out.word(4),
    }
    describe(&mut ops);
    Ok(ops)
}

/// The stateid, with a zero seqid: "the most current" (§8.2.2).
pub(super) fn stateid(x: &mut glidenfs_wire::xdr::Input<'_>) -> Result<Stateid> {
    let mut id: [u8; 16] = x.fixed()?;
    if let Some(seqid) = id.first_chunk_mut::<4>() {
        *seqid = [0; 4];
    }
    Ok(Stateid(id))
}

/// The results of [`open_ops`].
pub(super) fn opened(results: &mut Results<'_>) -> Result<(Stateid, Node)> {
    Ok((given(results)?, described(results)?))
}

/// The stateid of an OPEN; what [`describe`](super::files::describe) asked for
/// follows.
pub(super) fn given(results: &mut Results<'_>) -> Result<Stateid> {
    let x = results.on(OpCode::Open)?;
    let stateid = stateid(x)?;
    skip_change(x)?;
    x.word()?; // rflags
    attr::read_bitmap(x)?;
    // open_delegation4: this server grants none.
    match x.word()? {
        0 => {}
        3 => {
            if matches!(x.word()?, 1 | 2) {
                x.boolean()?;
            }
        }
        _ => return Err(Error::Protocol("a delegation")),
    }
    Ok(stateid)
}

/// PUTFH, CLOSE.
pub(super) fn close_ops(handle: &[u8], stateid: Stateid) -> Result<Ops> {
    let mut ops = Ops::on(handle, OpCode::Close)?;
    let out: &mut Output = &mut ops.bytes;
    out.word(0);
    out.0.extend_from_slice(&stateid.0);
    Ok(ops)
}

impl Client {
    /// Lend `look` the open `id` and its stateid, if the server has it.
    pub(super) fn view<T>(
        &self,
        id: OpenId,
        look: impl FnOnce(&Opened, Stateid) -> T,
    ) -> Result<T> {
        if self.lost(id) {
            return Err(Error::Lost);
        }
        self.reopen(id)?;
        self.view_any(id, look)
    }

    /// Whether the open `id` waits to be opened again.
    pub(super) fn unopened(&self, id: OpenId) -> bool {
        let mut unopened = false;
        self.store.with_open(id, &mut |open| {
            unopened = open.state == OpenState::Reopen;
        });
        unopened
    }

    /// Open `id` again, if the server ended the client that had it: a new
    /// open of the same file (CLAIM_FH), which grace puts off like any other.
    /// Not while the session is made: the server may first ask back a folder
    /// lent to this mount, whose link needs the session to hear it. Two
    /// threads that both do it open under one owner, which is one open.
    ///
    /// The session comes first: making one is what finds that an open is to
    /// be opened again, and a stateid taken before it would be the old
    /// client's.
    fn reopen(&self, id: OpenId) -> Result<()> {
        self.session()?;
        if !self.unopened(id) {
            return Ok(());
        }
        let mut held = None;
        self.store.with_open(id, &mut |open| {
            held = Some((open.handle.clone(), open.cred.clone(), open.access));
        });
        let (handle, cred, access) = held.ok_or(Error::NotOpen)?;
        let answered = self.patiently(|| {
            self.call(&cred, || {
                let client = self.session()?.client;
                open_ops(client, id, access, How::Existing, Claim::Handle(&handle))
            })
        });
        match answered.and_then(|answer| opened(&mut answer.results())) {
            Ok((stateid, _)) => {
                let mut newly = false;
                self.store.change_open(id, &mut |open| {
                    newly = open.state == OpenState::Reopen;
                    if newly {
                        open.state = OpenState::Open(stateid);
                    }
                })?;
                if newly {
                    log(format_args!(
                        "reopened_total={}: open {} was not given back and is opened again",
                        counted(&self.counts.reopened),
                        id.0
                    ));
                }
                Ok(())
            }
            // The file is gone, or may not be opened so any more. A refused
            // SEQUENCE says nothing of the file.
            Err(e @ Error::Status { op, .. }) if op != OpCode::Sequence => {
                self.mark_lost(id, format_args!("not opened again: {e}"));
                Err(Error::Lost)
            }
            Err(e) => Err(e),
        }
    }

    /// Open again all that wait for it. Before this mount takes a name: the
    /// server keeps a removed file only for the opens it has.
    pub fn reopen_all(&self) -> Result<()> {
        self.session()?;
        let waiting = self
            .store
            .opens_if(&mut |state, _| matches!(state, OpenState::Reopen));
        for open in waiting {
            match self.reopen(open.id) {
                // Said to whoever uses it next.
                Ok(()) | Err(Error::Lost | Error::NotOpen) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// [`Client::view`], also of an open a loss took: it is still closed.
    pub(super) fn view_any<T>(
        &self,
        id: OpenId,
        look: impl FnOnce(&Opened, Stateid) -> T,
    ) -> Result<T> {
        let mut look = Some(look);
        let mut seen = Err(Error::NotOpen);
        self.store.with_open(id, &mut |open| {
            seen = match open.state {
                OpenState::Open(stateid) => look
                    .take()
                    .map(|look| look(open, stateid))
                    .ok_or(Error::NotOpen),
                OpenState::Pending | OpenState::Reopen | OpenState::Local { .. } => {
                    Err(Error::NotOpen)
                }
                OpenState::Lost => Err(Error::Lost),
            };
        });
        seen
    }

    fn losses(&self) -> u64 {
        self.losses
            .get()
            .map_or(0, |count| count.load(Ordering::Acquire))
    }

    /// Fail opens made before what `count` says is lost.
    pub fn follow_losses(&self, count: Arc<AtomicU64>) {
        // A client follows one holder: a second call changes nothing.
        let _first = self.losses.set(count);
    }

    /// Take the open `id` with a change of its file that cannot be made: it
    /// is lost, as by a loss of the whole log, and stays so for a successor.
    pub fn lose_open(&self, id: OpenId) {
        let mut newly = false;
        let kept = self.store.change_open(id, &mut |open| {
            newly = open.since != TAKEN;
            open.since = TAKEN;
        });
        if let Err(e) = kept {
            log(format_args!(
                "open {} is lost, and that was not kept: {e:?}",
                id.0
            ));
        }
        if newly {
            log(format_args!(
                "lost_total={}: open {} took a change of its file that cannot be made",
                counted(&self.counts.lost),
                id.0
            ));
        }
    }

    /// The loss that made the count `losses` takes, of the opens made before
    /// it, those that hold a lock the server does not have and those `takes`
    /// says of. Every other is kept as made after it.
    pub(crate) fn spare(&self, losses: u64, mut takes: impl FnMut(Of<'_>) -> bool) {
        for open in self.store.opens() {
            if open.since == TAKEN || !gone(open.since, losses) || open.holds_own_lock() {
                continue;
            }
            let taken = match open.state {
                OpenState::Local { node, .. } => takes(Of::Node(node)),
                OpenState::Open(_) | OpenState::Reopen => takes(Of::Handle(&open.handle)),
                // Its file is not known yet: the server has not answered.
                OpenState::Pending => false,
                OpenState::Lost => true,
            };
            if taken {
                continue;
            }
            let kept = self.store.change_open(open.id, &mut |now| {
                if now.since != TAKEN {
                    now.since = losses;
                }
            });
            if let Err(e) = kept {
                // It stays lost, which fails closed.
                log(format_args!(
                    "open {} goes on, and that was not kept: {e:?}",
                    open.id.0
                ));
            }
        }
    }

    /// Take every open.
    pub(crate) fn lose_all(&self) {
        for open in self.store.opens() {
            self.lose_open(open.id);
        }
    }

    /// Whether the open `id` may write.
    pub fn writes(&self, id: OpenId) -> bool {
        let mut writes = false;
        self.store
            .with_open(id, &mut |open| writes = open.access != Access::Read);
        writes
    }

    /// Whether the open `id` lacks the access the server asks of a lock:
    /// writing for an exclusive one, reading for a shared one.
    pub fn lacks(&self, id: OpenId, write: bool) -> bool {
        let without = if write { Access::Read } else { Access::Write };
        let mut lacks = false;
        self.store
            .with_open(id, &mut |open| lacks = open.access == without);
        lacks
    }

    /// Whether a loss took the open `id`: calls through it fail from then on.
    pub fn lost(&self, id: OpenId) -> bool {
        let losses = self.losses();
        let mut lost = false;
        self.store.with_open(id, &mut |open| {
            lost = open.since == TAKEN || gone(open.since, losses)
        });
        lost
    }

    /// Whether any open a loss took is still open.
    pub fn any_lost(&self) -> bool {
        let losses = self.losses();
        let opens = self.store.opens();
        opens
            .iter()
            .any(|open| open.since == TAKEN || gone(open.since, losses))
    }

    /// How many opens are kept.
    pub(crate) fn open_count(&self) -> usize {
        let mut count = 0;
        self.store.opens_if(&mut |_, _| {
            count += 1;
            false
        });
        count
    }

    /// Every open of the server's, with the handle of its file.
    pub fn opens(&self) -> Vec<(OpenId, Vec<u8>)> {
        let opens = self.store.opens().into_iter();
        let open =
            opens.filter(|open| matches!(open.state, OpenState::Open(_) | OpenState::Reopen));
        open.map(|open| (open.id, open.handle)).collect()
    }

    /// What a call on the open `id` names it by.
    pub(super) fn target(&self, id: OpenId) -> Result<Target> {
        if self.lost(id) {
            return Err(Error::Lost);
        }
        self.reopen(id)?;
        self.target_any(id)
    }

    /// [`Client::target`], also of an open a loss took.
    pub(super) fn target_any(&self, id: OpenId) -> Result<Target> {
        self.view_any(id, |open, stateid| Target {
            handle: open.handle.clone(),
            stateid,
            cred: open.cred.clone(),
        })
    }

    /// The handle of the file the open `id` is of, empty while pending.
    pub(crate) fn handle_of(&self, id: OpenId) -> Vec<u8> {
        let mut handle = Vec::new();
        self.store
            .with_open(id, &mut |open| handle.clone_from(&open.handle));
        handle
    }

    /// The stateid of `open`, or the anonymous one (§8.2.3).
    pub(super) fn stateid(&self, open: Option<OpenId>) -> Result<Stateid> {
        open.map_or(Ok(Stateid::default()), |id| {
            self.view(id, |_, stateid| stateid)
        })
    }

    /// The open-owner of the open `unique` asks for: the one already recorded
    /// for it, or a new one, recorded before OPEN is sent.
    pub(super) fn pending_open(
        &self,
        unique: Unique,
        cred: &Cred,
        access: Access,
    ) -> Result<OpenId> {
        let mut owners = lock(&self.owners);
        if let Some(id) = owners.unanswered.remove(&unique) {
            let mut still = false;
            self.store
                .with_open(id, &mut |open| still = open.unique == unique);
            if still {
                return Ok(id);
            }
        }
        owners.last += 1;
        let id = OpenId(owners.last);
        let since = self.losses();
        let added = self.store.add_open(Opened {
            id,
            unique,
            handle: Vec::new(),
            cred: cred.clone(),
            access,
            state: OpenState::Pending,
            locks: Vec::new(),
            since,
        })?;
        // A loss counted since may have spared before the open was there.
        let counted = self.losses();
        if added && counted != since {
            self.store.change_open(id, &mut |open| {
                if open.since != TAKEN {
                    open.since = counted;
                }
            })?;
        }
        added
            .then_some(id)
            .ok_or(Error::Protocol("an open-owner used twice"))
    }

    /// OPEN with CLAIM_PREVIOUS, then each lock with the reclaim flag: `open`
    /// gets the new instance's stateids. An owner that holds nothing now has no
    /// stateid there: it is left out, and its next LOCK is its first.
    pub(super) fn reclaim_open(&self, session: Half, open: &mut Opened) -> Result<()> {
        let answer = self.on_new_session(session, &open.cred, Class::Once, || {
            open_ops(
                session.client,
                open.id,
                open.access,
                How::Existing,
                Claim::Previous(&open.handle),
            )
        })?;
        let given = opened(&mut answer.results())?.0;
        open.state = OpenState::Open(given);
        open.locks.retain(|owner| !owner.held.is_empty());
        // One the holder has is not the server's to have back: its grant
        // lasts, and it goes with that.
        let theirs =
            |owner: &&mut super::Locks| !matches!(owner.state, super::LockState::Holder(_));
        for owner in open.locks.iter_mut().filter(theirs) {
            let mut stateid = None;
            for range in &owner.held {
                let answer = self.on_new_session(session, &open.cred, Class::Once, || {
                    let locker = match stateid {
                        Some(lock) => locks::Locker::Existing(lock),
                        None => locks::Locker::New(given, session.client, owner.owner),
                    };
                    locks::lock_ops(&open.handle, *range, true, locker)
                })?;
                stateid = Some(self::stateid(answer.results().on(OpCode::Lock)?)?);
            }
            owner.state = stateid.map_or(owner.state, super::LockState::Server);
        }
        Ok(())
    }
}

impl Request<'_> {
    /// Open `name` of `folder`.
    pub fn open(
        &mut self,
        cred: &Cred,
        folder: &[u8],
        name: &[u8],
        access: Access,
        how: How,
    ) -> Result<(OpenId, Node)> {
        self.open_as(cred, access, how, Claim::Name(folder, name))
    }

    /// Have the server open `handle` as `id`, an open it does not have, under
    /// the same name: a lock of it is given to the server by that name. Asked
    /// again, it is the same open.
    pub fn give(&mut self, id: OpenId, cred: &Cred, handle: &[u8], access: Access) -> Result<()> {
        let client = self.client;
        let answer = self.once(cred, || {
            let session = client.session()?.client;
            open_ops(session, id, access, How::Existing, Claim::Handle(handle))
        })?;
        let (answer, _) = answer.with_attributes();
        let stateid = given(&mut answer.results())?;
        client.adopted_open(id, stateid.0, handle)
    }

    /// Open the file `handle` names.
    pub fn open_handle(
        &mut self,
        cred: &Cred,
        handle: &[u8],
        access: Access,
    ) -> Result<(OpenId, Node)> {
        self.open_as(cred, access, How::Existing, Claim::Handle(handle))
    }

    fn open_as(
        &mut self,
        cred: &Cred,
        access: Access,
        how: How,
        claim: Claim<'_>,
    ) -> Result<(OpenId, Node)> {
        let client = self.client;
        let id = client.pending_open(self.unique, cred, access)?;
        let answer = self.once(cred, || {
            open_ops(client.session()?.client, id, access, how, claim)
        });
        let result = answer.and_then(|ran| {
            let (answer, getattr) = ran.with_attributes();
            let mut results = answer.results();
            let stateid = given(&mut results)?;
            Ok((stateid, self.described(cred, getattr, &mut results)?))
        });
        let (stateid, node) = match result {
            Ok(done) => done,
            Err(e) => {
                // With no answer it may be open at the server: the record
                // stays for a successor to close.
                if matches!(e, Error::Unreachable(_) | Error::Later) {
                    lock(&client.owners).unanswered.insert(self.unique, id);
                } else {
                    client.store.drop_open(id);
                }
                return Err(e);
            }
        };
        // The record is there since before OPEN was sent: this replaces it.
        let recorded = client.store.change_open(id, &mut |open| {
            open.handle.clone_from(&node.handle);
            open.state = OpenState::Open(stateid);
        })?;
        recorded.then_some((id, node)).ok_or(Error::Protocol(
            "an open's record went while it was asked for",
        ))
    }

    /// Close an open, after unlocking what it holds. One that is gone already
    /// is closed, as is one a loss took. No one asks twice to close an open, so
    /// the record goes however the server answers, unless the call is to be
    /// made again: one that stayed would keep a lost log from being set aside
    /// for good.
    pub fn close(&mut self, id: OpenId) -> Result<()> {
        loop {
            match self.close_at_server(id) {
                // It restarted with the CLOSE unanswered: say it to the new
                // one, with what reclaiming made of the open.
                Err(Error::Indeterminate) => {}
                Err(e @ (Error::Later | Error::NotRun)) => return Err(e),
                closed => {
                    let kept = self.client.store.with_open(id, &mut |_| ());
                    self.client.store.drop_open(id);
                    return match closed {
                        Err(Error::Lost) => Ok(()),
                        Err(Error::NotOpen) if !kept => Ok(()),
                        closed => closed,
                    };
                }
            }
        }
    }

    fn close_at_server(&mut self, id: OpenId) -> Result<()> {
        let client = self.client;
        // The server has nothing of it to close. The session first, which
        // finds that.
        client.session()?;
        if client.unopened(id) {
            return Ok(());
        }
        let open = client.target_any(id)?;
        self.unlock_all(id)?;
        let answer = self
            .once(&open.cred, || {
                close_ops(&open.handle, client.view_any(id, |_, stateid| stateid)?)
            })?
            .without_attributes();
        answer.results().on(OpCode::Close)?;
        Ok(())
    }
}

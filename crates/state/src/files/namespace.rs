//! Operations on names. OPEN, REMOVE and RENAME find their object by looking:
//! look, reserve all at once, look again. New objects are built where no name
//! shows them, then published. What a finished effect cannot take back
//! disables the export.

use crate::holding::{Claimants, Holding};
use crate::op::{How, MAX_OWNER, Op, Share};
use crate::plan::Table;
use crate::plan::{At, Done, Entry, ObjectKind, Undo, Work};
use crate::recovery::asked;
use crate::reply::{Change, Res, Status};
use crate::reserve::{Claim, Resource};
use crate::room::Room;
use crate::session::{Next, Stage};
use crate::state::{Ctx, State};
use crate::types::{ClientId, Key, Types};
use alloc::vec::Vec;
use glidenfs_kernels::grace::Request;
use glidenfs_kernels::shares::Modes;

/// Restarts of the look, reserve, look again sequence before DELAY.
const RESTARTS: u8 = 3;

/// What REMOVE and RENAME over an object ask of its opens.
const REMOVAL: Modes = Modes { access: 2, deny: 0 };

/// An object built where no name shows it yet.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Built<T: Types> {
    pub entry: Entry<T>,
    /// Its data descriptor, when it is a file.
    pub data: Option<T::Fd>,
    /// Its private name. A regular file has none.
    pub staged: Option<T::Name>,
}

/// The name a create may make its object under, if `op` is one that may: a
/// CREATE, or an OPEN that is not exclusive. A retried exclusive create must
/// find a whole file, verifier and all.
pub(crate) fn makes_in_place<T: Types>(op: &Op<T>) -> Option<&T::Name> {
    match op {
        Op::Create { name, .. }
        | Op::Open {
            name,
            how: How::Unchecked | How::Guarded,
            ..
        } => Some(name),
        _ => None,
    }
}

/// What the second look found.
type Looked<T> = [Option<Entry<T>>; 2];

/// Everything `op` needs, given the objects a lookup found: one claim per
/// object, the stronger one.
fn needs<T: Types>(op: &Op<T>, found: [Option<T::Object>; 2]) -> Vec<Claim<T>> {
    let [first, second] = found;
    let claim = |object, exclusive| {
        let resource = Resource::Object(object);
        Some(if exclusive {
            Claim::exclusive(resource)
        } else {
            Claim::shared(resource)
        })
    };
    let claims = match *op {
        Op::Open {
            dir,
            how,
            truncate,
            share,
            ..
        } => [
            claim(dir, first.is_none() && how != How::Existing),
            first.map(|f| share_claim(f, truncate, wanted(share, truncate))),
            None,
            None,
        ],
        Op::Create { dir, .. } => [claim(dir, true), None, None, None],
        Op::Link { object, dir, .. } => [claim(dir, true), claim(object, false), None, None],
        Op::Remove { dir, .. } => [
            claim(dir, true),
            first.and_then(|f| claim(f, true)),
            None,
            None,
        ],
        Op::Rename { from, to, .. } => [
            claim(from, true),
            claim(to, true),
            first.and_then(|moved| claim(moved, false)),
            second.and_then(|victim| claim(victim, true)),
        ],
        _ => [None, None, None, None],
    };
    let mut merged: Vec<Claim<T>> = Vec::new();
    for wanted in claims.into_iter().flatten() {
        match merged.iter_mut().find(|c| c.resource == wanted.resource) {
            Some(held) => held.exclusive |= wanted.exclusive,
            None => merged.push(wanted),
        }
    }
    merged
}

/// The share modes an OPEN will hold. Truncating is writing.
fn wanted(share: Share, truncate: bool) -> Share {
    Share {
        access: if truncate {
            share.access | 2
        } else {
            share.access
        },
        deny: share.deny,
    }
}

/// The claim an OPEN holds on its file while it runs, so that a conflicting
/// request waits for its outcome.
fn share_claim<T: Types>(file: T::Object, exclusive: bool, share: Share) -> Claim<T> {
    Claim {
        resource: Resource::Object(file),
        exclusive,
        share: Some((share.access, share.deny)),
    }
}

/// The descriptors nobody will take.
fn unused<T: Types>(ctx: &mut Ctx<T>, looked: Looked<T>) {
    ctx.out
        .retired
        .extend(looked.into_iter().flatten().map(|e| e.fd));
}

impl<T: Types> State<T> {
    pub(crate) fn op(&self, key: Key) -> Option<Op<T>> {
        self.requests.get(key)?.op.clone()
    }

    /// Where `name` is in `dir`, through the directory's pin.
    fn at(&self, dir: T::Object, name: T::Name) -> Result<At<T>, Status> {
        let node = self.nodes.get(dir).ok_or(Status::Delay)?;
        match node.kind {
            ObjectKind::Directory => Ok(At {
                dir,
                pin: node.pin.clone(),
                name,
            }),
            // REMOVE, RENAME, CREATE and OPEN list NOTDIR (§15.2).
            _ => Err(Status::NotDir),
        }
    }

    /// Look up the names the operation is about.
    pub(crate) fn look(&self, op: &Op<T>) -> Result<Work<T>, Status> {
        let (first, second) = match op {
            Op::Open { dir, name, .. }
            | Op::Create { dir, name }
            | Op::Link { dir, name, .. }
            | Op::Remove { dir, name } => ((*dir, name.clone()), None),
            Op::Rename {
                from,
                name,
                to,
                newname,
            } => ((*from, name.clone()), Some((*to, newname.clone()))),
            _ => return Err(Status::Inval),
        };
        Ok(Work::Lookup {
            first: self.at(first.0, first.1)?,
            second: second.map(|(d, n)| self.at(d, n)).transpose()?,
        })
    }

    /// Reserve what the lookup says is needed, then look again.
    pub(crate) fn reserve(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        found: [Option<T::Object>; 2],
    ) -> Next<T> {
        let Some(op) = self.op(key) else {
            return Next::Wait;
        };
        if !self.acquire(ctx, key, &needs(&op, found)) {
            return Next::Wait;
        }
        // Table space an OPEN will need is taken with its reservations, so
        // that recording a finished OPEN cannot be refused.
        if let Op::Open { owner, .. } = &op
            && !self.charge_open(key, owner, found[0])
        {
            return self.states_full(ctx, key);
        }
        match self.look(&op) {
            Ok(work) => Next::Run(Stage::Relooking(found), work),
            Err(status) => Next::fail(status),
        }
    }

    /// Room for the open this request may make of `file`: its bytes, and a
    /// place among the opens unless it upgrades one.
    fn charge_open(&mut self, key: Key, owner: &[u8], file: Option<T::Object>) -> bool {
        let upgrade = self
            .client_of(key)
            .zip(file)
            .is_some_and(|(client, file)| self.open_of(client, owner, file).is_some());
        if !upgrade && (!self.growth.memory || self.tally.opens >= self.limits.opens) {
            return false;
        }
        let payer = self.payer(key);
        let (Some(req), Some(payer)) = (self.requests.get_mut(key), payer) else {
            return false;
        };
        let bytes = Holding::<T>::weight_of(owner);
        let charged = self.states.charge(&payer, bytes).is_ok();
        req.charged = charged.then_some(bytes);
        charged
    }

    /// No room for another open. DELAY would be told for ever while the opens
    /// stay; §15.2 lists NFS4ERR_DQUOT for OPEN (§15.1.4.2: "The user's
    /// resource limit on the server has been exceeded"), which a program
    /// reads as a limit it met.
    fn states_full(&mut self, ctx: &mut Ctx<T>, key: Key) -> Next<T> {
        let status = self.full(Status::Quota);
        self.make_room(ctx, key, Room::States).unwrap_or_else(|| {
            ctx.out.full = Some(Table::Opens);
            Next::fail(status)
        })
    }

    /// The second look. A changed answer releases everything.
    pub(crate) fn relooked(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        first: [Option<T::Object>; 2],
        looked: Looked<T>,
    ) -> Next<T> {
        let Some(op) = self.op(key) else {
            unused(ctx, looked);
            return Next::Wait;
        };
        if self.failed {
            unused(ctx, looked);
            return Next::fail(Status::Io);
        }
        let by_name = matches!(op, Op::Open { .. } | Op::Remove { .. } | Op::Rename { .. });
        let [a, b] = &looked;
        let now = [a.as_ref().map(|e| e.object), b.as_ref().map(|e| e.object)];
        if by_name && first != now {
            unused(ctx, looked);
            return self.look_afresh(ctx, key);
        }
        self.decide(ctx, key, looked)
    }

    /// The names are not what was reserved for: give everything back and start
    /// over, [`RESTARTS`] times at most.
    fn look_afresh(&mut self, ctx: &mut Ctx<T>, key: Key) -> Next<T> {
        self.release(ctx, key);
        let Some(req) = self.requests.get_mut(key) else {
            return Next::Wait;
        };
        req.restarts = req.restarts.saturating_add(1);
        if req.restarts > RESTARTS {
            Next::fail(Status::Delay)
        } else {
            Next::Again(Stage::Start)
        }
    }

    /// Run the effect, now that the reservation is held and the look is true.
    fn decide(&mut self, ctx: &mut Ctx<T>, key: Key, looked: Looked<T>) -> Next<T> {
        let who = self.payer(key);
        let (Some(op), Some(me), Some(who)) = (self.op(key), self.client_of(key), who) else {
            unused(ctx, looked);
            return Next::fail(Status::Inval);
        };
        let [a, b] = &looked;
        let found = [a.as_ref().map(|e| e.object), b.as_ref().map(|e| e.object)];
        let kind = a.as_ref().map(|e| e.kind);
        // Handles for what was found are taken before any effect. A full table
        // refuses here.
        let mut room = Ok(());
        for entry in looked.into_iter().flatten() {
            room = room.and(self.admit_entry(&mut ctx.out, &who, entry));
        }
        if let Err(status) = room {
            return Next::fail(status);
        }
        let dirs = match op {
            Op::Open { dir, .. }
            | Op::Create { dir, .. }
            | Op::Link { dir, .. }
            | Op::Remove { dir, .. } => [Some(dir), None],
            Op::Rename { from, to, .. } => [Some(from), Some(to)],
            _ => [None, None],
        };
        if !self.can_change(dirs.into_iter().chain(found).flatten()) {
            return Next::fail(Status::Io);
        }
        let [first, _] = found;
        let apply = Stage::Applying(found);
        match op {
            Op::Open { .. } => self.open_named(ctx, key, me, (first, kind)),
            Op::Create { .. } => match first {
                Some(_) => Next::fail(Status::Exist),
                None => self.build(ctx, key),
            },
            Op::Link { object, dir, name } => match first {
                Some(_) => Next::fail(Status::Exist),
                None => self.link_named(apply, object, dir, name),
            },
            Op::Remove { dir, name } => {
                let Some(victim) = first else {
                    return Next::fail(Status::NoEnt);
                };
                let directory = kind == Some(ObjectKind::Directory);
                self.remove_named(ctx, key, me, (dir, name), (victim, directory), apply)
            }
            Op::Rename {
                from,
                name,
                to,
                newname,
            } => self.rename_named(ctx, key, me, [(from, name), (to, newname)], found),
            _ => Next::fail(Status::Inval),
        }
    }

    fn remove_named(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        me: ClientId,
        (dir, name): (T::Object, T::Name),
        (victim, directory): (T::Object, bool),
        apply: Stage<T>,
    ) -> Next<T> {
        if let Some(next) = self.clear_removal(ctx, key, victim, me) {
            return next;
        }
        match self.at(dir, name) {
            Ok(at) => Next::Run(apply, Work::Remove { at, directory }),
            Err(status) => Next::fail(status),
        }
    }

    /// `found` is what the old and the new name named.
    fn rename_named(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        me: ClientId,
        [(from, name), (to, newname)]: [(T::Object, T::Name); 2],
        found: [Option<T::Object>; 2],
    ) -> Next<T> {
        let [first, second] = found;
        if first.is_none() {
            return Next::fail(Status::NoEnt);
        }
        // RFC 8881 18.26.3: "If oldname and newname both refer to the
        // same file ... RENAME MUST perform no action and return
        // NFS4_OK."
        if first == second {
            return Next::Done(self.unmoved(from, to));
        }
        if let Some(victim) = second
            && let Some(next) = self.clear_removal(ctx, key, victim, me)
        {
            return next;
        }
        match (self.at(from, name), self.at(to, newname)) {
            (Ok(from), Ok(to)) => Next::Run(Stage::Applying(found), Work::Rename { from, to }),
            (Err(status), _) | (_, Err(status)) => Next::fail(status),
        }
    }

    fn link_named(
        &self,
        apply: Stage<T>,
        object: T::Object,
        dir: T::Object,
        name: T::Name,
    ) -> Next<T> {
        let Some(node) = self.nodes.get(object) else {
            return Next::fail(Status::Delay);
        };
        if node.kind == ObjectKind::Directory {
            return Next::fail(Status::IsDir);
        }
        let object = node.pin.clone();
        match self.at(dir, name) {
            Ok(at) => Next::Run(apply, Work::Link { object, at }),
            Err(status) => Next::fail(status),
        }
    }

    /// The answer of a RENAME that changes nothing.
    fn unmoved(&self, from: T::Object, to: T::Object) -> Res<T> {
        let same = |dir| Change {
            before: self.change_of(dir),
            after: self.change_of(dir),
        };
        Res::Renamed {
            from: same(from),
            to: same(to),
        }
    }

    /// RFC 8881 18.25.4: "The server SHOULD NOT delete the file's directory
    /// entry if the file was opened with OPEN4_SHARE_DENY_WRITE or
    /// OPEN4_SHARE_DENY_BOTH."
    fn clear_removal(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        victim: T::Object,
        me: ClientId,
    ) -> Option<Next<T>> {
        let want = REMOVAL;
        let holders = self.share_holders(victim, want, Some(me));
        self.clear(ctx, key, holders, Status::FileOpen, None)
    }

    /// OPEN of what the name shows, or of a file built for it.
    fn open_named(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        me: ClientId,
        (file, kind): (Option<T::Object>, Option<ObjectKind>),
    ) -> Next<T> {
        let Some(Op::Open {
            dir,
            owner,
            share,
            how,
            truncate,
            ..
        }) = self.op(key)
        else {
            return Next::fail(Status::Inval);
        };
        if owner.len() > MAX_OWNER {
            return Next::fail(Status::Inval);
        }
        if let Some(next) = self.refused_by_grace(ctx.now, me, Request::New) {
            return next;
        }
        let Some(file) = file else {
            if how == How::Existing {
                return Next::fail(Status::NoEnt);
            }
            if let Some(next) = self.record_eligible(ctx, key, me, Request::New) {
                return next;
            }
            return self.build(ctx, key);
        };
        match kind {
            Some(ObjectKind::File) => {}
            Some(ObjectKind::Directory) => return Next::fail(Status::IsDir),
            Some(ObjectKind::Symlink) => return Next::fail(Status::Symlink),
            _ => return Next::fail(Status::WrongType),
        }
        if how == How::Guarded {
            return Next::fail(Status::Exist);
        }
        let share = wanted(share, truncate);
        let want = Modes {
            access: share.access,
            deny: share.deny,
        };
        let holders = self.share_holders(file, want, None);
        let grant = Some((me, Request::New));
        if let Some(next) = self.clear(ctx, key, holders, Status::ShareDenied, grant) {
            return next;
        }
        let pin = |o| self.nodes.get(o).map(|n| n.pin.clone());
        let (Some(object), Some(parent)) = (pin(file), pin(dir)) else {
            return Next::fail(Status::Delay);
        };
        Next::Run(
            Stage::Applying([Some(file), None]),
            Work::OpenData {
                object,
                parent,
                access: share.access,
                truncate: truncate && how != How::Exclusive,
            },
        )
    }

    /// Get the holders out of the way, or say what to do instead. `grant` is
    /// the client about to be given new state, and whether it reclaims: its
    /// record is written once the holders cannot refuse it.
    pub(crate) fn clear(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        holders: Vec<u64>,
        refusal: Status,
        grant: Option<(ClientId, Request)>,
    ) -> Option<Next<T>> {
        let claimants = self.claimants(holders, ctx.now);
        if let Claimants::Refuse(_) = claimants {
            return Some(Next::fail(refusal));
        }
        if let Some((client, request)) = grant
            && let Some(next) = self.record_eligible(ctx, key, client, request)
        {
            return Some(next);
        }
        match claimants {
            Claimants::Clear => None,
            Claimants::Refuse(_) => Some(Next::fail(refusal)),
            Claimants::End(loser) => Some(self.end_first(ctx, key, loser)),
        }
    }

    /// READDIR holds its directory shared while it lists, so no change to
    /// the directory's names is between the disk and its change value: one
    /// value is never listed with two contents (RFC 8881 §5.8.1.4).
    pub(crate) fn list(&mut self, ctx: &mut Ctx<T>, key: Key, dir: T::Object) -> Next<T> {
        let claim = Claim::shared(Resource::Object(dir));
        if !self.acquire(ctx, key, &[claim]) {
            return Next::Wait;
        }
        let Some(pin) = self.nodes.get(dir).map(|n| n.pin.clone()) else {
            return Next::fail(Status::Delay);
        };
        Next::Run(Stage::Applying([Some(dir), None]), Work::List { dir, pin })
    }

    /// OPEN with CLAIM_FH or CLAIM_PREVIOUS: the file is known, so the share
    /// claim, the room and the grant are one step.
    pub(crate) fn open_by_handle(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        owner: &[u8],
        share: Share,
        reclaim: bool,
        held: bool,
    ) -> Next<T> {
        let (Some(file), Some(me)) = (self.current(key), self.client_of(key)) else {
            return Next::fail(Status::NoFileHandle);
        };
        if owner.len() > MAX_OWNER || !(1..=3).contains(&share.access) || share.deny > 3 {
            return Next::fail(Status::Inval);
        }
        let claim = share_claim::<T>(file, false, share);
        if !self.acquire(ctx, key, &[claim]) {
            return Next::Wait;
        }
        let Some((pin, kind)) = self.nodes.get(file).map(|n| (n.pin.clone(), n.kind)) else {
            return Next::fail(Status::Delay);
        };
        match kind {
            ObjectKind::File => {}
            ObjectKind::Directory => return Next::fail(Status::IsDir),
            ObjectKind::Symlink => return Next::fail(Status::Symlink),
            ObjectKind::Special => return Next::fail(Status::WrongType),
        }
        let request = asked(reclaim, held);
        if let Some(next) = self.refused_by_grace(ctx.now, me, request) {
            return next;
        }
        if !self.charge_open(key, owner, Some(file)) {
            return self.states_full(ctx, key);
        }
        let want = Modes {
            access: share.access,
            deny: share.deny,
        };
        let holders = self.share_holders(file, want, None);
        // §15.1.9.5: the reclaim, not an ordinary request, lost.
        let refusal = if reclaim {
            Status::ReclaimConflict
        } else {
            Status::ShareDenied
        };
        if let Some(next) = self.clear(ctx, key, holders, refusal, Some((me, request))) {
            return next;
        }
        Next::Run(
            Stage::Applying([Some(file), None]),
            Work::OpenFile {
                file,
                pin,
                access: share.access,
            },
        )
    }

    /// Charge the new object's handle, then make it.
    fn build(&mut self, ctx: &mut Ctx<T>, key: Key) -> Next<T> {
        let op = self.op(key);
        let name = op.as_ref().and_then(makes_in_place).cloned();
        let dir = match op {
            Some(Op::Create { dir, name } | Op::Open { dir, name, .. }) => self.at(dir, name),
            _ => Err(Status::Inval),
        };
        let at = match dir {
            Ok(at) => at,
            Err(status) => return Next::fail(status),
        };
        let Some(who) = self.payer(key) else {
            return Next::Wait;
        };
        if let Err(status) = self.charge_node(&mut ctx.out, &who) {
            return Next::fail(status);
        }
        if let Some(req) = self.requests.get_mut(key) {
            req.node_charged = true;
        }
        let work = Work::Build {
            dir: at.pin,
            parent: at.dir,
            name,
        };
        Next::Run(Stage::Building, work)
    }

    pub(crate) fn built(&mut self, ctx: &mut Ctx<T>, key: Key, done: Done<T>) -> Next<T> {
        let built = match done {
            Done::Built {
                entry,
                staged,
                data,
            } => Built {
                entry,
                data,
                staged,
            },
            Done::Named { entry, data } => {
                let built = Built {
                    entry,
                    data,
                    staged: None,
                };
                return self.published(ctx, key, built, Done::Ok);
            }
            Done::Taken => return self.look_afresh(ctx, key),
            Done::Refused(status) => return Next::fail(status),
            _ => return Next::fail(Status::Io),
        };
        let at = match self.op(key) {
            Some(Op::Create { dir, name } | Op::Open { dir, name, .. }) => self.at(dir, name),
            _ => Err(Status::Io),
        };
        match at {
            Ok(at) if !self.failed => {
                let work = Work::Publish {
                    at,
                    staged: built.staged.clone(),
                    data: built.data.clone(),
                };
                Next::Run(Stage::Publishing(built), work)
            }
            _ => {
                ctx.out.retired.push(built.entry.fd);
                ctx.out.retired.extend(built.data);
                Next::fail(Status::Io)
            }
        }
    }

    pub(crate) fn published(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        built: Built<T>,
        done: Done<T>,
    ) -> Next<T> {
        let who = self.payer(key);
        let (Some(op), Some(who)) = (self.op(key), who) else {
            return Next::fail(Status::Io);
        };
        let (Op::Create { dir, .. } | Op::Open { dir, .. }) = op else {
            return Next::fail(Status::Io);
        };
        if self.failed || !matches!(done, Done::Ok) {
            return self.unpublished(ctx, key, built, done);
        }
        let Built { entry, data, .. } = built;
        let object = entry.object;
        // A reused identity: what the table held is gone.
        self.replace_identity(&mut ctx.out, object);
        // The room charged before the object was built.
        let charged = self
            .requests
            .get_mut(key)
            .is_some_and(|r| core::mem::take(&mut r.node_charged));
        if charged {
            self.insert_charged(&who, entry);
        } else if let Err(status) = self.admit_entry(&mut ctx.out, &who, entry) {
            ctx.out.retired.extend(data);
            return Next::fail(status);
        }
        let change = self.changed(ctx, dir);
        match (op, data) {
            (Op::Open { owner, share, .. }, Some(fd)) => {
                self.opened(ctx, key, (object, fd), owner, share, change)
            }
            (Op::Create { .. }, data) => {
                ctx.out.retired.extend(data);
                Next::Done(Res::Changed {
                    object,
                    dir: change,
                })
            }
            _ => Next::fail(Status::Io),
        }
    }

    /// Publication did not end in success: remove what is left of the object.
    fn unpublished(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        built: Built<T>,
        done: Done<T>,
    ) -> Next<T> {
        let Built {
            entry,
            data,
            staged,
        } = built;
        let directory = entry.kind == ObjectKind::Directory;
        ctx.out.retired.push(entry.fd);
        ctx.out.retired.extend(data);
        let Some(Op::Create { dir, name } | Op::Open { dir, name, .. }) = self.op(key) else {
            return Next::fail(Status::Io);
        };
        match done {
            // Nothing was published. A private name may remain.
            Done::Err | Done::Refused(_) if !self.failed => {
                let status = match done {
                    Done::Refused(status) => status,
                    _ => Status::Io,
                };
                match staged.and_then(|staged| self.at(dir, staged).ok()) {
                    Some(at) => {
                        Next::Run(Stage::Discarding(status), Work::Discard { at, directory })
                    }
                    None => Next::fail(status),
                }
            }
            // Published, and something that was not a flush failed.
            Done::Late if !self.failed => match self.at(dir, name) {
                Ok(at) => Next::Run(
                    Stage::Undoing {
                        made: Some(entry.object),
                    },
                    Work::Undo(Undo::Unlink { at, directory }),
                ),
                Err(status) => Next::fail(status),
            },
            _ => Next::fail(Status::Io),
        }
    }

    /// An undo ended. What it took away leaves the table, and the directory
    /// changed twice.
    pub(crate) fn undone(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        made: Option<T::Object>,
        done: Done<T>,
    ) -> Next<T> {
        if !matches!(done, Done::Ok) {
            self.fence(ctx);
        }
        match (self.op(key), made) {
            (Some(Op::Create { dir, .. } | Op::Open { dir, .. }), Some(made)) => {
                self.changed(ctx, dir);
                self.unnamed(ctx, dir, made, true);
            }
            (Some(Op::Link { dir, object, .. }), _) => {
                self.changed(ctx, dir);
                self.unnamed(ctx, dir, object, false);
            }
            (Some(Op::Rename { from, to, .. }), _) => {
                self.changed(ctx, from);
                if to != from {
                    self.changed(ctx, to);
                }
            }
            _ => {}
        }
        Next::fail(Status::Io)
    }

    /// Record what a finished effect on names or an OPEN means.
    pub(crate) fn applied(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        found: [Option<T::Object>; 2],
        done: Done<T>,
    ) -> Next<T> {
        let Some(op) = self.op(key) else {
            return Next::Wait;
        };
        if self.failed {
            if let Done::Opened(fd) = done {
                ctx.out.retired.push(fd);
            }
            return Next::fail(Status::Io);
        }
        let [first, _] = found;
        match (op, done) {
            (_, Done::Refused(status)) => Next::fail(status),
            (op, Done::Late) => self.broken(ctx, &op, found),
            (
                Op::Open {
                    dir,
                    owner,
                    share,
                    truncate,
                    how,
                    ..
                },
                Done::Opened(fd),
            ) => {
                // An exclusive create's replay changes nothing (§18.16.3).
                let truncate = truncate && how != How::Exclusive;
                let Some(file) = first else {
                    ctx.out.retired.push(fd);
                    return Next::fail(Status::Io);
                };
                if truncate {
                    self.bump(ctx, file);
                }
                let change = Change {
                    before: self.change_of(dir),
                    after: self.change_of(dir),
                };
                let share = wanted(share, truncate);
                self.opened(ctx, key, (file, fd), owner, share, change)
            }
            (
                Op::OpenFh {
                    file,
                    owner,
                    share,
                    reclaim,
                    held: _,
                },
                Done::Opened(fd),
            ) => {
                if reclaim {
                    self.book.progress(ctx.now);
                }
                self.opened(ctx, key, (file, fd), owner, share, Change::default())
            }
            (Op::Link { object, dir, .. }, Done::Ok) => {
                let change = self.changed(ctx, dir);
                self.bump(ctx, object);
                Next::Done(Res::Changed {
                    object,
                    dir: change,
                })
            }
            (Op::Remove { dir, .. }, Done::Gone { last }) => {
                let Some(object) = first else {
                    return Next::fail(Status::Io);
                };
                let change = self.changed(ctx, dir);
                self.unnamed(ctx, dir, object, last);
                Next::Done(Res::Changed {
                    object,
                    dir: change,
                })
            }
            (Op::Rename { from, to, .. }, done @ (Done::Ok | Done::Gone { .. })) => {
                let last = matches!(done, Done::Gone { last: true });
                self.renamed(ctx, (from, to), found, last)
            }
            (_, Done::Opened(fd)) => {
                ctx.out.retired.push(fd);
                Next::fail(Status::Io)
            }
            _ => Next::fail(Status::Io),
        }
    }

    /// A rename took effect: it moved `moved` and replaced `victim`, whose
    /// last name that was when `last`.
    fn renamed(
        &mut self,
        ctx: &mut Ctx<T>,
        (from, to): (T::Object, T::Object),
        [moved, victim]: [Option<T::Object>; 2],
        last: bool,
    ) -> Next<T> {
        let source = self.changed(ctx, from);
        let target = if from == to {
            source
        } else {
            self.changed(ctx, to)
        };
        if let Some(moved) = moved {
            self.unnamed(ctx, from, moved, false);
        }
        if let Some(victim) = victim {
            self.unnamed(ctx, to, victim, last);
        }
        Next::Done(Res::Renamed {
            from: source,
            to: target,
        })
    }

    /// The change was made and then something other than a flush failed. A new
    /// name can be taken away again, and a rename that replaced nothing moved
    /// back. A truncate, an unlink or a rename over a file destroyed
    /// something, so there is no undo: the export is fenced.
    fn broken(&mut self, ctx: &mut Ctx<T>, op: &Op<T>, found: [Option<T::Object>; 2]) -> Next<T> {
        let undo = match op {
            Op::Link { dir, name, .. } => self.at(*dir, name.clone()).ok().map(|at| Undo::Unlink {
                at,
                directory: false,
            }),
            Op::Rename {
                from,
                name,
                to,
                newname,
            } if found[1].is_none() => self
                .at(*from, name.clone())
                .and_then(|was| {
                    Ok(Undo::RenameBack {
                        now: self.at(*to, newname.clone())?,
                        was,
                    })
                })
                .ok(),
            _ => None,
        };
        match undo {
            Some(undo) => Next::Run(Stage::Undoing { made: None }, Work::Undo(undo)),
            None => {
                self.fence(ctx);
                Next::fail(Status::Io)
            }
        }
    }
}

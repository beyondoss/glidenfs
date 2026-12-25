//! What each plan does to the disk, and how it can end.

use super::disk::{Fate, STAGED};
use super::owners;
use super::properties::*;
use super::server::request_of;
use super::wire::{M, Op};
use super::world::{Scenario, Witness, World, bit, client_id, index_of};
use crate::How;
use crate::plan::{At, Done, Entry, Owner, Undo, Work};
use crate::reserve::Resource;
use crate::{ClientId, Key, ObjectKind};
use glidenfs_kernels::io_check::{Access, File};
use glidenfs_kernels::{courtesy::Standing, grace::Kind};

/// The request a plan is for: its call, client, operation and slot.
struct Whose {
    index: usize,
    client: u8,
    at: usize,
    op: Option<Op>,
    key: Option<Key>,
    user: Option<u8>,
}

impl Scenario {
    fn whose(&self, w: &World, owner: Owner) -> Whose {
        let nobody = Whose {
            index: 0,
            client: 0,
            at: 0,
            op: None,
            key: None,
            user: None,
        };
        let Owner::Request(id) = owner else {
            return nobody;
        };
        let Some((key, cont)) = request_of(&w.conts, id) else {
            return nobody;
        };
        let index = self.index_of_cont(w, key, cont).unwrap_or_default();
        Whose {
            index,
            client: self.spec(index).client,
            at: cont.at(),
            op: cont.ops.get(cont.at()).cloned(),
            key: Some(key),
            user: cont.user,
        }
    }

    /// The plan's effect on the disk, and the result that will be delivered.
    pub fn execute(&self, w: &mut World, at: usize, fate: Fate) {
        let (ticket, work) = (w.pending[at].0.ticket.0, w.pending[at].0.work.clone());
        let whose = self.whose(w, ticket);
        let changes_names = matches!(
            work,
            Work::Publish { .. } | Work::Link { .. } | Work::Remove { .. } | Work::Rename { .. }
        ) || (matches!(work, Work::Build { name: Some(_), .. })
            && matches!(fate, Fate::InPlace | Fate::FlushFailed));
        if changes_names && w.calls[whose.index].effect & (1 << whose.at) != 0 {
            w.broke |= RAN_TWICE;
        }
        if let Some(key) = whose.key {
            Self::claimed(w, key, &work);
        }
        // Ok and InPlace are the two ways a plain create succeeds.
        if !matches!(fate, Fate::Ok | Fate::InPlace) {
            w.errors -= 1;
        }
        let done = if fate == Fate::Err {
            // Allowed: the name stays private until the next start.
            w.orphaned |= matches!(work, Work::Discard { .. });
            if let Work::Record {
                client,
                kind: Some(Kind::Participant),
                ..
            } = work
            {
                w.undemoted |= bit(index_of(client));
            }
            Done::Err
        } else {
            self.effect(w, &whose, work, fate)
        };
        w.pending[at].1 = Some(done);
    }

    /// The design's rule: what an effect changes on the disk is exclusively
    /// claimed by its operation, whatever the first look saw.
    fn claimed(w: &mut World, key: Key, work: &Work<M>) {
        let disk = &w.disk;
        let target = |at: &At<M>| disk.get(at.dir, at.name);
        let changed = match work {
            Work::Publish { at, .. } | Work::Link { at, .. } => [Some(at.dir), None, None],
            Work::Build {
                dir, name: Some(_), ..
            } => [Some(disk.inode_of(*dir)), None, None],
            Work::Remove { at, .. } => [Some(at.dir), target(at), None],
            Work::Rename { from, to } => [Some(from.dir), Some(to.dir), target(to)],
            Work::OpenData {
                object,
                truncate: true,
                ..
            } => [Some(disk.inode_of(*object)), None, None],
            Work::SetAttr { object, .. } => [Some(*object), None, None],
            _ => [None, None, None],
        };
        let Some(request) = w.state.requests.get(key) else {
            return;
        };
        let held = |object| {
            request
                .holds
                .iter()
                .any(|c| c.exclusive && c.resource == Resource::Object(object))
        };
        // A listing needs its directory held, shared or not: with the
        // exclusive claims above, no name changes under it.
        let listed = match work {
            Work::List { dir, .. } => !request
                .holds
                .iter()
                .any(|c| c.resource == Resource::Object(*dir)),
            _ => false,
        };
        if listed || !changed.into_iter().flatten().all(held) {
            w.broke |= UNCLAIMED;
        }
    }

    /// The kernel's own rules for a change of mode or owner: the owner or
    /// root, and root alone.
    fn set_owners(w: &mut World, whose: &Whose, object: u8) -> bool {
        let (Some(user), Some(&file)) = (whose.user, w.disk.attrs.get(&object)) else {
            return true;
        };
        let uid = owners::credentials(user).uid;
        let next = match whose.op {
            Some(Op::Chmod { mode }) if uid == 0 || uid == file.uid => File { mode, ..file },
            Some(Op::Chown { uid: to }) if uid == 0 => File { uid: to, ..file },
            Some(Op::Chmod { .. } | Op::Chown { .. }) => return false,
            _ => return true,
        };
        w.disk.attrs.insert(object, next);
        true
    }

    /// I/O without an open must not pass a deny mode someone was told it has.
    fn passes(w: &mut World, file: u8, access: u32) {
        let denied = w
            .told
            .iter()
            .any(|t| t.file == file && t.deny() & access != 0 && !w.taken(t));
        if denied {
            w.broke |= DENY_IGNORED;
        }
    }

    /// Nothing destroys a file another client holds against writing.
    fn destroys(w: &mut World, me: u8, file: u8) {
        let denied = w
            .told
            .iter()
            .any(|t| t.client != me && t.file == file && t.deny() & 2 != 0 && !w.taken(t));
        if denied {
            w.broke |= DENY_IGNORED;
        }
    }

    /// The server lets `user` move bytes: it has to be entitled to, whatever
    /// let it through.
    fn moved(w: &mut World, user: u8, file: u8, access: Access) {
        if !owners::entitled(&w.disk, user, file, access) {
            w.broke |= FORBIDDEN_IO;
        }
    }

    /// I/O as `user`: under a stateid the open's approval or a fresh yes,
    /// else an open of the request's own, with the owner's allowance.
    fn permitted(
        w: &mut World,
        user: Option<u8>,
        file: u8,
        fd: Option<u8>,
        access: Access,
    ) -> bool {
        let Some(user) = user else {
            return true;
        };
        let may = match fd {
            Some(fd) => owners::permit_io(&mut w.disk, user, fd, access),
            None => owners::may_open(&w.disk, user, file, access, true),
        };
        if may {
            if owners::against_mode(&w.disk, user, file, access) {
                w.witness(Witness::Allowance);
            }
            Self::moved(w, user, file, access);
        } else {
            w.witness(Witness::Refused);
        }
        may
    }

    fn truncate(w: &mut World, file: u8, durable: bool) {
        w.disk.truncate(file, durable);
        w.acked.remove(&file);
        for call in &mut w.calls {
            call.need = 0;
        }
    }

    /// The recovery snapshot is keyed by owner and verifier: they must be the
    /// ones this client ID was given for.
    fn named(w: &mut World, client: ClientId, owner: &[u8], verifier: u64) {
        if w.names
            .iter()
            .any(|(id, o, v)| *id == client && (o != owner || *v != verifier))
        {
            w.broke |= MISNAMED;
        }
    }

    /// A record write, `None` deleting the record.
    fn record(w: &mut World, client: u8, kind: Option<Kind>) {
        let id = client_id(client);
        let lapsed = w
            .state
            .clients
            .get(id)
            .is_some_and(|c| matches!(c.standing, Standing::Courtesy { .. }));
        if lapsed && kind != Some(Kind::Eligible) {
            w.disk.lost |= bit(client);
        }
        // §18.38.3: eligible again only once every loss is acknowledged.
        if kind == Some(Kind::Eligible) && w.state.has_revoked(id) {
            w.broke |= PROMOTED_UNACKED;
        }
        w.disk.records[usize::from(client)] = kind;
        if kind.is_none() {
            w.disk.confirmed &= !bit(client);
        }
    }

    /// A setup plan, which succeeds.
    pub fn setup_effect(&self, w: &mut World, ticket: Owner, work: Work<M>) -> Done<M> {
        let whose = self.whose(w, ticket);
        self.effect(w, &whose, work, Fate::Ok)
    }

    fn entry(w: &mut World, object: u8) -> Entry<M> {
        Entry {
            object,
            kind: w.disk.inodes[&object].kind,
            fd: w.disk.open(object),
        }
    }

    fn effect(&self, w: &mut World, whose: &Whose, work: Work<M>, fate: Fate) -> Done<M> {
        let (index, me, op) = (whose.index, whose.client, whose.at);
        let durable = fate != Fate::FlushFailed;
        let ended = |done| match fate {
            Fate::Late => Done::Late,
            Fate::FlushFailed => Done::FlushFailed,
            _ => done,
        };
        match work {
            Work::Lookup { first, second } => {
                // With real owners an OPEN by name asks about what it found
                // before State can take anything from another holder.
                if let (Some(user), Some(Op::Open { share, how, .. })) = (whose.user, &whose.op)
                    && let Some(object) = w.disk.get(first.dir, first.name)
                {
                    let access = owners::share(share.access);
                    let retry = *how == How::Exclusive;
                    if !owners::may_open(&w.disk, user, object, access, retry) {
                        w.witness(Witness::Refused);
                        return Done::Err;
                    }
                }
                let found = [Some(first), second].map(|at| {
                    let object = at.and_then(|at| w.disk.get(at.dir, at.name))?;
                    Some(Self::entry(w, object))
                });
                Done::Found(found)
            }
            Work::Build {
                dir,
                name: Some(name),
                ..
            } if matches!(fate, Fate::InPlace | Fate::FlushFailed) => {
                let dir = w.disk.inode_of(dir);
                if w.disk.get(dir, name).is_some() {
                    return Done::Taken;
                }
                let kind = match whose.op {
                    Some(Op::Create { kind, .. }) => kind,
                    _ => ObjectKind::File,
                };
                let object = w.disk.create(kind);
                w.disk.set(dir, name, Some(object), durable);
                w.calls[index].made = Some(object);
                w.calls[index].effect |= 1 << op;
                // A flush that failed hands State no descriptor.
                if fate == Fate::FlushFailed {
                    return Done::FlushFailed;
                }
                let entry = Self::entry(w, object);
                let data = (kind == ObjectKind::File).then(|| w.disk.open(object));
                Done::Named { entry, data }
            }
            Work::Build { .. } if fate == Fate::Taken => Done::Taken,
            Work::Build { dir, .. } => {
                let kind = match whose.op {
                    Some(Op::Create { kind, .. }) => kind,
                    _ => ObjectKind::File,
                };
                let object = w.disk.create(kind);
                let staged = (kind != ObjectKind::File).then_some(STAGED + object);
                if let Some(name) = staged {
                    let dir = w.disk.inode_of(dir);
                    w.disk.set(dir, name, Some(object), false);
                }
                let entry = Self::entry(w, object);
                let data = (kind == ObjectKind::File).then(|| w.disk.open(object));
                Done::Built {
                    entry,
                    staged,
                    data,
                }
            }
            Work::Publish { at, staged, data } => {
                let object = match (staged, data) {
                    (Some(name), _) => w.disk.get(at.dir, name),
                    (None, Some(fd)) => Some(w.disk.inode_of(fd)),
                    (None, None) => None,
                };
                let Some(object) = object else {
                    return Done::Err;
                };
                if w.disk.get(at.dir, at.name).is_some() {
                    return Done::Err;
                }
                if let Some(name) = staged {
                    w.disk.set(at.dir, name, None, durable);
                }
                w.disk.set(at.dir, at.name, Some(object), durable);
                w.calls[index].made = Some(object);
                w.calls[index].effect |= 1 << op;
                ended(Done::Ok)
            }
            Work::Discard { at, .. } => {
                w.disk.set(at.dir, at.name, None, durable);
                w.witness(Witness::Discarded);
                ended(Done::Ok)
            }
            Work::Undo(undo) => {
                if w.calls[index]
                    .made
                    .is_some_and(|object| w.seen & (1 << object) != 0)
                {
                    w.broke |= SAW_UNDONE;
                }
                match undo {
                    Undo::Unlink { at, .. } => w.disk.set(at.dir, at.name, None, durable),
                    Undo::RenameBack { now, was } => {
                        let object = w.disk.get(now.dir, now.name);
                        w.disk.set(now.dir, now.name, None, durable);
                        w.disk.set(was.dir, was.name, object, durable);
                    }
                }
                w.calls[index].effect &= !(1 << op);
                w.witness(Witness::Undone);
                ended(Done::Ok)
            }
            Work::OpenData {
                object,
                truncate,
                access,
                ..
            } => {
                let object = w.disk.inode_of(object);
                let wanted = owners::share(access);
                let retry = matches!(
                    whose.op,
                    Some(Op::Open {
                        how: How::Exclusive,
                        ..
                    })
                );
                if let Some(user) = whose.user
                    && !owners::may_open(&w.disk, user, object, wanted, retry)
                {
                    w.witness(Witness::Refused);
                    return Done::Err;
                }
                if truncate {
                    if let Some(user) = whose.user {
                        Self::moved(w, user, object, Access::Write);
                    }
                    Self::destroys(w, me, object);
                    Self::truncate(w, object, durable);
                    w.calls[index].effect |= 1 << op;
                }
                match ended(Done::Ok) {
                    Done::Ok => {
                        let fd = w.disk.open(object);
                        if let Some(user) = whose.user {
                            owners::retain(&mut w.disk, user, fd, wanted);
                        }
                        Done::Opened(fd)
                    }
                    failed => failed,
                }
            }
            Work::OpenFile { file, access, .. } => {
                let wanted = owners::share(access);
                let reclaim = matches!(whose.op, Some(Op::OpenFh { reclaim: true, .. }));
                if let Some(user) = whose.user
                    && !owners::may_open(&w.disk, user, file, wanted, reclaim)
                {
                    w.witness(Witness::Refused);
                    return Done::Err;
                }
                let fd = w.disk.open(file);
                if let Some(user) = whose.user {
                    if owners::against_mode(&w.disk, user, file, wanted) {
                        w.witness(Witness::Allowance);
                    }
                    owners::retain(&mut w.disk, user, fd, wanted);
                }
                Done::Opened(fd)
            }
            Work::Link { object, at } => {
                let object = w.disk.inode_of(object);
                if w.disk.get(at.dir, at.name).is_some() || w.disk.links(object) == 0 {
                    return Done::Err;
                }
                w.disk.set(at.dir, at.name, Some(object), durable);
                w.calls[index].effect |= 1 << op;
                ended(Done::Ok)
            }
            Work::Remove { at, .. } => {
                let Some(object) = w.disk.get(at.dir, at.name) else {
                    return Done::Err;
                };
                if !w.disk.content(object).1.is_empty() {
                    return Done::Err;
                }
                Self::destroys(w, me, object);
                w.disk.set(at.dir, at.name, None, durable);
                w.calls[index].effect |= 1 << op;
                ended(Done::Gone {
                    last: w.disk.links(object) == 0,
                })
            }
            Work::Rename { from, to } => {
                let Some(moved) = w.disk.get(from.dir, from.name) else {
                    return Done::Err;
                };
                let victim = w.disk.get(to.dir, to.name);
                if let Some(victim) = victim {
                    if !w.disk.content(victim).1.is_empty() {
                        return Done::Err;
                    }
                    Self::destroys(w, me, victim);
                }
                w.disk.set(from.dir, from.name, None, durable);
                w.disk.set(to.dir, to.name, Some(moved), durable);
                w.calls[index].moved = Some(moved);
                w.calls[index].effect |= 1 << op;
                ended(match victim {
                    Some(victim) => Done::Gone {
                        last: w.disk.links(victim) == 0,
                    },
                    None => Done::Ok,
                })
            }
            Work::SetAttr {
                object, fd, size, ..
            } => {
                if size {
                    if !Self::permitted(w, whose.user, object, fd, Access::Write) {
                        return Done::Err;
                    }
                    if fd.is_none() {
                        Self::passes(w, object, 2);
                    }
                    Self::truncate(w, object, durable);
                    w.calls[index].effect |= 1 << op;
                }
                if !Self::set_owners(w, whose, object) {
                    return Done::Err;
                }
                ended(Done::Ok)
            }
            Work::List { .. } => {
                w.witness(Witness::Listed);
                ended(Done::Ok)
            }
            Work::Read { file, fd, .. } => {
                if !Self::permitted(w, whose.user, file, fd, Access::Read) {
                    return Done::Err;
                }
                if fd.is_none() {
                    Self::passes(w, file, 1);
                }
                ended(Done::Ok)
            }
            Work::Write {
                file,
                fd,
                witness,
                sync,
                drain,
                ..
            } => {
                if !Self::permitted(w, whose.user, file, fd, Access::Write) {
                    return Done::Err;
                }
                let witness = witness.then(|| w.disk.open(file));
                if fd.is_none() {
                    Self::passes(w, file, 2);
                }
                // Without an open, the server opens the file for this request.
                let through = fd.unwrap_or_else(|| w.disk.open(file));
                let changed = fate != Fate::Empty;
                if changed {
                    w.calls[index].wrote = w.disk.write(file, fate == Fate::Lost);
                }
                let flushed = !sync
                    || (w.disk.sync(through, !durable)
                        && drain.is_none_or(|d| w.disk.sync(d, false)));
                if fd.is_none() {
                    w.disk.fds.remove(&through);
                }
                if flushed {
                    Done::Wrote {
                        witness,
                        synced: sync,
                        changed,
                    }
                } else {
                    if let Some(witness) = witness {
                        w.disk.fds.remove(&witness);
                    }
                    Done::FlushFailed
                }
            }
            Work::Flush { file, witness, .. } => {
                let through = witness.unwrap_or_else(|| w.disk.open(file));
                let ok = w.disk.sync(through, !durable);
                if witness.is_none() {
                    w.disk.fds.remove(&through);
                }
                if ok { Done::Ok } else { Done::FlushFailed }
            }
            Work::Confirm {
                client,
                owner,
                verifier,
                replaces,
                principal: _,
            } => {
                Self::named(w, client, &owner, verifier);
                if durable {
                    w.disk.confirmed |= bit(index_of(client));
                    if let Some(old) = replaces {
                        w.disk.confirmed &= !bit(index_of(old));
                        w.disk.replaced |= bit(index_of(old));
                        w.witness(Witness::Replaced);
                    }
                }
                ended(Done::Ok)
            }
            Work::Record {
                client,
                owner,
                verifier,
                kind,
                principal: _,
            } => {
                Self::named(w, client, &owner, verifier);
                if durable {
                    Self::record(w, index_of(client), kind);
                }
                ended(Done::Ok)
            }
            Work::Expire { record } => {
                if durable && let Some(&client) = w.loaded.get(record) {
                    w.disk.records[usize::from(client)] = None;
                }
                ended(Done::Ok)
            }
        }
    }
}

/// The data descriptors and the pins a plan reads or writes through.
pub fn uses(work: &Work<M>) -> ([Option<u8>; 2], [Option<u8>; 2]) {
    let pins = match work {
        Work::Lookup { first, second } => [Some(first.pin), second.as_ref().map(|s| s.pin)],
        Work::Build { dir, .. } => [Some(*dir), None],
        Work::List { pin, .. } => [Some(*pin), None],
        Work::Publish { at, .. } | Work::Discard { at, .. } | Work::Remove { at, .. } => {
            [Some(at.pin), None]
        }
        Work::Undo(Undo::Unlink { at, .. }) => [Some(at.pin), None],
        Work::Undo(Undo::RenameBack { now, was }) => [Some(now.pin), Some(was.pin)],
        Work::OpenData { object, parent, .. } => [Some(*object), Some(*parent)],
        Work::Link { object, at } => [Some(*object), Some(at.pin)],
        Work::Rename { from, to } => [Some(from.pin), Some(to.pin)],
        Work::OpenFile { pin, .. }
        | Work::SetAttr { pin, .. }
        | Work::Read { pin, .. }
        | Work::Write { pin, .. }
        | Work::Flush { pin, .. } => [Some(*pin), None],
        _ => [None, None],
    };
    let data = match work {
        Work::Publish { data, .. } => [*data, None],
        Work::SetAttr { fd, .. } | Work::Read { fd, .. } => [*fd, None],
        Work::Write { fd, drain, .. } => [*fd, *drain],
        Work::Flush { witness, .. } => [*witness, None],
        _ => [None, None],
    };
    (data, pins)
}

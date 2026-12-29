//! The handle table: the descriptor that pins each object, its change value
//! and what its unflushed writes still owe.
//!
//! The server looks names up with nothing reserved: `view` a directory, open
//! the name from its pin, then `found` what was there. `found` refuses when a
//! name went away in between, so nothing removed or undone enters the table.

use super::Flush;
use super::namespace::makes_in_place;
use crate::bounded::{Full, Weigh};
use crate::holding::{Held, Kind};
use crate::op::Op;
use crate::plan::{Entry, ObjectKind, Outcome};
use crate::reply::{Change, Status};
use crate::reserve::Resource;
use crate::session::Stage;
use crate::state::{Ctx, State};
use crate::types::{Handle, Types};
use alloc::vec::Vec;
use core::borrow::Borrow;
use glidenfs_kernels::{admission::Principal, change::advance};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Node<T: Types> {
    pub pin: T::Fd,
    pub kind: ObjectKind,
    /// The change attribute (RFC 8881 §5.8.1.4).
    pub change: u64,
    /// `change` as it was before the running change, once an observation was
    /// given a later one: the change's own `before`.
    pub before: Option<u64>,
    /// Its last name is gone. It leaves the table with its last open.
    pub detached: bool,
    /// The export's root, which stays.
    pub root: bool,
    pub(crate) used: u64,
    /// The count of names removed when one last went from this directory.
    pub(crate) unnamed_at: u64,
    pub flush: Flush,
    /// Opened before the first write no flush has taken, so a failed
    /// writeback of those writes is reported to it.
    pub witness: Option<T::Fd>,
}

impl<T: Types> Weigh for Node<T> {
    type By = ();
    fn weight(&self) -> usize {
        size_of::<Self>()
    }
}

/// What the server needs to work on a resident object.
#[derive(Debug)]
pub struct View<T: Types> {
    /// Its pin.
    pub pin: T::Fd,
    /// Its kind.
    pub kind: ObjectKind,
    /// Its last name is gone.
    pub detached: bool,
    /// Give it to `found` with what was looked up under this directory.
    pub token: u64,
}

impl<T: Types> State<T> {
    /// A resident object. It counts as a use.
    pub fn view(&mut self, object: T::Object) -> Option<View<T>> {
        self.touch(object);
        let token = self.unnamings;
        self.nodes.get(object).map(|n| View {
            pin: n.pin.clone(),
            kind: n.kind,
            detached: n.detached,
            token,
        })
    }

    /// An object's change value: the resident one, or what is remembered of
    /// objects given up. Read it before reading what it speaks for.
    pub fn change_of(&self, object: T::Object) -> u64 {
        match self.nodes.get(object) {
            Some(node) => node.change,
            None => self.forgotten.change_of(&object, self.seed),
        }
    }

    /// The change value to report beside attributes about to be read, and
    /// whether a change to the object is under way. RFC 8881 §5.8.1.4: two
    /// states of an object must not report one value. A change is made on the
    /// disk before it ends here, so while one runs each observation gets a
    /// value of its own, which no other attributes are ever reported with.
    pub fn report_change(&mut self, object: T::Object) -> (u64, bool) {
        let busy = self.changing(object);
        if busy
            && let Some(node) = self.nodes.get_mut(object)
            && let Some(next) = advance(node.change)
        {
            node.before.get_or_insert(node.change);
            node.change = next;
        }
        (self.change_of(object), busy)
    }

    /// Whether what was read after `report_change` gave `seen`, with no change under
    /// way, is what `seen` speaks for. If not, read again.
    pub fn still_speaks_for(&self, object: T::Object, seen: u64) -> bool {
        !self.changing(object) && self.change_of(object) == seen
    }

    /// Whether a plan that changes `object` is running.
    fn changing(&self, object: T::Object) -> bool {
        self.reserved
            .holders(Resource::Object(object))
            .any(|(key, _)| {
                self.requests.get(key).is_some_and(|r| match &r.stage {
                    Stage::Writing { .. } | Stage::Publishing(_) | Stage::Undoing { .. } => true,
                    Stage::Building => r.op.as_ref().and_then(makes_in_place).is_some(),
                    Stage::Applying(_) => r.op.as_ref().is_some_and(|op| {
                        matches!(
                            op,
                            Op::SetAttr { .. }
                                | Op::Remove { .. }
                                | Op::Rename { .. }
                                | Op::Link { .. }
                                | Op::Open { truncate: true, .. }
                        )
                    }),
                    _ => false,
                })
            })
    }

    /// The witnesses of writes no flush has covered: what a server shutting
    /// down still has to flush.
    pub fn unflushed(&self) -> Vec<T::Fd> {
        self.nodes
            .iter()
            .filter_map(|(_, n)| n.witness.clone())
            .collect()
    }

    /// Admit the export's root, which is never given up.
    pub fn root(&mut self, who: &Principal, entry: Entry<T>) -> (Result<(), Status>, Outcome<T>) {
        let mut out = Outcome::default();
        let object = entry.object;
        let result = self.admit_entry(&mut out, who, entry);
        if let Some(node) = self.nodes.get_mut(object) {
            node.root = true;
        }
        (result, out)
    }

    /// Record what a lookup in `dir` found, made with nothing reserved after
    /// `view(dir)` gave `token`. The table takes the pin. DELAY means a name
    /// may have gone since: look again.
    pub fn found<Q>(
        &mut self,
        handle: &Handle,
        dir: T::Object,
        token: u64,
        name: &Q,
        entry: Entry<T>,
    ) -> (Result<(), Status>, Outcome<T>)
    where
        T::Name: Borrow<Q>,
        Q: ?Sized + PartialEq,
    {
        let mut out = Outcome::default();
        let who = self.payer(handle.0.key);
        let steady = self.nodes.get(dir).is_some_and(|n| n.unnamed_at <= token);
        let refusal = if self.failed {
            Some(Status::Io)
        } else if !steady || self.unfinished(dir, name, entry.object) {
            Some(Status::Delay)
        } else {
            None
        };
        let result = match (refusal, who) {
            (None, Some(who)) => self.admit_entry(&mut out, &who, entry),
            (refusal, _) => {
                out.retired.push(entry.fd);
                Err(refusal.unwrap_or(Status::Inval))
            }
        };
        (result, out)
    }

    /// Take before asking the file system for an object by its own identity,
    /// and give it to `admit_reopened` with what came.
    pub fn stamp(&self) -> u64 {
        self.unnamings
    }

    /// Record an object found again by its identity, as a filehandle names it,
    /// with nothing reserved and no directory. The table takes the pin. DELAY
    /// means its last name may have gone since `stamp`: ask again. One that is
    /// resident has been seen by every REMOVE and RENAME since.
    pub fn admit_reopened(
        &mut self,
        handle: &Handle,
        stamp: u64,
        entry: Entry<T>,
    ) -> (Result<(), Status>, Outcome<T>) {
        let mut out = Outcome::default();
        let who = self.payer(handle.0.key);
        let gone = self.nodes.get(entry.object).is_none()
            && self.forgotten.unnamed_since(&entry.object, stamp);
        let refusal = if self.failed {
            Some(Status::Io)
        } else if gone {
            Some(Status::Delay)
        } else {
            None
        };
        let result = match (refusal, who) {
            (None, Some(who)) => self.admit_entry(&mut out, &who, entry),
            (refusal, _) => {
                out.retired.push(entry.fd);
                Err(refusal.unwrap_or(Status::Inval))
            }
        };
        (result, out)
    }

    /// Whether `object`, which `name` shows, is one a create in `dir` has made
    /// and may still take back.
    fn unfinished<Q>(&self, dir: T::Object, name: &Q, object: T::Object) -> bool
    where
        T::Name: Borrow<Q>,
        Q: ?Sized + PartialEq,
    {
        self.reserved
            .holders(Resource::Object(dir))
            .any(|(key, _)| {
                self.requests.get(key).is_some_and(|r| match &r.stage {
                    Stage::Publishing(built) => built.entry.object == object,
                    Stage::Undoing { made, .. } => *made == Some(object),
                    // Made under its name and not yet recorded: only the name
                    // says which it is.
                    Stage::Building => {
                        r.op.as_ref()
                            .and_then(makes_in_place)
                            .is_some_and(|made| made.borrow() == name)
                    }
                    _ => false,
                })
            })
    }

    /// Keep the object, or return its pin in `retired`.
    pub(crate) fn admit_entry(
        &mut self,
        out: &mut Outcome<T>,
        who: &Principal,
        entry: Entry<T>,
    ) -> Result<(), Status> {
        if self.nodes.get(entry.object).is_some() {
            out.retired.push(entry.fd);
            self.touch(entry.object);
            return Ok(());
        }
        if let Err(status) = self.charge_node(out, who) {
            out.retired.push(entry.fd);
            return Err(status);
        }
        self.insert_charged(who, entry);
        Ok(())
    }

    /// Take room for one handle, giving up the longest idle one if the table
    /// is full. When nothing can be given up no retry would end, so the answer
    /// is SERVERFAULT (§15.1.1.6), not DELAY.
    pub(crate) fn charge_node(
        &mut self,
        out: &mut Outcome<T>,
        who: &Principal,
    ) -> Result<(), Status> {
        let bytes = size_of::<Node<T>>();
        let grows = self.growth.memory && self.growth.handles;
        if grows && self.nodes.charge(who, bytes).is_ok() {
            return Ok(());
        }
        // One that cannot go moves behind the rest, so the next search does
        // not pass it again.
        let mut freed = false;
        for _ in 0..self.idle.len() {
            let Some((_, &oldest)) = self.idle.first_key_value() else {
                break;
            };
            if self.evictable(oldest) {
                self.drop_node(out, oldest);
                freed = true;
                break;
            }
            self.touch(oldest);
        }
        // Without room to grow, one takes only the place another left, and
        // the retry that DELAY asks for ends when the machine has room.
        if !grows && !freed {
            return Err(Status::Delay);
        }
        let full = Status::ServerFault;
        match self.nodes.charge(who, bytes) {
            Ok(()) => Ok(()),
            Err(Full) => Err(full),
        }
    }

    /// Give back a charge no handle used.
    pub(crate) fn refund_node(&mut self, who: &Principal) {
        self.nodes.refund(who, size_of::<Node<T>>());
    }

    /// Use a charge for `entry`, which is not in the table.
    pub(crate) fn insert_charged(&mut self, who: &Principal, entry: Entry<T>) {
        self.refund_node(who);
        self.uses = self.uses.saturating_add(1);
        let change = self.forgotten.change_of(&entry.object, self.seed);
        let node = Node {
            pin: entry.fd,
            kind: entry.kind,
            before: None,
            change,
            detached: false,
            root: false,
            used: self.uses,
            unnamed_at: self.unnamings,
            flush: Flush::default(),
            witness: None,
        };
        // The room was just given back, so this cannot be refused.
        if self.nodes.insert(entry.object, who, node).is_ok() {
            self.idle.insert(self.uses, entry.object);
        }
    }

    fn touch(&mut self, object: T::Object) {
        let next = self.uses.saturating_add(1);
        if let Some(node) = self.nodes.get_mut(object) {
            self.idle.remove(&node.used);
            node.used = next;
            self.uses = next;
            self.idle.insert(next, object);
        }
    }

    /// Whether any open of `object` is live.
    pub(crate) fn open_somewhere(&self, object: T::Object) -> bool {
        self.on_file(object, Kind::Open, None)
            .any(|(_, h)| matches!(h.held, Held::Open { .. }))
    }

    /// Whether nothing depends on the handle staying.
    fn evictable(&self, object: T::Object) -> bool {
        let Some(node) = self.nodes.get(object).filter(|n| !n.root) else {
            return false;
        };
        // Cheapest first: this is asked of every entry a search passes.
        let owes = node.witness.is_some()
            || node.flush.dirty
            || node.flush.flushing.is_some()
            || self.open_somewhere(object);
        if owes {
            return false;
        }
        let named = self.reserved.wanted(Resource::Object(object))
            || self
                .requests
                .iter()
                .any(|(_, r)| r.op.as_ref().is_some_and(|op| op.names(object)));
        !named
    }

    /// Drop a handle and release its descriptors. What still has a name can be
    /// asked for again, so its change value is remembered.
    fn drop_node(&mut self, out: &mut Outcome<T>, object: T::Object) {
        if let Some(node) = self.nodes.remove(object) {
            if !node.detached {
                self.forgotten.given_up(&object, node.change, self.seed);
            }
            self.idle.remove(&node.used);
            out.retired.push(node.pin);
            if let Some(witness) = node.witness {
                out.retired.push(witness);
                self.witnesses = self.witnesses.saturating_sub(1);
            }
        }
    }

    /// Drop an unlinked object once nothing holds or opens it.
    pub(crate) fn reap(&mut self, out: &mut Outcome<T>, object: T::Object) {
        let gone = self.nodes.get(object).is_some_and(|n| {
            n.detached && n.flush.flushing.is_none() && !self.open_somewhere(object)
        });
        if gone
            && self
                .reserved
                .holders(Resource::Object(object))
                .next()
                .is_none()
        {
            self.drop_node(out, object);
        }
    }

    /// The identity of `object` is now another's: what the table held is gone.
    pub(crate) fn replace_identity(&mut self, out: &mut Outcome<T>, object: T::Object) {
        self.drop_node(out, object);
    }

    /// Give an object a new change value. When this instance has none left the
    /// export stops.
    pub(crate) fn bump(&mut self, ctx: &mut Ctx<T>, object: T::Object) {
        let Some(node) = self.nodes.get_mut(object) else {
            // Not held: what is remembered of it moves on.
            match advance(self.forgotten.change_of(&object, self.seed)) {
                Some(next) => self.forgotten.given_up(&object, next, self.seed),
                None => self.fence(ctx),
            }
            return;
        };
        match advance(node.change) {
            Some(next) => node.change = next,
            None => self.fence(ctx),
        }
    }

    /// Whether each of `objects` has another change value, asked before
    /// anything is done that will need one.
    pub(crate) fn can_change(&self, objects: impl IntoIterator<Item = T::Object>) -> bool {
        objects
            .into_iter()
            .filter_map(|o| self.nodes.get(o))
            .all(|n| advance(n.change).is_some())
    }

    /// Change a directory and say what it was before and after.
    pub(crate) fn changed(&mut self, ctx: &mut Ctx<T>, dir: T::Object) -> Change {
        // What was reported while the change ran is neither before it nor
        // after: `change_info4.before` is the value the client had (§10.8.1).
        let observed = self.nodes.get_mut(dir).and_then(|n| n.before.take());
        let before = observed.unwrap_or_else(|| self.change_of(dir));
        self.bump(ctx, dir);
        Change {
            before,
            after: self.change_of(dir),
        }
    }

    /// A name of `object` in `dir` went away.
    pub(crate) fn unnamed(
        &mut self,
        ctx: &mut Ctx<T>,
        dir: T::Object,
        object: T::Object,
        last: bool,
    ) {
        self.unnamings = self.unnamings.saturating_add(1);
        let now = self.unnamings;
        if let Some(node) = self.nodes.get_mut(dir) {
            node.unnamed_at = now;
        }
        self.forgotten.unnamed_at(&object, now);
        self.bump(ctx, object);
        if let Some(node) = self.nodes.get_mut(object) {
            node.detached |= last;
        }
        self.reap(&mut ctx.out, object);
    }
}

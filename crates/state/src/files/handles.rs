//! The handle table: the descriptor that pins each object, its change value
//! and what its unflushed writes still owe.
//!
//! The server looks names up with nothing reserved: `view` a directory, open
//! the name from its pin, then `found` what was there. `found` refuses when a
//! name went away in between, so nothing removed or undone enters the table.

use super::Flush;
use crate::bounded::{Full, Weigh};
use crate::holding::{By, Held};
use crate::op::Op;
use crate::plan::{Entry, ObjectKind, Outcome};
use crate::reply::{Change, Status};
use crate::reserve::Resource;
use crate::session::Stage;
use crate::state::{Ctx, State};
use crate::types::{Handle, Types};
use alloc::vec::Vec;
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
    used: u64,
    /// The count of names removed when one last went from this directory.
    unnamed_at: u64,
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

/// The change value of an object that was given up after it had changed.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Cold(pub u64);

impl Weigh for Cold {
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

    /// An object's change value: the resident one, the one kept from when it
    /// was given up, or the one every untouched object has. Read it before
    /// reading what it speaks for.
    pub fn change_of(&self, object: T::Object) -> u64 {
        match self.nodes.get(object) {
            Some(node) => node.change,
            None => self.cold.get(object).map_or(self.seed, |c| c.0),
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
            && !cfg!(feature = "mut_observe_shares_change")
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
    pub fn found(
        &mut self,
        handle: &Handle,
        dir: T::Object,
        token: u64,
        entry: Entry<T>,
    ) -> (Result<(), Status>, Outcome<T>) {
        let mut out = Outcome::default();
        let who = self
            .requests
            .get(handle.0.key)
            .map(|r| r.caller.principal.clone());
        let steady = self
            .nodes
            .get(dir)
            .is_some_and(|n| n.unnamed_at <= token || cfg!(feature = "mut_found_stale"));
        let refusal = if self.failed {
            Some(Status::Io)
        } else if !steady || self.unfinished(dir, entry.object) {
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

    /// Whether `object` is one a create in `dir` has made and may still take
    /// back.
    fn unfinished(&self, dir: T::Object, object: T::Object) -> bool {
        if cfg!(feature = "mut_found_unfinished") {
            return false;
        }
        self.reserved
            .holders(Resource::Object(dir))
            .any(|(key, _)| {
                self.requests.get(key).is_some_and(|r| match &r.stage {
                    Stage::Publishing(built) => built.entry.object == object,
                    Stage::Undoing { made, .. } => *made == Some(object),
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
        if self.nodes.charge(who, bytes).is_ok() {
            return Ok(());
        }
        // One that cannot go moves behind the rest, so the next search does
        // not pass it again.
        for _ in 0..self.idle.len() {
            let Some((_, &oldest)) = self.idle.first_key_value() else {
                break;
            };
            if self.evictable(oldest) {
                self.evict(out, oldest);
                break;
            }
            self.touch(oldest);
        }
        let full = if cfg!(feature = "mut_full_table_delays") {
            Status::Delay
        } else {
            Status::ServerFault
        };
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
        let kept = self.cold.remove(entry.object);
        let node = Node {
            pin: entry.fd,
            kind: entry.kind,
            before: None,
            change: kept.map_or(self.seed, |c| c.0),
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
        self.states.by(&By::File(object)).any(|id| {
            self.states
                .get(id)
                .is_some_and(|h| matches!(h.held, Held::Open { .. }))
        })
    }

    /// Whether nothing depends on the handle staying, and its change value can
    /// be kept.
    fn evictable(&self, object: T::Object) -> bool {
        let Some(node) = self.nodes.get(object).filter(|n| !n.root) else {
            return false;
        };
        // Cheapest first: this is asked of every entry a search passes.
        let owes = node.witness.is_some()
            || node.flush.dirty
            || node.flush.flushing.is_some()
            || self.open_somewhere(object);
        if owes && !cfg!(feature = "mut_evict_in_use") {
            return false;
        }
        let named = self.reserved.wanted(Resource::Object(object))
            || self
                .requests
                .iter()
                .any(|(_, r)| r.op.as_ref().is_some_and(|op| op.names(object)));
        let kept = node.change == self.seed
            || self
                .nodes
                .owner(object)
                .is_some_and(|who| self.cold.fits(who, 1, size_of::<Cold>()));
        cfg!(feature = "mut_evict_in_use") || !named && kept
    }

    /// Give up an idle handle, remembering its change value.
    fn evict(&mut self, out: &mut Outcome<T>, object: T::Object) {
        let Some(who) = self.nodes.owner(object).cloned() else {
            return;
        };
        let change = self.nodes.get(object).map(|n| n.change);
        self.drop_node(out, object);
        if let Some(change) = change.filter(|c| *c != self.seed)
            && !cfg!(feature = "mut_evict_loses_change")
        {
            // `evictable` saw room for it.
            let _kept = self.cold.insert(object, &who, Cold(change));
        }
    }

    /// Drop a handle and release its descriptors.
    fn drop_node(&mut self, out: &mut Outcome<T>, object: T::Object) {
        if let Some(node) = self.nodes.remove(object) {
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
        if cfg!(feature = "mut_never_reap") {
            return;
        }
        let gone = self.nodes.get(object).is_some_and(|n| {
            n.detached
                && n.flush.flushing.is_none()
                && (cfg!(feature = "mut_reap_open") || !self.open_somewhere(object))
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
        self.cold.remove(object);
    }

    /// Give an object a new change value. When this instance has none left the
    /// export stops.
    pub(crate) fn bump(&mut self, ctx: &mut Ctx<T>, object: T::Object) {
        if cfg!(feature = "mut_change_not_bumped") {
            return;
        }
        let Some(node) = self.nodes.get_mut(object) else {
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
        let observed = observed.filter(|_| !cfg!(feature = "mut_before_observed"));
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
        self.bump(ctx, object);
        if let Some(node) = self.nodes.get_mut(object) {
            node.detached |= last;
        }
        self.reap(&mut ctx.out, object);
    }
}

/// A model table smaller than this can fill.
#[cfg(test)]
const FULL_POSSIBLE: usize = 12;

/// For the model: drop from the state what no later step can tell apart, so
/// that two worlds that behave alike are one.
#[cfg(test)]
impl<T: Types> State<T> {
    /// The order of use matters only to a table that can fill.
    pub(crate) fn canonical_use(&mut self) {
        let ids: std::vec::Vec<T::Object> = if self.limits.handles.count < FULL_POSSIBLE {
            self.idle.values().copied().collect()
        } else {
            self.nodes.iter().map(|(id, _)| id).collect()
        };
        self.idle.clear();
        self.uses = 0;
        for id in ids {
            if let Some(node) = self.nodes.get_mut(id) {
                self.uses += 1;
                node.used = self.uses;
                self.idle.insert(self.uses, id);
            }
        }
    }

    /// With no lookup under way, no token is left to compare against.
    pub(crate) fn canonical_tokens(&mut self) {
        self.unnamings = 0;
        let ids: std::vec::Vec<T::Object> = self.nodes.iter().map(|(id, _)| id).collect();
        for id in ids {
            if let Some(node) = self.nodes.get_mut(id) {
                node.unnamed_at = 0;
            }
        }
    }

    /// Where no property reads change values.
    pub(crate) fn canonical_values(&mut self) {
        let seed = self.seed;
        let ids: std::vec::Vec<T::Object> = self.nodes.iter().map(|(id, _)| id).collect();
        for id in ids {
            if let Some(node) = self.nodes.get_mut(id) {
                node.change = seed;
            }
        }
    }
}

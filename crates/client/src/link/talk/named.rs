//! What a call names objects by, and when the holder says `known`.
//!
//! An object made here is named by its id until its create is durable and by
//! its handle from then on, whenever the entry was logged. So the server needs
//! the ids of a durable create only for the calls already composed, and is told
//! it may forget them once those are answered: never because of an entry it has
//! not run (audit 13 L13-1).
use super::{Asked, File, Talk};
use crate::{link::LocalOpen, owner::Owner, tree::Handle};
use glidenfs_kernels::ownership::{NodeId, Position, holder::may_forget};
use glidenfs_wire::{
    codec::Bytes,
    owner::{Change, Object},
};

impl Asked {
    /// Whether the call may name an object by its id.
    fn names_objects(&self) -> bool {
        match self {
            Self::Apply { .. } | Self::Adopt { .. } | Self::Names => true,
            Self::Hello(_)
            | Self::Sync { .. }
            | Self::Release { .. }
            | Self::Renew { .. }
            | Self::Grant { .. }
            | Self::Sleep
            | Self::Woke => false,
        }
    }
}

/// The objects `change` names.
fn objects<'c, 'a>(change: &'c mut Change<'a>) -> [Option<&'c mut Object<'a>>; 2] {
    match change {
        Change::Write { file, .. } => [Some(file), None],
        Change::Setattr { object, .. } => [Some(object), None],
        Change::Rename { from, to, .. } => [Some(from), Some(to)],
        Change::Link { object, parent, .. } => [Some(object), Some(parent)],
        Change::Remove { parent, .. } | Change::Create { parent, .. } => [Some(parent), None],
        Change::Drop { .. } | Change::Skipped {} => [None, None],
    }
}

/// The handles that may by now stand for the ids in `change`.
pub(super) fn handles(owner: &Owner, change: &Change<'_>) -> [Option<Handle>; 2] {
    let mut change = *change;
    let state = owner.state();
    objects(&mut change).map(|object| match object {
        Some(Object::Created { id }) => state.named(NodeId(id.0)),
        Some(Object::Held { .. }) | None => None,
    })
}

/// `change` as it is sent: with each of `handles` in place of its id.
pub(super) fn by_handle<'a>(
    mut change: Change<'a>,
    handles: &'a [Option<Handle>; 2],
) -> Change<'a> {
    for (object, handle) in objects(&mut change).into_iter().zip(handles) {
        if let (Some(object), Some(handle)) = (object, handle) {
            *object = Object::Held {
                handle: Bytes(&handle.0),
            };
        }
    }
    change
}

/// The same for an open to be handed over.
pub(super) fn open_by_handle(owner: &Owner, open: &mut LocalOpen) {
    if let File::Made(id) = &open.file
        && let Some(handle) = owner.state().named(NodeId(id.0))
    {
        open.file = File::Held(handle);
    }
}

impl Talk {
    /// Move `known` over every create that is durable and that no call still
    /// out may name by id.
    pub(super) fn advance_known(&mut self, base: Position) {
        let marked = self.handled.partition_point(|(_, mark)| mark.is_some());
        for (upto, mark) in self.handled.range_mut(marked..) {
            if *upto > base {
                break;
            }
            *mark = Some(self.composed);
        }
        let naming = self.asked.values().filter(|c| c.asked.names_objects());
        let oldest = naming.map(|c| c.number).min();
        while let Some(&(upto, mark)) = self.handled.front()
            && may_forget(upto, base, mark, oldest)
        {
            self.known = self.known.max(upto);
            self.handled.pop_front();
        }
    }
}

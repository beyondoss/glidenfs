//! What a call names objects by: its handle once the create's reply was read
//! or the create is durable, its id only inside the window the server keeps it
//! for, and past that the call waits for the reply (`ownership::window`).
use super::File;
use crate::{link::LocalOpen, owner::Owner, tree::Handle};
use glidenfs_kernels::ownership::{NodeId, Position, window::Naming};
use glidenfs_wire::{
    codec::Bytes,
    owner::{Change, Object},
};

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

/// The ids `change` names objects by.
pub(crate) fn ids(change: &Change<'_>) -> [Option<NodeId>; 2] {
    let mut change = *change;
    objects(&mut change).map(|object| match object {
        Some(Object::Created { id }) => Some(NodeId(id.0)),
        _ => None,
    })
}

/// The handles that stand for the ids in `change`, sent at `at`; none where
/// the id does. `None`: the entry waits for a create's reply.
pub(in crate::link) fn handles(
    owner: &Owner,
    change: &Change<'_>,
    at: Position,
) -> Option<[Option<Handle>; 2]> {
    let mut change = *change;
    let state = owner.state();
    let mut handles = [None, None];
    for (object, handle) in objects(&mut change).into_iter().zip(&mut handles) {
        if let Some(Object::Created { id }) = object {
            let node = NodeId(id.0);
            match state.naming(node, at) {
                Naming::Handle => *handle = state.handle(node),
                Naming::Id => {}
                Naming::Wait => return None,
            }
        }
    }
    Some(handles)
}

/// `change` as it is sent: with each of `handles` in place of its id.
pub(in crate::link) fn by_handle<'a>(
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

/// Whether `open` is of an object whose handle is still to come: ADOPT names
/// what a log made by its handle only.
pub(super) fn awaits_handle(owner: &Owner, open: &LocalOpen) -> bool {
    matches!(&open.file, File::Made(id) if owner.state().awaits_handle(NodeId(id.0)))
}

/// The same for an open to be handed over.
pub(super) fn open_by_handle(owner: &Owner, open: &mut LocalOpen) {
    if let File::Made(id) = &open.file
        && let Some(handle) = owner.state().named(NodeId(id.0))
    {
        open.file = File::Held(handle);
    }
}

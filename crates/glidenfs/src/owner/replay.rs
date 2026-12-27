//! What a change of names takes and leaves, for the batch under the mark
//! (`redo::batch_end`). Nothing here looks at the disk.
use crate::core::ObjectId;
use glidenfs_kernels::ownership::{
    NodeId,
    redo::{Class, Name, Touch},
};
use glidenfs_wire::owner as wire;
use std::hash::{DefaultHasher, Hash, Hasher};

/// The folder of the names open files keep, which no object handle names.
const HIDDEN: NodeId = NodeId(u64::MAX);

/// The number [`NodeId`] and [`Name`] give a thing: equal things, equal
/// numbers, and a collision only ends a batch sooner.
fn number(value: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// What `batch_end` sees of `change`; `None` for a change of data or
/// attributes, and for one that names a handle no server gave, which fails
/// where it is placed. `resolve` answers the object an id of this owner is,
/// where that is known.
pub(crate) fn touch(
    change: &wire::Change<'_>,
    resolve: impl Fn(u64) -> Option<ObjectId>,
) -> Option<Touch> {
    use wire::Change as C;
    let node = |object: wire::Object<'_>| {
        Some(NodeId(match object {
            wire::Object::Held { handle } => number(ObjectId::new(handle.0)?),
            wire::Object::Created { id } => {
                resolve(id.0).map_or_else(|| number(("made", id.0)), number)
            }
        }))
    };
    let name = |folder, leaf: &[u8]| {
        Some(Name {
            folder: node(folder)?,
            name: number(leaf),
        })
    };
    let hidden = |id: wire::Made| Name {
        folder: HIDDEN,
        name: id.0,
    };
    let (mut names, mut objects) = (Vec::new(), Vec::new());
    match *change {
        C::Write { .. } | C::Setattr { .. } | C::Skipped {} => return None,
        C::Create {
            parent,
            name: leaf,
            id,
            ..
        } => {
            names.push(name(parent, leaf.0)?);
            objects.push(NodeId(number(("made", id.0))));
        }
        C::Rename {
            from,
            old,
            to,
            new,
            keep,
        } => {
            names.push(name(from, old.0)?);
            names.push(name(to, new.0)?);
            names.extend(keep.map(hidden));
        }
        C::Link {
            object,
            parent,
            name: leaf,
        } => {
            names.push(name(parent, leaf.0)?);
            objects.push(node(object)?);
        }
        C::Remove {
            parent,
            name: leaf,
            keep,
            ..
        } => {
            names.push(name(parent, leaf.0)?);
            names.extend(keep.map(hidden));
        }
        C::Drop { id } => names.push(hidden(id)),
    }
    Some(Touch {
        class: Class::Names,
        names,
        objects,
    })
}

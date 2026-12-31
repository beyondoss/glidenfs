//! What each request is about, in the kernel's words.
use super::{Asked, Mount, Ruling, Step};
use crate::{
    fuse::{Call, LockKind},
    mount::rule,
    owner::State,
    tree,
};
use glidenfs_kernels::ownership::{GrantId, Node, NodeId, is_covered};
use glidenfs_wire::attr::FileType;

/// What a request reads or changes.
#[derive(Clone, Copy, Debug)]
pub(super) enum Subject<'a> {
    Object(NodeId),
    Name(NodeId, &'a [u8]),
    Renamed {
        from: (NodeId, &'a [u8]),
        to: (NodeId, &'a [u8]),
    },
    Linked {
        object: NodeId,
        at: (NodeId, &'a [u8]),
    },
}

#[derive(Clone, Copy, Debug)]
pub(super) struct About<'a> {
    pub(super) subject: Subject<'a>,
    pub(super) changes: bool,
}

/// What `call` on `node` is about; `None` for one the holder has no say in.
pub(super) fn about<'a>(node: NodeId, call: &Call<'a>) -> Option<About<'a>> {
    let reads = |subject| {
        Some(About {
            subject,
            changes: false,
        })
    };
    let changes = |subject| {
        Some(About {
            subject,
            changes: true,
        })
    };
    match *call {
        Call::Lookup { name } => reads(Subject::Name(node, name)),
        Call::Getattr { .. }
        | Call::Readlink
        | Call::Open { .. }
        | Call::Read { .. }
        | Call::Release {
            directory: false, ..
        }
        | Call::Flush { .. }
        | Call::Getlk { .. }
        | Call::Readdir { plus: false, .. } => reads(Subject::Object(node)),
        // A lock on its way to the server holds back one taken here until it
        // is recorded; letting go holds back nothing.
        Call::Setlk { lock, .. } if lock.kind == LockKind::Unlock => reads(Subject::Object(node)),
        Call::Setlk { .. } => changes(Subject::Object(node)),
        Call::Setattr { .. } | Call::Write { .. } => changes(Subject::Object(node)),
        Call::Symlink { name, .. }
        | Call::Mknod { name, .. }
        | Call::Mkdir { name, .. }
        | Call::Unlink { name }
        | Call::Rmdir { name }
        | Call::Create { name, .. } => changes(Subject::Name(node, name)),
        Call::Rename {
            name, to, new_name, ..
        } => changes(Subject::Renamed {
            from: (node, name),
            to: (NodeId(to), new_name),
        }),
        Call::Link { node: object, name } => changes(Subject::Linked {
            object: NodeId(object),
            at: (node, name),
        }),
        _ => None,
    }
}

/// An object as the kernel takes one.
pub(in crate::mount) struct Named {
    /// The chain of every name it has that is known.
    pub(in crate::mount) names: Vec<Node>,
    /// How many names it has; more than [`Named::names`] when some are not.
    pub(in crate::mount) links: u64,
    /// The grant it was opened under, for one left with no name.
    pub(in crate::mount) opened: Option<GrantId>,
}

/// The grant under which `chain` is held and not going back.
pub(super) fn grant_over(state: &State, chain: &Node) -> Option<GrantId> {
    let grants = &state.owned.holder().grants;
    let mut covering = grants
        .iter()
        .filter(|g| g.recalled.is_none() && is_covered(&g.node, chain));
    covering.next().map(|g| g.number)
}

impl State {
    /// Drop each of `nodes` that the kernel was never told of and nothing here
    /// wants: one named in a folder that is lent and listed stays, and so does
    /// the listing. A folder left with no name of it is looked at again. One
    /// the kernel was told of is kept for its file handles instead: it may
    /// have been forgotten while it could not yet be, a change of it unsent.
    pub(crate) fn drop_unwanted(&mut self, mut nodes: Vec<NodeId>) -> tree::Result<()> {
        while let Some(node) = nodes.pop() {
            if self.tree.was_told(node) {
                self.tree.keep_forgotten(node)?;
                continue;
            }
            let lent = |folder| grant_over(self, &rule::chain(self, folder));
            if self.tree.wanted(node, lent) {
                continue;
            }
            let folders = self.tree.folders(node);
            if self.tree.evict(node)? {
                nodes.extend(folders);
            }
        }
        Ok(())
    }
}

impl Mount {
    /// The object `node` with all its names.
    pub(super) fn object_named(&self, state: &State, node: NodeId) -> Named {
        let attr = state.tree.attr(node);
        if attr.is_some_and(|a| a.kind == FileType::Directory) {
            return Named {
                names: vec![rule::chain(state, node)],
                links: 1,
                opened: None,
            };
        }
        let links = attr.map_or(1, |a| u64::from(a.links));
        if links == 0 {
            let open = self.client.locals_of(|of| of == node.0).into_iter().next();
            return Named {
                names: Vec::new(),
                links,
                opened: open.map(|open| open.grant),
            };
        }
        let mut names = state.tree.named_chains(node);
        let mut links = links;
        if names.is_empty() {
            // Another machine moved it. It is somewhere, under whatever is
            // lent if that is all there is, but the server could not be told
            // where: with one name more than is known it is not held.
            names.push(rule::chain(state, node));
            links = links.saturating_add(1);
        }
        Named {
            names,
            links,
            opened: None,
        }
    }

    /// Every chain a call about `subject` touches.
    pub(super) fn subject_named(&self, state: &State, subject: Subject<'_>) -> Named {
        let one = |names| Named {
            names,
            links: 1,
            opened: None,
        };
        // The names of an object that a name of it is added to or taken from.
        let with = |mut names: Vec<Node>, object: Option<NodeId>| {
            let Some(object) = object else {
                return one(names);
            };
            let theirs = self.object_named(state, object);
            let unknown = (theirs.names.len() as u64) < theirs.links;
            names.extend(theirs.names);
            let links = if unknown {
                names.len() as u64 + 1
            } else {
                theirs.links.max(1)
            };
            Named {
                names,
                links,
                opened: None,
            }
        };
        let found = |folder, name| match state.tree.find(folder, name) {
            crate::tree::Find::Node(node) => Some(node),
            crate::tree::Find::Absent | crate::tree::Find::Unknown => None,
        };
        match subject {
            Subject::Object(node) => self.object_named(state, node),
            Subject::Name(folder, name) => {
                with(vec![rule::key(state, folder, name)], found(folder, name))
            }
            Subject::Renamed { from, to } => {
                let mut names = vec![
                    rule::key(state, from.0, from.1),
                    rule::key(state, to.0, to.1),
                ];
                if let Some(over) = found(to.0, to.1) {
                    names.push(rule::chain(state, over));
                }
                with(names, found(from.0, from.1))
            }
            Subject::Linked { object, at } => {
                with(vec![rule::key(state, at.0, at.1)], Some(object))
            }
        }
    }

    pub(super) fn ruled_about(&self, unique: u64, about: &About<'_>) -> Result<Ruling, Step> {
        let About { subject, changes } = *about;
        self.rule(unique, |s| self.subject_named(s, subject), changes)
    }

    /// Ask that the call go to the server, whatever is held: it reaches past
    /// the grants or the log has no word for it.
    pub(super) fn elsewhere(&self, asked: &Asked<'_, '_>, about: &About<'_>) -> super::Owned {
        let subject = about.subject;
        self.note_give_back(asked);
        self.rule_outside(asked.unique, |s| self.subject_named(s, subject))?;
        Ok(None)
    }

    /// Before a call goes past the grants: one through an open the server has,
    /// of a file that is held, gives the grant back, and would again after the
    /// next lending.
    fn note_give_back(&self, asked: &Asked<'_, '_>) {
        let Some(open) = asked.request.call().as_ref().and_then(super::through) else {
            return;
        };
        if self.holding(asked.node).is_none() {
            return;
        }
        if let Some(served) = crate::sync::lock(&self.opens).get_mut(&open) {
            served.gave_back = true;
        }
    }
}

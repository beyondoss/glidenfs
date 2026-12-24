//! What each request is about, in the kernel's words.
use super::{Mount, Ruling, Step};
use crate::{fuse::Call, mount::rule, tree::ROOT};
use glidenfs_kernels::ownership::NodeId;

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
        | Call::Open {
            directory: false, ..
        }
        | Call::Read { .. }
        | Call::Release {
            directory: false, ..
        }
        | Call::Readdir { plus: false, .. } => reads(Subject::Object(node)),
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

impl Mount {
    pub(super) fn ruled_about(&self, unique: u64, about: &About<'_>) -> Result<Ruling, Step> {
        let About { subject, changes } = *about;
        self.rule(
            unique,
            |s| match subject {
                Subject::Object(node) => vec![rule::chain(s, node)],
                Subject::Name(folder, name) => rule::named(s, folder, name),
                Subject::Renamed { from, to } => {
                    let mut names = rule::named(s, from.0, from.1);
                    names.extend(rule::named(s, to.0, to.1));
                    names
                }
                Subject::Linked { object, at } => {
                    let mut names = rule::named(s, at.0, at.1);
                    names.push(rule::chain(s, object));
                    names
                }
            },
            changes,
        )
    }

    /// Give back every grant: a call that reaches the whole export from
    /// outside.
    pub(super) fn give_back(&self, unique: u64) -> Result<(), Step> {
        self.rule(unique, |s| vec![rule::chain(s, ROOT)], true)?;
        Ok(())
    }
}

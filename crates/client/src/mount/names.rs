//! Names and attributes of files that are not owned: the server's, with what
//! it says kept under node ids so that the next call can name the object.
use super::{Asked, Handled, Mount, Reply, Step, attr::stat, held};
use crate::{
    cache,
    fuse::{Call, Changes, reply},
    nfs::{self, OpenId, Special},
    owner::State,
    privileges::{self, SET_ID, SetId},
    tree::{self, Handle, Mark, ROOT},
};
use glidenfs_kernels::ownership::NodeId;
use glidenfs_wire::{attr::FileType, owner::SetAttr};
use rustix::io::Errno;
use std::time::Duration;

/// RENAME_NOREPLACE and RENAME_EXCHANGE, which NFS has no word for.
pub(super) const UNSUPPORTED_RENAME: u32 = 0b111;

/// How long the kernel may trust a file that is not owned: not at all.
fn valid() -> Duration {
    cache::valid(None)
}

impl Mount {
    /// Record the object the server named `name` of `folder`, and answer the
    /// kernel with it: the lookup count is raised before the reply.
    pub(super) fn found(
        &self,
        folder: NodeId,
        name: &[u8],
        object: &nfs::Node,
        mark: Mark,
    ) -> Result<[u8; 128], Step> {
        let handle = super::handle(&object.handle)?;
        let mut state = self.owner.state();
        let node = state.tree.learn(folder, name, handle, object.attr)?;
        let held = self.holding_in(&state, node);
        let open = || self.is_open(node);
        let shown = state.tree.refresh(node, object.attr, mark, held, open)?;
        let shown = shown.shown();
        state.tree.looked_up(node)?;
        let generation = self.generation(&state, node);
        Ok(reply::entry(node.0, generation, valid(), &stat(&shown)))
    }

    /// What the kernel keeps beside a node's id in a file handle, and checks
    /// when it opens one, 32 bits of it. For an id that says which object it is
    /// ([`tree::native`]), bits of the server's check of that object: the same
    /// in every mount, and another in every export. Else of this mount's name,
    /// so that a handle of another mount or of an earlier one opens here with a
    /// chance of about 1 in 2^32, and for a counted id, bits of the object's
    /// handle, as a successor counts it again. The same for as long as the
    /// kernel may know the node.
    pub(super) fn generation(&self, state: &State, node: NodeId) -> u64 {
        if node == ROOT {
            return 0;
        }
        if let Some(check) = state.tree.check_of(node) {
            return u64::from(check);
        }
        let of_object = state.tree.counted_handle(node);
        let bits = of_object.and_then(|handle| handle.0.last_chunk().copied());
        // The low half of the name is enough to tell mounts apart.
        let mount = self.mount.0 & u64::from(u32::MAX);
        mount ^ u64::from(u32::from_le_bytes(bits.unwrap_or_default()))
    }

    /// LOOKUP of `.` or `..`: a file handle opened after the kernel forgot its
    /// file. The node is asked about as GETATTR asks, so it is answered under
    /// the same rules, lent or not. One not known here is asked of the server
    /// ([`Mount::find_by_id`]); one the server cannot name, or with no name
    /// left, is ESTALE.
    pub(super) fn by_id(&self, asked: &mut Asked<'_, '_>, name: &[u8]) -> Handled {
        let node = {
            let state = self.owner.state();
            let node = match name {
                b"." => Some(asked.node),
                _ => state.tree.parent(asked.node),
            };
            node.filter(|node| state.tree.attr(*node).is_some())
        };
        let node = match node {
            Some(node) => Some(node),
            None => self.find_by_id(asked, name)?,
        };
        let Some(node) = node else {
            return Ok(Reply::Fail(Errno::STALE));
        };
        asked.node = node;
        let known = self.dispatch(asked, Call::Getattr { handle: None })?;
        if matches!(known, Reply::Fail(_) | Reply::Said(_)) {
            return Ok(known);
        }
        let mut state = self.owner.state();
        if state.tree.deleted(node) != Some(false) {
            return Ok(Reply::Fail(Errno::STALE));
        }
        Ok(Reply::Data(self.entry(&mut state, node)?.to_vec()))
    }

    /// Ask the server for what a handle names that this mount does not know,
    /// as after a remount: the node of `asked` itself (`.`), by the inode and
    /// generation its id carries, or the folder it is in (`..`).
    fn find_by_id(&self, asked: &Asked<'_, '_>, name: &[u8]) -> Result<Option<NodeId>, Step> {
        let cred = asked.caller.cred();
        let found = if name == b"." {
            let Some(native) = tree::native(asked.node) else {
                return Ok(None);
            };
            self.client.object(cred, &native)?
        } else {
            let folder = self.owner.state().tree.handle(asked.node);
            let Some(folder) = folder else {
                return Ok(None);
            };
            self.client.parent(cred, &folder.0)?
        };
        let handle = super::handle(&found.handle)?;
        let node = self.owner.state().tree.adopt(handle, found.attr)?;
        Ok((name != b"." || node == asked.node).then_some(node))
    }

    /// The server's handle of what `asked` is about.
    pub(super) fn target(&self, asked: &Asked<'_, '_>) -> Result<Handle, Step> {
        held(&self.owner.state(), asked.node)
    }

    pub(super) fn lookup(&self, asked: &mut Asked<'_, '_>, name: &[u8]) -> Handled {
        let folder = self.target(asked)?;
        let mark = self.mark();
        let answer = self.client.lookup(asked.caller.cred(), &folder.0, name);
        // A name made, moved or taken here since: the answer may not say so.
        if self.owner.state().tree.changed_since(asked.node, mark) {
            return Err(self.ask_again(asked.unique));
        }
        match answer {
            Ok(object) => Ok(Reply::Data(
                self.found(asked.node, name, &object, mark)?.to_vec(),
            )),
            Err(e) => {
                if attr_missing(&e) {
                    self.owner.state().tree.removed(asked.node, name)?;
                }
                Err(e.into())
            }
        }
    }

    pub(super) fn forget(&self, nodes: impl IntoIterator<Item = (NodeId, u64)>) -> Reply {
        let mut state = self.owner.state();
        for (node, count) in nodes {
            // Kept: a file handle may still ask for it by id.
            let forgotten = state
                .tree
                .forget(node, count)
                .and_then(|()| state.tree.keep_forgotten(node));
            if let Err(e) = forgotten
                && !matches!(e, tree::Error::Unknown)
            {
                crate::log(format_args!("a node could not be forgotten: {e}"));
            }
        }
        Reply::Nothing
    }

    /// Show the server's attributes of the node asked about, or ours where
    /// they are newer. An answer from before the log was replaced is asked
    /// for again: what we kept may be older than it.
    fn attributes(
        &self,
        asked: &mut Asked<'_, '_>,
        handle: Handle,
        mut attr: glidenfs_wire::attr::Attr,
        mut mark: Mark,
    ) -> Handled {
        let node = asked.node;
        let shown = loop {
            {
                let mut state = self.owner.state();
                if !state.tree.relogged(mark) {
                    let held = self.holding_in(&state, node);
                    let open = || self.is_open(node);
                    break state.tree.refresh(node, attr, mark, held, open)?.shown();
                }
            }
            mark = self.mark();
            attr = self.client.getattr(asked.caller.cred(), &handle.0)?;
        };
        let reply = reply::attributes(valid(), &stat(&shown));
        Ok(Reply::Data(reply.to_vec()))
    }

    pub(super) fn getattr(&self, asked: &mut Asked<'_, '_>) -> Handled {
        self.not_owned(asked.node);
        let handle = self.target(asked)?;
        let mark = self.mark();
        let attr = self.client.getattr(asked.caller.cred(), &handle.0)?;
        self.attributes(asked, handle, attr, mark)
    }

    /// Clear the set-id bits, when the kernel says a change takes them.
    pub(super) fn kill(
        &self,
        asked: &mut Asked<'_, '_>,
        handle: Handle,
    ) -> Result<Option<u32>, Step> {
        let attr = self.client.getattr(asked.caller.cred(), &handle.0)?;
        if attr.kind == FileType::Directory || attr.mode & SET_ID == 0 {
            return Ok(None);
        }
        let member = asked.caller.keeps_group_id(attr.gid);
        let mode = privileges::after_change(attr.mode, SetId::Clear { member });
        Ok((mode != attr.mode).then_some(mode))
    }

    pub(super) fn setattr(
        &self,
        asked: &mut Asked<'_, '_>,
        open: Option<u64>,
        changes: Changes,
    ) -> Handled {
        let handle = self.target(asked)?;
        let mut set = SetAttr {
            mode: changes.set.mode.map(|mode| mode & 0o7777),
            ..changes.set
        };
        // A truncation or a change of owner takes the bits at the server, by
        // its own file system. A chown that changes neither asks nothing of
        // it, so the mode is sent.
        if changes.kill
            && set.mode.is_none()
            && set.size.is_none()
            && set.uid.is_none()
            && set.gid.is_none()
        {
            set.mode = self.kill(asked, handle)?;
        }
        let mark = self.mark();
        let attr = asked
            .once
            .setattr(asked.caller.cred(), &handle.0, open.map(OpenId), &set)?;
        self.attributes(asked, handle, attr, mark)
    }

    pub(super) fn readlink(&self, asked: &mut Asked<'_, '_>) -> Handled {
        let handle = self.target(asked)?;
        Ok(Reply::Data(
            self.client.readlink(asked.caller.cred(), &handle.0)?,
        ))
    }

    /// MKDIR, SYMLINK, and MKNOD of anything but a regular file.
    pub(super) fn make(
        &self,
        asked: &mut Asked<'_, '_>,
        name: &[u8],
        new: Special<'_>,
        mode: u32,
    ) -> Handled {
        let folder = self.target(asked)?;
        let mark = self.mark();
        let object = asked
            .once
            .make(asked.caller.cred(), &folder.0, name, new, mode)?;
        let entry = self.found(asked.node, name, &object, mark)?;
        Ok(Reply::Data(entry.to_vec()))
    }

    pub(super) fn mknod(&self, asked: &mut Asked<'_, '_>, name: &[u8], mode: u32) -> Handled {
        let new = match mode & 0o170_000 {
            // The server makes no device nodes, and mknod(2)'s errno for a
            // kind the filesystem does not make is EPERM.
            0o060_000 | 0o020_000 => return Ok(Reply::Fail(Errno::PERM)),
            0o010_000 => Special::Fifo,
            0o140_000 => Special::Socket,
            0 | 0o100_000 => return self.make_file(asked, name, mode & 0o7777),
            _ => return Ok(Reply::Fail(Errno::INVAL)),
        };
        self.make(asked, name, new, mode & 0o7777)
    }

    /// A regular file made by name: opened and closed.
    fn make_file(&self, asked: &mut Asked<'_, '_>, name: &[u8], mode: u32) -> Handled {
        let folder = self.target(asked)?;
        let how = asked.once.exclusive(mode);
        let mark = self.mark();
        let (id, object) = asked.once.open(
            asked.caller.cred(),
            &folder.0,
            name,
            nfs::Access::Write,
            how,
        )?;
        asked.once.following().close(id)?;
        let entry = self.found(asked.node, name, &object, mark)?;
        Ok(Reply::Data(entry.to_vec()))
    }

    pub(super) fn remove(&self, asked: &mut Asked<'_, '_>, name: &[u8]) -> Handled {
        let folder = self.target(asked)?;
        self.client.reopen_all()?;
        asked.once.remove(asked.caller.cred(), &folder.0, name)?;
        self.owner.state().tree.removed(asked.node, name)?;
        Ok(Reply::Data(Vec::new()))
    }

    pub(super) fn rename(
        &self,
        asked: &mut Asked<'_, '_>,
        name: &[u8],
        to: NodeId,
        new: &[u8],
        flags: u32,
    ) -> Handled {
        if flags & UNSUPPORTED_RENAME != 0 {
            return Ok(Reply::Fail(Errno::INVAL));
        }
        let from = asked.node;
        let (source, target) = {
            let state = self.owner.state();
            (held(&state, from)?, held(&state, to)?)
        };
        self.client.reopen_all()?;
        asked
            .once
            .rename(asked.caller.cred(), &source.0, name, &target.0, new)?;
        self.owner.state().tree.renamed(from, name, to, new)?;
        Ok(Reply::Data(Vec::new()))
    }

    pub(super) fn link(&self, asked: &mut Asked<'_, '_>, node: NodeId, name: &[u8]) -> Handled {
        let folder = asked.node;
        let (object, into) = {
            let state = self.owner.state();
            // Deleted here while it was lent: the server has it under a name
            // of its own, for the opens.
            if state.tree.deleted(node) == Some(true) {
                return Ok(Reply::Fail(Errno::NOENT));
            }
            (held(&state, node)?, held(&state, folder)?)
        };
        let mark = self.mark();
        let linked = asked
            .once
            .link(asked.caller.cred(), &object.0, &into.0, name)?;
        let entry = self.found(folder, name, &linked, mark)?;
        Ok(Reply::Data(entry.to_vec()))
    }
}

/// Whether the server said there is no such name.
fn attr_missing(error: &nfs::Error) -> bool {
    matches!(error, nfs::Error::Status { status, .. } if *status == glidenfs_wire::status::NOENT)
}

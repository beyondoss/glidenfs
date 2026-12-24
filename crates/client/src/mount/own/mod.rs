//! A lent folder: what the kernel answers `Owned` is answered from the tree and
//! the log, with no message to the server.
//!
//! [`Mount::own`] is the one place a request is put to the holder's kernel.
//! `None` means the server answers it, and the handlers there ask nothing.
mod change;
mod data;
mod fill;
mod host;
mod list;
mod locks;
mod names;
mod route;

use super::{Asked, Mount, Reply, Step, held, rule::Ruling};
use crate::{
    fuse::Call,
    nfs::{self, OpenId},
};
use route::About;
use rustix::io::Errno;
pub(in crate::mount) use route::Named;

/// The answer made here; `None` when the server is to make it.
pub(super) type Owned = Result<Option<Reply>, Step>;

/// The open a request is made through, if it names one.
fn through(call: &Call<'_>) -> Option<u64> {
    match *call {
        Call::Read { handle, .. }
        | Call::Write { handle, .. }
        | Call::Flush { handle, .. }
        | Call::Getlk { handle, .. }
        | Call::Setlk { handle, .. }
        | Call::Release {
            directory: false,
            handle,
            ..
        } => Some(handle),
        Call::Setattr { handle, .. } => handle,
        _ => None,
    }
}

impl Mount {
    /// Answer `call` here if the kernel says so.
    pub(super) fn own(&self, asked: &mut Asked<'_, '_>, call: &Call<'_>) -> Owned {
        if let Some(lost) = self.through_lost(asked, call)? {
            return Ok(Some(lost));
        }
        let Some(about) = route::about(asked.node, call) else {
            return Ok(None);
        };
        match self.ruled_about(asked.unique, &about)? {
            Ruling::Owned => self.local(asked, call, &about),
            Ruling::Server => {
                self.want(&about.subject);
                self.not_held(asked, call)
            }
        }
    }

    fn local(&self, asked: &mut Asked<'_, '_>, call: &Call<'_>, about: &About<'_>) -> Owned {
        match *call {
            Call::Lookup { name } => self.own_lookup(asked, name),
            Call::Getattr { .. } => self.own_getattr(asked),
            Call::Setattr { changes, .. } => self.own_setattr(asked, changes),
            Call::Readlink => self.own_readlink(asked),
            Call::Symlink { name, target } => self.own_symlink(asked, name, target),
            Call::Mkdir { name, mode } => self.own_mkdir(asked, name, mode),
            Call::Mknod { name, mode, .. } => self.own_mknod(asked, name, mode),
            Call::Unlink { name } => self.own_remove(asked, name, false),
            Call::Rmdir { name } => self.own_remove(asked, name, true),
            Call::Rename {
                name,
                to,
                new_name,
                flags,
            } => {
                let to = glidenfs_kernels::ownership::NodeId(to);
                self.own_rename(asked, name, (to, new_name), flags)
            }
            Call::Link { node, name } => {
                let node = glidenfs_kernels::ownership::NodeId(node);
                self.own_link(asked, node, name)
            }
            Call::Create { name, flags, mode } => self.own_create(asked, name, flags, mode),
            Call::Open {
                directory: false,
                flags,
            } => self.own_open(asked, flags),
            Call::Read {
                offset,
                size,
                handle,
            } => self.own_read(asked, handle, offset, size),
            Call::Write {
                offset,
                data,
                append,
                writeback,
                kill,
                ..
            } => self.own_write(asked, offset, data, append && !writeback, kill),
            Call::Release { handle, flock, .. } => self.own_release(asked, handle, flock),
            Call::Flush { owner, .. } => self.own_flush(asked, owner),
            Call::Getlk {
                handle,
                owner,
                lock,
            } => self.own_getlk(asked, handle, owner, lock),
            Call::Setlk {
                handle,
                owner,
                lock,
                wait,
                ..
            } => self.own_setlk(asked, handle, (owner, lock), wait),
            Call::Open {
                directory: true, ..
            } => self.opendir(asked).map(Some),
            Call::Readdir {
                handle,
                offset,
                size,
                plus: false,
            } => self.list(asked, handle, offset, size),
            _ => self.elsewhere(asked, about),
        }
    }

    /// A call through an open the server does not have and a loss took: it
    /// fails, and its close forgets it.
    fn through_lost(&self, asked: &Asked<'_, '_>, call: &Call<'_>) -> Result<Option<Reply>, Step> {
        let Some(id) = through(call).map(OpenId) else {
            return Ok(None);
        };
        let Some(open) = self.client.local(id).filter(|_| self.client.lost(id)) else {
            return Ok(None);
        };
        if matches!(call, Call::Release { .. }) {
            self.drop_local(asked, &open)?;
            return Ok(Some(Reply::Data(Vec::new())));
        }
        Ok(Some(Reply::Fail(Errno::IO)))
    }

    /// The server answers. An open it does not have is one whose grant has
    /// gone: it is opened there first, or forgotten if this closes it.
    fn not_held(&self, asked: &mut Asked<'_, '_>, call: &Call<'_>) -> Owned {
        let Some(id) = through(call).map(OpenId) else {
            return Ok(None);
        };
        let Some(open) = self.client.local(id) else {
            return Ok(None);
        };
        if matches!(call, Call::Release { .. }) {
            self.drop_local(asked, &open)?;
            return Ok(Some(Reply::Data(Vec::new())));
        }
        let handle = held(&self.owner.state(), asked.node)?;
        let (given, _) = self.client.request(nfs::Unique(asked.unique)).open_handle(
            &open.cred,
            &handle.0,
            open.access,
        )?;
        self.client.adopt_as(id, given)?;
        Ok(None)
    }
}

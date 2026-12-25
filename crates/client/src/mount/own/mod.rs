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
    tree::Find,
};
pub(in crate::mount) use fill::Asks;
use glidenfs_kernels::ownership::{GrantId, NodeId, holder::Event};
use route::About;
pub(in crate::mount) use route::Named;
use rustix::io::Errno;
use std::sync::atomic::Ordering;

/// The answer made here; `None` when the server is to make it.
pub(super) type Owned = Result<Option<Reply>, Step>;

/// The open a request is made through, if it names one.
pub(super) fn through(call: &Call<'_>) -> Option<u64> {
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
        if matches!(call, Call::Getattr { .. })
            && let Some(gone) = self.removed_folder(asked.node)
        {
            return Ok(Some(gone));
        }
        let Some(about) = route::about(asked.node, call) else {
            return Ok(None);
        };
        let owned = match self.ruled_about(asked.unique, &about)? {
            Ruling::Owned => self.local(asked, call, &about)?,
            Ruling::Server => {
                self.want(asked.unique, &about.subject);
                None
            }
        };
        match owned {
            Some(reply) => Ok(Some(reply)),
            None => self.at_server(asked, call),
        }
    }

    fn local(&self, asked: &mut Asked<'_, '_>, call: &Call<'_>, about: &About<'_>) -> Owned {
        // A caller the volume has no id for is not answered here: the server
        // refuses it, as it does on plain NFS.
        let ids = self.owner.state().owned.holder().ids;
        if asked.caller.uid() >= ids || asked.caller.gid() >= ids {
            return self.elsewhere(asked, about);
        }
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
                let to = NodeId(to);
                self.own_rename(asked, name, (to, new_name), flags)
            }
            Call::Link { node, name } => {
                let node = NodeId(node);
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
        // Asked first: an open is copied out only when there is a loss to tell.
        if !self.client.lost(id) {
            return Ok(None);
        }
        let Some(open) = self.client.local(id) else {
            return Ok(None);
        };
        if matches!(call, Call::Release { .. }) {
            self.drop_local(asked, &open)?;
            return Ok(Some(Reply::Data(Vec::new())));
        }
        // A close says the loss, so it is seen.
        if matches!(call, Call::Flush { .. }) {
            self.told(asked)?;
        }
        Ok(Some(Reply::Fail(Errno::IO)))
    }

    /// The server answers. It must have every open this request needs or
    /// takes out of what is lent: one it does not have is given to it first,
    /// with its grant, or forgotten if this closes it.
    fn at_server(&self, asked: &mut Asked<'_, '_>, call: &Call<'_>) -> Owned {
        let moved = self.taken(asked.node, call);
        let of_moved = |node| moved.contains(&Some(NodeId(node)));
        // A write from a mapped page cannot wait for the mapped pages to be
        // written: it is one of them.
        let mapped = matches!(
            call,
            Call::Write {
                writeback: true,
                ..
            }
        );
        for open in self.client.locals_of(of_moved) {
            self.give_back(GrantId(open.grant), mapped)?;
        }
        let Some(id) = through(call).map(OpenId) else {
            return Ok(None);
        };
        let Some(open) = self.client.local(id) else {
            return Ok(None);
        };
        match call {
            Call::Release { .. } => {
                self.drop_local(asked, &open)?;
                return Ok(Some(Reply::Data(Vec::new())));
            }
            // The server has nothing of it to flush.
            Call::Flush { .. } => return Ok(None),
            _ => {}
        }
        self.give_back(GrantId(open.grant), mapped)?;
        let handle = held(&self.owner.state(), asked.node)?;
        let ran = || self.ran(asked.unique);
        let once = nfs::Unique(asked.unique);
        let (given, _) = self
            .client
            .request(once, &ran)
            .for_program(super::waiter(asked.request))
            .open_handle(&open.cred, &handle.0, open.access)?;
        self.client.adopt_as(id, given)?;
        Ok(None)
    }

    /// What `call` moves or takes the name of, which may leave what is lent.
    fn taken(&self, node: NodeId, call: &Call<'_>) -> [Option<NodeId>; 2] {
        // Only nodes with an open are looked for, and such a node is never
        // forgotten, nor its name: one not known here has none.
        let named = |folder, name| match self.named_in(folder, name) {
            Find::Node(node) => Some(node),
            Find::Absent | Find::Unknown => None,
        };
        match *call {
            Call::Rename {
                name, to, new_name, ..
            } => [named(node, name), named(NodeId(to), new_name)],
            Call::Unlink { name } => [named(node, name), None],
            Call::Link { node: object, .. } => [Some(NodeId(object)), None],
            _ => [None, None],
        }
    }

    /// Have the grant `number` given to the server, and wait until it has been:
    /// only then does the server know the opens and locks under it.
    fn give_back(&self, number: GrantId, mapped: bool) -> Result<(), Step> {
        let (recalled, seen) = {
            let state = self.owner.state();
            let grants = &state.owned.holder().grants;
            let found = grants.iter().find(|grant| grant.number == number);
            let Some(grant) = found else { return Ok(()) };
            (grant.recalled.is_some(), state.ends())
        };
        if !recalled && mapped {
            let counts = &self.client.counts;
            counts.given_back_behind.fetch_add(1, Ordering::Relaxed);
            crate::log(format_args!(
                "lent: grant {} goes back before a mapped page it cannot take is written",
                number.0
            ));
        }
        if !recalled && (mapped || !self.writes_first(number, true)) {
            self.owner
                .event(Event::Yield { number }, self.owner.clock())?;
        }
        Err(Step::Park { seen })
    }
}

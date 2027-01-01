//! A lent folder: what the kernel answers `Owned` is answered from the tree and
//! the log, with no message to the server.
//!
//! [`Mount::own`] is the one place a request is put to the holder's kernel.
//! `None` means the server answers it, and the handlers there ask nothing.
mod change;
pub(super) use change::now;
mod data;
mod fill;
mod host;
mod list;
mod locks;
mod names;
mod route;
mod side;

use super::{Asked, Mount, Reply, Step, held, rule::Ruling};
use crate::fuse::On;
use crate::{
    fuse::Call,
    nfs::{self, OpenId},
    tree::Find,
};
pub(in crate::mount) use fill::Asks;
use glidenfs_kernels::ownership::{
    GrantId, NodeId,
    holder::{Event, WriteBack},
};
pub(in crate::mount) use host::Looking;
use route::About;
pub(in crate::mount) use route::Named;
use rustix::io::Errno;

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
        self.await_lending(asked, call)?;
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
                flock,
                wait,
            } => self.own_setlk(asked, handle, (owner, lock), flock, wait),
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
        // Nor may a lock taken here stay behind: none is listed with lending
        // off, and nothing is then looked for.
        let listed = !self.owner.holder(|h| h.locks.is_empty());
        let of_moved = |node| moved.contains(&Some(NodeId(node)));
        // A write back, or a call that holds them, cannot wait for them.
        let behind = self.write_back_of(asked.unique) != WriteBack::Apart;
        if listed {
            for node in moved.into_iter().flatten() {
                self.give_lent_locks(node, behind)?;
            }
        }
        if moved.iter().any(Option::is_some) {
            for open in self.client.locals_of(of_moved) {
                self.give_back(open.grant, behind)?;
                // Still here: its grant went with no hand-over, as in a copy.
                // The server has the open before the name goes, or it deletes
                // a file a program holds.
                if !self.client.lost(open.id) {
                    self.give_open(asked, open.node, &open)?;
                }
            }
        }
        let Some(id) = through(call).map(OpenId) else {
            return Ok(None);
        };
        let Some(open) = self.client.local(id) else {
            if listed {
                self.through_lent(asked, call, id, behind)?;
            }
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
        self.give_back(open.grant, behind)?;
        self.give_open(asked, asked.node, &open)?;
        Ok(None)
    }

    /// Before a call goes to the server through an open it has, with locks
    /// taken here: what it lets go is let go here, and what it asks of the
    /// server's locks waits until the server has ours.
    fn through_lent(
        &self,
        asked: &Asked<'_, '_>,
        call: &Call<'_>,
        id: OpenId,
        behind: bool,
    ) -> Result<(), Step> {
        match *call {
            Call::Release { .. } => {
                for locks in self.client.taken_under(id) {
                    self.forget_locks(id, locks.owner)?;
                }
                Ok(())
            }
            Call::Flush { owner, .. } => {
                self.release_of(asked.node, nfs::LockOwner(owner), nfs::ALL)
            }
            Call::Setlk { .. } | Call::Getlk { .. } => self.give_lent_locks(asked.node, behind),
            _ => Ok(()),
        }
    }

    /// Have every grant under which a lock of `node` was taken through an open
    /// of the server's given to it.
    fn give_lent_locks(&self, node: NodeId, behind: bool) -> Result<(), Step> {
        let handle = self.owner.state().named(node);
        let Some(handle) = handle else { return Ok(()) };
        for open in self.client.lent_opens(Some(&handle.0)) {
            for locks in open.locks {
                let under = self.owner.holder(|h| {
                    let mut listed = h.locks.iter();
                    let lock = listed.find(|l| l.id.0 == locks.name);
                    lock.map(|l| l.number)
                });
                if let Some(number) = under {
                    self.give_back(number, behind)?;
                }
            }
        }
        Ok(())
    }

    /// Give the server the open it does not have, of the file `node`.
    fn give_open(
        &self,
        asked: &Asked<'_, '_>,
        node: NodeId,
        open: &nfs::Local,
    ) -> Result<(), Step> {
        let handle = held(&self.owner.state(), node)?;
        let ran = || self.ran(asked.unique);
        let once = nfs::Unique(asked.unique);
        self.client
            .request(once, &ran)
            .for_program(super::waiter(asked.request))
            .give(open.id, &open.cred, &handle.0, open.access)?;
        Ok(())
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
    /// only then does the server know the opens and locks under it. `behind`:
    /// no write back can be waited for before it goes.
    fn give_back(&self, number: GrantId, behind: bool) -> Result<(), Step> {
        let (recalled, drained, seen) = {
            let state = self.owner.state();
            let grants = &state.owned.holder().grants;
            let found = grants.iter().find(|grant| grant.number == number);
            let Some(grant) = found else { return Ok(()) };
            (grant.recalled.is_some(), grant.drained, state.ends())
        };
        if !recalled {
            self.owner
                .event(Event::Yield { number }, self.owner.clock())?;
        }
        if behind && !drained {
            self.owner.behind(&[number])?;
        }
        Err(Step::Park {
            seen,
            on: On::LentFolder,
        })
    }
}

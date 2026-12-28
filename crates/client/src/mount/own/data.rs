//! Files of a lent folder: opened, read from the log and the server, written to
//! the log.
use super::{
    Asked, Mount, Owned, Reply, Step,
    change::{Appended, Said, object},
    names::{FILE_MOST, certain, too_long},
    route::{Named, Subject, grant_over},
};
use crate::{
    cache,
    fuse::reply,
    mount::files::{EXCLUSIVE, MOST_READ, access},
    nfs::{self, OpenId},
    owner::State,
    privileges::{self, SET_ID, SetId},
    tree::Find,
};
use glidenfs_kernels::ownership::{
    CrossId, GrantId, NodeId,
    holder::{Call, Event, Kind, WriteBack},
};
use glidenfs_wire::{
    attr::FileType,
    codec::Bytes,
    owner::{Change, Made, New, SetAttr},
};
use rustix::io::Errno;
use std::cell::OnceCell;

impl Mount {
    /// An open of `node` that the server hears of only if the grant goes back.
    /// `None` when the grant has no room for it.
    fn open_here(
        &self,
        asked: &Asked<'_, '_>,
        node: NodeId,
        flags: u32,
    ) -> Result<Option<OpenId>, Step> {
        let mut state = self.owner.state();
        // A grant that ended drops a node only a listing knew.
        if state.tree.attr(node).is_none() {
            drop(state);
            return Err(self.ask_again(asked.unique));
        }
        let named = self.object_named(&state, node);
        let grant = named.names.first();
        let Some(grant) = grant.and_then(|chain| grant_over(&state, chain)) else {
            return Ok(None);
        };
        let call = Call {
            id: CrossId(asked.unique),
            names: named.names,
            links: named.links,
            opened: named.opened,
            kind: Kind::Open,
            write_back: WriteBack::Apart,
        };
        if !self.answered_here(&mut state, call)? {
            return Ok(None);
        }
        let handle = state.named(node);
        let opened = self.client.local_open(
            nfs::Unique(asked.unique),
            asked.caller.cred(),
            access(flags),
            (node, grant),
            handle.as_ref().map_or(&[], |h| &h.0),
        );
        let id = match opened {
            Ok(id) => id,
            Err(e) => {
                drop(state);
                self.place_back(grant)?;
                return Err(e.into());
            }
        };
        state.tree.opened(node, id.0)?;
        Ok(Some(id))
    }

    pub(super) fn own_open(&self, asked: &mut Asked<'_, '_>, flags: u32) -> Owned {
        let node = asked.node;
        if self.current(asked)?.is_none() {
            return self.to_server_after_all(asked, Subject::Object(node));
        }
        match self.open_here(asked, node, flags)? {
            Some(id) => Ok(Some(Reply::Data(
                reply::opened(id.0, cache::OPEN_FLAGS).to_vec(),
            ))),
            None => self.to_server_after_all(asked, Subject::Object(node)),
        }
    }

    pub(super) fn own_create(
        &self,
        asked: &mut Asked<'_, '_>,
        name: &[u8],
        flags: u32,
        mode: u32,
    ) -> Owned {
        if too_long(name) {
            return Ok(Some(Reply::Fail(Errno::NAMETOOLONG)));
        }
        let folder = asked.node;
        let subject = Subject::Name(folder, name);
        let Some(grant) = self.filled(asked, folder)? else {
            return self.to_server_after_all(asked, subject);
        };
        // Looked at and made under one take of the lock.
        let mut state = self.owner.state();
        let Some(there) = certain(state.tree.find(folder, name)) else {
            drop(state);
            return Err(self.ask_again(asked.unique));
        };
        if let Some(there) = there {
            drop(state);
            if flags & EXCLUSIVE != 0 {
                return Ok(Some(Reply::Fail(Errno::EXIST)));
            }
            let fresh = self.freshen(asked, there, grant);
            if self.named_in(folder, name) != Find::Node(there) {
                return Err(self.ask_again(asked.unique));
            }
            fresh?;
            let Some(id) = self.open_here(asked, there, flags)? else {
                return self.to_server_after_all(asked, subject);
            };
            return self.created(there, id);
        }
        // The open is recorded before the entry that makes its file, so that
        // a successor that finds the entry finds the open.
        let node = state.next_made();
        let named = self.subject_named(&state, subject);
        let room = Call {
            id: CrossId(asked.unique),
            names: named.names,
            links: named.links,
            opened: named.opened,
            kind: Kind::Open,
            write_back: WriteBack::Apart,
        };
        if !self.answered_here(&mut state, room)? {
            drop(state);
            return self.to_server_after_all(asked, subject);
        }
        let opened = self.client.local_open(
            nfs::Unique(asked.unique),
            asked.caller.cred(),
            access(flags),
            (node, grant),
            &[],
        );
        let id = match opened {
            Ok(id) => id,
            Err(e) => {
                drop(state);
                self.place_back(grant)?;
                return Err(e.into());
            }
        };
        let made = self.create_in(
            asked,
            &mut state,
            (folder, name),
            New::File {},
            mode & 0o7777,
            Some(id.0),
        );
        let made = match made {
            Ok(Some(made)) => made,
            other => {
                drop(state);
                self.close_local(id)?;
                other?;
                return Ok(None);
            }
        };
        state.tree.fresh(made, grant)?;
        state.tree.opened(made, id.0)?;
        self.created_in(&mut state, made, id)
    }

    /// CREATE's reply: the entry, then the open.
    fn created(&self, node: NodeId, id: OpenId) -> Owned {
        self.created_in(&mut self.owner.state(), node, id)
    }

    fn created_in(&self, state: &mut State, node: NodeId, id: OpenId) -> Owned {
        let mut data = self.entry(state, node)?.to_vec();
        data.extend_from_slice(&reply::opened(id.0, cache::OPEN_FLAGS));
        Ok(Some(Reply::Data(data)))
    }

    pub(super) fn own_read(
        &self,
        asked: &mut Asked<'_, '_>,
        file: u64,
        offset: u64,
        size: u32,
    ) -> Owned {
        let node = asked.node;
        if self.current(asked)?.is_none() {
            return self.to_server_after_all(asked, Subject::Object(node));
        }
        // What the file held at the server is read as who opened it.
        // Looked up once, and only if the server is asked.
        let opener = OnceCell::new();
        loop {
            let (plan, mut data, handle, mark) = {
                let state = self.owner.state();
                let attr = state
                    .tree
                    .attr(node)
                    .ok_or_else(|| Step::fail(Errno::STALE))?;
                let left = attr.size.saturating_sub(offset);
                let length = u64::from(size.min(MOST_READ)).min(left);
                let mut data = vec![0; usize::try_from(length).unwrap_or(0)];
                let handle = state.named(node);
                let served = handle.is_some();
                let plan = state.owned.read(node, served, offset, &mut data)?;
                // What the server holds now, before it is asked.
                let mark = state.tree.mark(state.owned.holder().base);
                (plan, data, handle, mark)
            };
            for range in &plan.server {
                let at = |x: u64| usize::try_from(x - offset).unwrap_or(usize::MAX);
                let into = data.get_mut(at(range.start)..at(range.end));
                let into = into.ok_or_else(|| Step::fail(Errno::IO))?;
                into.fill(0);
                // Without a handle the server has none of the file.
                if let Some(handle) = &handle {
                    let cred = opener.get_or_init(|| match self.client.local(OpenId(file)) {
                        Some(open) => open.cred,
                        None => asked.caller.cred().clone(),
                    });
                    self.client
                        .read_handle(cred, &handle.0, range.start, into)?;
                }
            }
            let mut state = self.owner.state();
            if !state.owned.ring().stale(&plan) {
                if handle.is_some() && !plan.server.is_empty() {
                    state.tree.read_at_server(node, mark)?;
                }
                return Ok(Some(Reply::Data(data)));
            }
        }
    }

    pub(super) fn own_write(
        &self,
        asked: &mut Asked<'_, '_>,
        offset: u64,
        data: &[u8],
        append: bool,
        kill: bool,
    ) -> Owned {
        let node = asked.node;
        if self.current(asked)?.is_none() {
            return self.to_server_after_all(asked, Subject::Object(node));
        }
        let mut state = self.owner.state();
        let attr = state
            .tree
            .attr(node)
            .ok_or_else(|| Step::fail(Errno::STALE))?;
        let at = cache::write_at(offset, append, false, attr.size);
        let length = data.len() as u64;
        if at.checked_add(length).is_none_or(|end| end > FILE_MOST) {
            return Ok(Some(Reply::Fail(Errno::FBIG)));
        }
        let handle = state.named(node);
        if kill && attr.kind == FileType::Regular && attr.mode & SET_ID != 0 {
            let member = asked.caller.member(attr.gid);
            let set = SetAttr {
                mode: Some(privileges::after_change(
                    attr.mode & 0o7777,
                    SetId::Clear { member },
                )),
                ..SetAttr::default()
            };
            let named = self.object_named(&state, node);
            let said = Said {
                answers: None,
                size_before: attr.size,
                ..Said::of(node)
            };
            let change = Change::Setattr {
                object: object(&handle, node),
                set,
            };
            if self.append(asked, &mut state, named, said, change)? == Appended::Elsewhere {
                return Ok(None);
            }
        }
        let named = self.object_named(&state, node);
        let said = Said {
            answers: Some(length),
            size_before: attr.size,
            ..Said::of(node)
        };
        let change = Change::Write {
            file: object(&handle, node),
            offset: at,
            data: Bytes(data),
        };
        Ok(match self.append(asked, &mut state, named, said, change)? {
            Appended::Done => {
                let written = u32::try_from(data.len()).unwrap_or(u32::MAX);
                Some(Reply::Data(reply::size(written).to_vec()))
            }
            Appended::Elsewhere => None,
        })
    }

    pub(super) fn own_release(
        &self,
        asked: &mut Asked<'_, '_>,
        file: u64,
        flock: Option<u64>,
    ) -> Owned {
        let Some(open) = self.client.local(OpenId(file)) else {
            // The server's open: its CLOSE reaches nothing the log has.
            return Ok(None);
        };
        if let Some(owner) = flock {
            self.forget_locks(open.id, nfs::LockOwner(owner))?;
        }
        self.drop_local(asked, &open)?;
        Ok(Some(Reply::Data(Vec::new())))
    }

    /// Forget an open the server never had, and drop the file if it has no name
    /// and this was its last open.
    pub(super) fn drop_local(&self, asked: &Asked<'_, '_>, open: &nfs::Local) -> Result<(), Step> {
        let node = asked.node;
        for locks in &open.locks {
            self.forget_locks(open.id, locks.owner)?;
        }
        let mut state = self.owner.state();
        if self.client.lost(open.id) {
            // Its changes are lost with it: there is nothing to drop at the
            // server, and the tree may have forgotten the file.
            if state.tree.attr(node).is_some() {
                state.tree.closed(node, open.id.0)?;
            }
            drop(state);
            return self.close_local(open.id);
        }
        let unnamed = state.tree.closed(node, open.id.0)?;
        // The server keeps what had this open's name aside, and drops it now.
        if unnamed && held_still(&state, open) {
            let named = Named {
                names: Vec::new(),
                links: 0,
                opened: Some(open.grant),
            };
            let change = Change::Drop { id: Made(node.0) };
            // Not what answers this request.
            let said = Said {
                answers: None,
                ..Said::of(node)
            };
            self.append(asked, &mut state, named, said, change)?;
        }
        drop(state);
        self.close_local(open.id)
    }

    /// Forget the open `id`, if the server never had it, and give its place in
    /// its grant back. Said once: a second call finds no open.
    pub(in crate::mount) fn close_local(&self, id: OpenId) -> Result<(), Step> {
        let open = self.client.local(id);
        self.client.local_close(id);
        open.map_or(Ok(()), |open| self.place_back(open.grant))
    }

    fn place_back(&self, number: GrantId) -> Result<(), Step> {
        let event = Event::Closed { number };
        self.owner.event(event, self.owner.clock())?;
        Ok(())
    }
}

/// Whether the grant `open` was made under is still held and not asked back.
fn held_still(state: &State, open: &nfs::Local) -> bool {
    let grants = &state.owned.holder().grants;
    grants
        .iter()
        .any(|g| g.number == open.grant && g.recalled.is_none())
}

//! Names and attributes of a lent folder: looked up, made, moved and removed
//! as the server's file system would, checked against what this holder knows.
//! Who may do what the guest kernel decides (`default_permissions`), from the
//! mode, owner and group shown here.
use super::{
    Asked, Mount, Owned, Reply, Step,
    change::{Appended, Said, now, object},
    route::{About, Subject, grant_over},
};
use crate::{
    cache,
    fuse::{Changes, reply},
    mount::{attr::stat, rule},
    owner::State,
    privileges::{self, SetId},
    tree,
};
use glidenfs_kernels::ownership::{GrantId, Millis, NodeId};
use glidenfs_wire::{
    STAGED_PREFIX,
    attr::{Attr, FileType},
    codec::Bytes,
    owner::{Change, Made, New, SetAttr, SetTime},
};
use rustix::io::Errno;
use std::time::Duration;

/// The longest name, and the longest text of a symbolic link, ext4 takes.
const NAME_MOST: usize = 255;
const TARGET_MOST: usize = 4095;
/// The most names an ext4 file or folder has.
const LINKS_MOST: u32 = 65_000;
/// The largest ext4 file.
pub(super) const FILE_MOST: u64 = (1 << 44) - 4096;
/// The longest the kernel is lent a name or an attribute.
const LENT: Duration = Duration::from_millis(250);
/// The set-user-id and set-group-id bits.
const SET_ID: u32 = 0o6000;
const SET_GROUP: u32 = 0o2000;
/// RENAME_NOREPLACE, RENAME_EXCHANGE and RENAME_WHITEOUT.
const UNSUPPORTED_RENAME: u32 = 0b111;

fn fail(error: Errno) -> Owned {
    Ok(Some(Reply::Fail(error)))
}

fn done() -> Owned {
    Ok(Some(Reply::Data(Vec::new())))
}

/// `name` is longer than a folder may hold.
pub(super) fn too_long(name: &[u8]) -> bool {
    name.len() > NAME_MOST
}

/// The server's answer to a change that makes `name`, given before the change
/// is logged: it is too long, or it is one of the server's own names.
pub(super) fn refused_name(name: &[u8]) -> Option<Errno> {
    if too_long(name) {
        Some(Errno::NAMETOOLONG)
    } else if name.starts_with(STAGED_PREFIX) {
        Some(Errno::INVAL)
    } else {
        None
    }
}

impl Mount {
    /// How long the kernel may trust what it is told of a lent file.
    fn lent(&self, state: &State) -> Duration {
        let now = self.owner.clock().now;
        let until = state.owned.holder().until;
        let Millis(left) = Millis(until.0.saturating_sub(now.0));
        cache::valid(Some(Duration::from_millis(left).min(LENT)))
    }

    /// The reply that names `node` to the kernel, its lookup count raised.
    pub(super) fn entry(&self, state: &mut State, node: NodeId) -> Result<[u8; 128], Step> {
        let attr = state
            .tree
            .attr(node)
            .ok_or_else(|| Step::fail(Errno::STALE))?;
        state.tree.looked_up(node)?;
        let valid = self.lent(state);
        Ok(reply::entry(node.0, 0, valid, &stat(node, &attr)))
    }

    fn attributes_of(&self, node: NodeId) -> Owned {
        let state = self.owner.state();
        let attr = state.tree.attr(node);
        let attr = attr.ok_or_else(|| Step::fail(Errno::STALE))?;
        let reply = reply::attributes(self.lent(&state), &stat(node, &attr));
        Ok(Some(Reply::Data(reply.to_vec())))
    }

    /// The grant `folder` is under, once all its names are known; `None` when
    /// the server has to answer.
    pub(super) fn filled(
        &self,
        asked: &Asked<'_, '_>,
        folder: NodeId,
    ) -> Result<Option<GrantId>, Step> {
        let grant = {
            let state = self.owner.state();
            grant_over(&state, &rule::chain(&state, folder))
        };
        let Some(grant) = grant else { return Ok(None) };
        if !self.fill(asked, folder, grant)? {
            return Ok(None);
        }
        self.freshen(asked, folder, grant)?;
        Ok(Some(grant))
    }

    /// Send this call to the server after all.
    pub(super) fn to_server_after_all(&self, asked: &Asked<'_, '_>, subject: Subject<'_>) -> Owned {
        let about = About {
            subject,
            changes: true,
        };
        self.elsewhere(asked, &about)
    }

    /// The node asked about, its attributes right under the grant over it.
    pub(super) fn current(&self, asked: &Asked<'_, '_>) -> Result<Option<GrantId>, Step> {
        let Some(grant) = self.holding(asked.node) else {
            return Ok(None);
        };
        self.freshen(asked, asked.node, grant)?;
        Ok(Some(grant))
    }

    pub(super) fn own_lookup(&self, asked: &mut Asked<'_, '_>, name: &[u8]) -> Owned {
        if too_long(name) {
            return fail(Errno::NAMETOOLONG);
        }
        let folder = asked.node;
        let Some(grant) = self.filled(asked, folder)? else {
            return self.to_server_after_all(asked, Subject::Name(folder, name));
        };
        let Some(node) = self.named_in(folder, name) else {
            return fail(Errno::NOENT);
        };
        self.freshen(asked, node, grant)?;
        let entry = self.entry(&mut self.owner.state(), node)?;
        Ok(Some(Reply::Data(entry.to_vec())))
    }

    pub(super) fn own_getattr(&self, asked: &mut Asked<'_, '_>) -> Owned {
        if self.current(asked)?.is_none() {
            return self.to_server_after_all(asked, Subject::Object(asked.node));
        }
        self.attributes_of(asked.node)
    }

    pub(super) fn own_readlink(&self, asked: &mut Asked<'_, '_>) -> Owned {
        let node = asked.node;
        if self.current(asked)?.is_none() {
            return self.to_server_after_all(asked, Subject::Object(node));
        }
        let known = self.owner.state().tree.target(node).map(<[u8]>::to_vec);
        let target = match known {
            Some(target) => target,
            None => {
                // A link's text never changes.
                let handle = super::held(&self.owner.state(), node)?;
                let target = self.client.readlink(&asked.cred, &handle.0)?;
                self.owner.state().tree.set_target(node, target.clone())?;
                target
            }
        };
        Ok(Some(Reply::Data(target)))
    }

    pub(super) fn own_setattr(&self, asked: &mut Asked<'_, '_>, changes: Changes) -> Owned {
        let node = asked.node;
        if self.current(asked)?.is_none() {
            return self.to_server_after_all(asked, Subject::Object(node));
        }
        let mut state = self.owner.state();
        let attr = state
            .tree
            .attr(node)
            .ok_or_else(|| Step::fail(Errno::STALE))?;
        let set = match set_of(asked, &attr, changes) {
            Ok(set) => set,
            Err(e) => return fail(e),
        };
        // The server's answer to a chown to an id it cannot hold, given here:
        // it refuses nothing that is logged.
        if [set.uid, set.gid]
            .into_iter()
            .flatten()
            .any(|id| !state.owned.holds_id(id))
        {
            return fail(Errno::INVAL);
        }
        let handle = state.named(node);
        let named = self.object_named(&state, node);
        let said = Said {
            size_before: attr.size,
            ..Said::of(node)
        };
        let change = Change::Setattr {
            object: object(&handle, node),
            set,
        };
        match self.append(asked, &mut state, named, said, change)? {
            Appended::Done => {
                drop(state);
                self.attributes_of(node)
            }
            Appended::Elsewhere => Ok(None),
        }
    }

    pub(super) fn own_symlink(
        &self,
        asked: &mut Asked<'_, '_>,
        name: &[u8],
        target: &[u8],
    ) -> Owned {
        if target.len() > TARGET_MOST {
            return fail(Errno::NAMETOOLONG);
        }
        let new = New::Symlink {
            target: Bytes(target),
        };
        self.make_owned(asked, name, new, 0o777)
    }

    pub(super) fn own_mkdir(&self, asked: &mut Asked<'_, '_>, name: &[u8], mode: u32) -> Owned {
        self.make_owned(asked, name, New::Folder {}, mode & 0o7777)
    }

    pub(super) fn own_mknod(&self, asked: &mut Asked<'_, '_>, name: &[u8], mode: u32) -> Owned {
        let new = match mode & 0o170_000 {
            0o010_000 => New::Fifo {},
            0o140_000 => New::Socket {},
            0 | 0o100_000 => New::File {},
            // The log has no word for a device.
            _ => return self.to_server_after_all(asked, Subject::Name(asked.node, name)),
        };
        self.make_owned(asked, name, new, mode & 0o7777)
    }

    fn make_owned(&self, asked: &mut Asked<'_, '_>, name: &[u8], new: New<'_>, mode: u32) -> Owned {
        if let Some(error) = refused_name(name) {
            return fail(error);
        }
        let folder = asked.node;
        let Some(grant) = self.filled(asked, folder)? else {
            return self.to_server_after_all(asked, Subject::Name(folder, name));
        };
        let mut state = self.owner.state();
        if let Err(e) = vacant(&state, folder, name, &new) {
            return fail(e);
        }
        let Some(node) = self.create_in(asked, &mut state, (folder, name), new, mode, Some(0))?
        else {
            return Ok(None);
        };
        state.tree.fresh(node, grant)?;
        if matches!(new, New::Folder {}) {
            state.tree.filled(node, grant)?;
        }
        let entry = self.entry(&mut state, node)?;
        Ok(Some(Reply::Data(entry.to_vec())))
    }

    /// Log the create of `name`; `None` when the server has to make it.
    pub(super) fn create_in(
        &self,
        asked: &Asked<'_, '_>,
        state: &mut State,
        (folder, name): (NodeId, &[u8]),
        new: New<'_>,
        mode: u32,
        answers: Option<u64>,
    ) -> Result<Option<NodeId>, Step> {
        let attr = state
            .tree
            .attr(folder)
            .ok_or_else(|| Step::fail(Errno::STALE))?;
        let node = state.next_made();
        // A set-group-id folder gives its group, and itself to a new folder.
        let inherits = attr.mode & SET_GROUP != 0;
        let gid = if inherits { attr.gid } else { asked.cred.gid };
        let mode = if inherits && matches!(new, New::Folder {}) {
            mode | SET_GROUP
        } else {
            mode
        };
        // What it makes is given to the caller, or to the folder's group.
        if !state.owned.holds_id(asked.cred.uid) || !state.owned.holds_id(gid) {
            return Err(Step::fail(Errno::INVAL));
        }
        let handle = state.named(folder);
        let named = self.subject_named(state, Subject::Name(folder, name));
        let said = Said {
            cost: (0, 1),
            answers,
            ..Said::of(node)
        };
        let change = Change::Create {
            parent: object(&handle, folder),
            name: Bytes(name),
            id: Made(node.0),
            new,
            mode,
            uid: asked.cred.uid,
            gid,
        };
        Ok(match self.append(asked, state, named, said, change)? {
            Appended::Done => Some(node),
            Appended::Elsewhere => None,
        })
    }

    pub(super) fn own_remove(
        &self,
        asked: &mut Asked<'_, '_>,
        name: &[u8],
        directory: bool,
    ) -> Owned {
        let folder = asked.node;
        let Some(grant) = self.filled(asked, folder)? else {
            return self.to_server_after_all(asked, Subject::Name(folder, name));
        };
        let Some(victim) = self.named_in(folder, name) else {
            return fail(Errno::NOENT);
        };
        self.freshen(asked, victim, grant)?;
        if directory && self.is_folder(victim) && !self.fill(asked, victim, grant)? {
            return self.to_server_after_all(asked, Subject::Name(folder, name));
        }
        // The server holds its own open's file when it removes the last name;
        // a change applied for a holder does not.
        if self.open_at_server(victim) {
            return self.to_server_after_all(asked, Subject::Name(folder, name));
        }
        let mut state = self.owner.state();
        match (directory, is_folder(&state, victim)) {
            (true, false) => return fail(Errno::NOTDIR),
            (false, true) => return fail(Errno::ISDIR),
            (true, true) if !empty(&state, victim) => return fail(Errno::NOTEMPTY),
            _ => {}
        }
        let keep = state.tree.keeps(victim).then_some(Made(victim.0));
        let handle = state.named(folder);
        let named = self.subject_named(&state, Subject::Name(folder, name));
        let change = Change::Remove {
            parent: object(&handle, folder),
            name: Bytes(name),
            directory,
            keep,
        };
        match self.append(asked, &mut state, named, Said::of(victim), change)? {
            Appended::Done => done(),
            Appended::Elsewhere => Ok(None),
        }
    }

    pub(super) fn own_rename(
        &self,
        asked: &mut Asked<'_, '_>,
        name: &[u8],
        (to, new): (NodeId, &[u8]),
        flags: u32,
    ) -> Owned {
        if flags & UNSUPPORTED_RENAME != 0 {
            return fail(Errno::INVAL);
        }
        if let Some(error) = refused_name(name).or_else(|| refused_name(new)) {
            return fail(error);
        }
        let from = asked.node;
        let subject = Subject::Renamed {
            from: (from, name),
            to: (to, new),
        };
        let (Some(grant), Some(_)) = (self.filled(asked, from)?, self.filled(asked, to)?) else {
            return self.to_server_after_all(asked, subject);
        };
        let Some(source) = self.named_in(from, name) else {
            return fail(Errno::NOENT);
        };
        let over = self.named_in(to, new);
        if over == Some(source) {
            return done();
        }
        self.freshen(asked, source, grant)?;
        if let Some(over) = over {
            self.freshen(asked, over, grant)?;
            if self.is_folder(over) && !self.fill(asked, over, grant)? {
                return self.to_server_after_all(asked, subject);
            }
        }
        if over.is_some_and(|over| self.open_at_server(over)) {
            return self.to_server_after_all(asked, subject);
        }
        let mut state = self.owner.state();
        if let Some(over) = over {
            match (is_folder(&state, source), is_folder(&state, over)) {
                (true, false) => return fail(Errno::NOTDIR),
                (false, true) => return fail(Errno::ISDIR),
                (true, true) if !empty(&state, over) => return fail(Errno::NOTEMPTY),
                _ => {}
            }
        }
        // A folder moved into another one is one more name `..` for it: the
        // file system's limit holds, unless it replaces a folder there.
        if from != to
            && is_folder(&state, source)
            && !over.is_some_and(|over| is_folder(&state, over))
            && state
                .tree
                .attr(to)
                .is_some_and(|attr| attr.links >= LINKS_MOST)
        {
            return fail(Errno::MLINK);
        }
        let keep = over
            .filter(|over| state.tree.keeps(*over))
            .map(|over| Made(over.0));
        let (old_parent, new_parent) = (state.named(from), state.named(to));
        let named = self.subject_named(&state, subject);
        let change = Change::Rename {
            from: object(&old_parent, from),
            old: Bytes(name),
            to: object(&new_parent, to),
            new: Bytes(new),
            keep,
        };
        match self.append(asked, &mut state, named, Said::of(source), change)? {
            Appended::Done => done(),
            Appended::Elsewhere => Ok(None),
        }
    }

    /// Whether the server has an open of `node` for this mount.
    fn open_at_server(&self, node: NodeId) -> bool {
        crate::sync::lock(&self.opens).values().any(|n| *n == node)
    }

    fn is_folder(&self, node: NodeId) -> bool {
        is_folder(&self.owner.state(), node)
    }

    pub(super) fn own_link(&self, asked: &mut Asked<'_, '_>, node: NodeId, name: &[u8]) -> Owned {
        if let Some(error) = refused_name(name) {
            return fail(error);
        }
        let folder = asked.node;
        let subject = Subject::Linked {
            object: node,
            at: (folder, name),
        };
        let Some(grant) = self.filled(asked, folder)? else {
            return self.to_server_after_all(asked, subject);
        };
        self.freshen(asked, node, grant)?;
        let mut state = self.owner.state();
        let attr = state
            .tree
            .attr(node)
            .ok_or_else(|| Step::fail(Errno::STALE))?;
        if attr.kind == FileType::Directory {
            return fail(Errno::PERM);
        }
        if attr.links >= LINKS_MOST {
            return fail(Errno::MLINK);
        }
        if let tree::Find::Node(_) = state.tree.find(folder, name) {
            return fail(Errno::EXIST);
        }
        // A node keeps two folders: a third is the server's to keep.
        let parents = state.tree.chains(node);
        let new_chain = rule::chain(&state, folder);
        let here = |chain: &Vec<NodeId>| {
            chain
                .split_last()
                .is_some_and(|(_, folder)| folder == new_chain)
        };
        if parents.len() >= 2 && !parents.iter().any(here) {
            drop(state);
            return self.to_server_after_all(asked, subject);
        }
        let (target, parent) = (state.named(node), state.named(folder));
        let named = self.subject_named(&state, subject);
        let change = Change::Link {
            object: object(&target, node),
            parent: object(&parent, folder),
            name: Bytes(name),
        };
        match self.append(asked, &mut state, named, Said::of(node), change)? {
            Appended::Done => {
                let entry = self.entry(&mut state, node)?;
                Ok(Some(Reply::Data(entry.to_vec())))
            }
            Appended::Elsewhere => Ok(None),
        }
    }
}

/// What the server would set for `changes` made by this caller.
fn set_of(asked: &Asked<'_, '_>, attr: &Attr, changes: Changes) -> Result<SetAttr, Errno> {
    let mut set = SetAttr {
        mode: changes.set.mode.map(|mode| mode & 0o7777),
        ..changes.set
    };
    let member = |gid| gid == asked.cred.gid || asked.cred.groups.contains(&gid);
    if let Some(size) = set.size {
        match attr.kind {
            FileType::Regular => {}
            FileType::Directory => return Err(Errno::ISDIR),
            _ => return Err(Errno::INVAL),
        }
        if size > FILE_MOST {
            return Err(Errno::FBIG);
        }
    }
    if changes.kill
        && set.mode.is_none()
        && attr.kind == FileType::Regular
        && attr.mode & SET_ID != 0
    {
        let clear = SetId::Clear {
            member: member(attr.gid),
        };
        set.mode = Some(privileges::after_change(attr.mode & 0o7777, clear));
    }
    // chmod by one outside the file's group drops set-group-id.
    if let Some(mode) = set.mode
        && asked.cred.uid != 0
        && !member(set.gid.unwrap_or(attr.gid))
    {
        set.mode = Some(mode & !SET_GROUP);
    }
    let client = |to: SetTime| match to {
        SetTime::Server {} => SetTime::Client { time: now() },
        given @ SetTime::Client { .. } => given,
    };
    set.accessed = set.accessed.map(client);
    set.modified = set.modified.map(client);
    Ok(set)
}

/// Whether `name` of `folder` may be made: as the server's file system says.
fn vacant(state: &State, folder: NodeId, name: &[u8], new: &New<'_>) -> Result<(), Errno> {
    let attr = state.tree.attr(folder).ok_or(Errno::STALE)?;
    if attr.links == 0 {
        return Err(Errno::NOENT);
    }
    if matches!(state.tree.find(folder, name), tree::Find::Node(_)) {
        return Err(Errno::EXIST);
    }
    if matches!(new, New::Folder {}) && attr.links >= LINKS_MOST {
        return Err(Errno::MLINK);
    }
    Ok(())
}

fn is_folder(state: &State, node: NodeId) -> bool {
    let attr = state.tree.attr(node);
    attr.is_some_and(|a| a.kind == FileType::Directory)
}

/// Whether a filled folder has no name.
fn empty(state: &State, folder: NodeId) -> bool {
    state
        .tree
        .names(folder)
        .is_some_and(|mut names| names.next().is_none())
}

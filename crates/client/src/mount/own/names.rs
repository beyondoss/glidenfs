//! Names and attributes of a lent folder: looked up, made, moved and removed
//! as the server's file system would, checked against what this holder knows.
//! Who may do what the guest kernel decides (`default_permissions`), from the
//! mode, owner and group shown here.
use super::{
    Asked, Mount, Owned, Reply, Step,
    change::{Appended, Said, now, object},
    fill::holding_of,
    route::{About, Subject, grant_over},
};
use crate::{
    cache,
    fuse::{Changes, reply},
    mount::{attr::stat, names::UNSUPPORTED_RENAME, rule},
    owner::State,
    privileges::{self, SET_ID, SetId},
    tree::{self, Tree},
};
use glidenfs_kernels::ownership::{GrantId, Millis, NodeId, holder::Times};
use glidenfs_wire::{
    attr::{Attr, FileType, Time},
    codec::Bytes,
    owner::{Change, Made, New, SetAttr, SetTime},
};
use rustix::io::Errno;
use std::time::Duration;

/// The longest name, and the longest text of a symbolic link, ext4 takes.
const TARGET_MOST: usize = 4095;
/// The most names an ext4 file or folder has.
const LINKS_MOST: u32 = 65_000;
/// The largest ext4 file.
pub(super) const FILE_MOST: u64 = (1 << 44) - 4096;
/// The longest the kernel is lent a name or an attribute.
const LENT: Duration = Duration::from_millis(250);
const SET_GROUP: u32 = 0o2000;

fn fail(error: Errno) -> Owned {
    Ok(Some(Reply::Fail(error)))
}

fn done() -> Owned {
    Ok(Some(Reply::Data(Vec::new())))
}

/// `name` is longer than a folder may hold.
pub(super) fn too_long(name: &[u8]) -> bool {
    name.len() > glidenfs_wire::owner::NAME_MOST as usize
}

impl Mount {
    /// How long the kernel may trust what it is told of `node`: not at all
    /// unless the grant over it is still held and what is said of it was taken
    /// under that grant. A call that waited for the server may answer after the
    /// folder went back. `state` is the caller's lock, so the reply is made
    /// from what was looked at. Every time given here but none is told to the
    /// holder first: its grant goes back only when what was lent has run out.
    fn lent(&self, state: &mut State, node: NodeId) -> Duration {
        let named = self.object_named(state, node);
        let held = holding_of(state, &named);
        if !held.is_some_and(|grant| state.tree.is_fresh(node, grant)) {
            return cache::valid(None);
        }
        let clock = self.owner.clock();
        let until = state.owned.holder().until;
        let Millis(left) = Millis(until.0.saturating_sub(clock.now.0));
        if left == 0 {
            return cache::valid(None);
        }
        if !state.owned.lend(&named.names, named.opened, clock) {
            return cache::valid(None);
        }
        cache::valid(Some(Duration::from_millis(left).min(LENT)))
    }

    /// The reply that names `node` to the kernel, its lookup count raised.
    pub(in crate::mount) fn entry(
        &self,
        state: &mut State,
        node: NodeId,
    ) -> Result<[u8; 128], Step> {
        let attr = state
            .tree
            .attr(node)
            .ok_or_else(|| Step::fail(Errno::STALE))?;
        state.tree.looked_up(node)?;
        let valid = self.lent(state, node);
        let generation = self.generation(state, node);
        Ok(reply::entry(node.0, generation, valid, &stat(&attr)))
    }

    fn attributes_of(&self, node: NodeId) -> Owned {
        self.attributes_in(&mut self.owner.state(), node)
    }

    fn attributes_in(&self, state: &mut State, node: NodeId) -> Owned {
        let attr = state.tree.attr(node);
        let attr = attr.ok_or_else(|| Step::fail(Errno::STALE))?;
        let shown = stat(&attr);
        let reply = reply::attributes(self.lent(state, node), &shown);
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
            if let Some(grant) = self.filled_in(&state, folder) {
                return Ok(Some(grant));
            }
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
        if let Some(grant) = self.fresh_in(&self.owner.state(), asked.node) {
            return Ok(Some(grant));
        }
        // A write the guest kernel still holds is answered under a grant that
        // is going back.
        let held = self.holding(asked.node).or_else(|| {
            self.note(asked.unique).write_back?;
            self.going(asked.node)
        });
        let Some(grant) = held else {
            return Ok(None);
        };
        self.freshen(asked, asked.node, grant)?;
        Ok(Some(grant))
    }

    /// The grant `node` is held under, its attributes right under it: what
    /// [`Mount::current`] finds with nothing to ask for.
    fn fresh_in(&self, state: &State, node: NodeId) -> Option<GrantId> {
        let grant = self.holding_in(state, node)?;
        state.tree.is_fresh(node, grant).then_some(grant)
    }

    /// The LOOKUP of a name that nothing is to be asked about: answered under
    /// one take of the lock. `None`: [`Mount::own_lookup`] goes the long way.
    fn looked_up_here(&self, folder: NodeId, name: &[u8]) -> Owned {
        let mut state = self.owner.state();
        let Some(grant) = self.filled_in(&state, folder) else {
            return Ok(None);
        };
        match state.tree.find(folder, name) {
            tree::Find::Absent => fail(Errno::NOENT),
            tree::Find::Node(node) if state.tree.is_fresh(node, grant) => {
                let entry = self.entry(&mut state, node)?;
                Ok(Some(Reply::Data(entry.to_vec())))
            }
            tree::Find::Node(_) | tree::Find::Unknown => Ok(None),
        }
    }

    pub(super) fn own_lookup(&self, asked: &mut Asked<'_, '_>, name: &[u8]) -> Owned {
        if too_long(name) {
            return fail(Errno::NAMETOOLONG);
        }
        let folder = asked.node;
        if let Some(reply) = self.looked_up_here(folder, name)? {
            return Ok(Some(reply));
        }
        let Some(grant) = self.filled(asked, folder)? else {
            return self.to_server_after_all(asked, Subject::Name(folder, name));
        };
        let Some(node) = self.known_in(asked.unique, folder, name)? else {
            return fail(Errno::NOENT);
        };
        let fresh = self.freshen(asked, node, grant);
        let mut state = self.owner.state();
        // Nothing holds a node the kernel was not told of: a grant that ended
        // during the wait has dropped it.
        if state.tree.find(folder, name) != tree::Find::Node(node) {
            drop(state);
            return Err(self.ask_again(asked.unique));
        }
        fresh?;
        let entry = self.entry(&mut state, node)?;
        Ok(Some(Reply::Data(entry.to_vec())))
    }

    /// A folder removed or renamed over here while a program holds it has no
    /// link and will not change: it has no name to be lent by, and the server
    /// no longer has it.
    pub(super) fn removed_folder(&self, node: NodeId) -> Option<Reply> {
        let state = self.owner.state();
        let attr = state.tree.attr(node)?;
        (attr.kind == FileType::Directory && attr.links == 0).then(|| {
            let reply = reply::attributes(cache::valid(None), &stat(&attr));
            Reply::Data(reply.to_vec())
        })
    }

    pub(super) fn own_getattr(&self, asked: &mut Asked<'_, '_>) -> Owned {
        {
            let mut state = self.owner.state();
            if self.fresh_in(&state, asked.node).is_some() {
                return self.attributes_in(&mut state, asked.node);
            }
        }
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
                let target = self.client.readlink(asked.caller.cred(), &handle.0)?;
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
        let set = match set_of(asked, &attr, changes, state.owned.holder().times) {
            Ok(set) => set,
            Err(e) => return fail(e),
        };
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
            // Refused here, so that a lent folder is not given back for it.
            0o060_000 | 0o020_000 => return fail(Errno::PERM),
            _ => return fail(Errno::INVAL),
        };
        self.make_owned(asked, name, new, mode & 0o7777)
    }

    fn make_owned(&self, asked: &mut Asked<'_, '_>, name: &[u8], new: New<'_>, mode: u32) -> Owned {
        if too_long(name) {
            return fail(Errno::NAMETOOLONG);
        }
        let folder = asked.node;
        let Some(grant) = self.filled(asked, folder)? else {
            return self.to_server_after_all(asked, Subject::Name(folder, name));
        };
        let mut state = self.owner.state();
        match vacant(&state.tree, folder, name, &new) {
            Ok(true) => {}
            Ok(false) => {
                drop(state);
                return Err(self.ask_again(asked.unique));
            }
            Err(e) => return fail(e),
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
        let gid = if inherits {
            attr.gid
        } else {
            asked.caller.gid()
        };
        let mode = if inherits && matches!(new, New::Folder {}) {
            mode | SET_GROUP
        } else {
            mode
        };
        let handle = state.named(folder);
        let named = self.subject_named(state, Subject::Name(folder, name));
        let said = Said {
            answers,
            ..Said::of(node)
        };
        let change = Change::Create {
            parent: object(&handle, folder),
            name: Bytes(name),
            id: Made(node.0),
            new,
            mode,
            uid: asked.caller.uid(),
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
        let Some(victim) = self.known_in(asked.unique, folder, name)? else {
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
        if too_long(new) {
            return fail(Errno::NAMETOOLONG);
        }
        let from = asked.node;
        let subject = Subject::Renamed {
            from: (from, name),
            to: (to, new),
        };
        let (Some(grant), Some(_)) = (self.filled(asked, from)?, self.filled(asked, to)?) else {
            return self.to_server_after_all(asked, subject);
        };
        let Some(source) = self.known_in(asked.unique, from, name)? else {
            return fail(Errno::NOENT);
        };
        let over = self.known_in(asked.unique, to, new)?;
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
        crate::sync::lock(&self.opens)
            .values()
            .any(|open| open.node == node)
    }

    fn is_folder(&self, node: NodeId) -> bool {
        is_folder(&self.owner.state(), node)
    }

    pub(super) fn own_link(&self, asked: &mut Asked<'_, '_>, node: NodeId, name: &[u8]) -> Owned {
        if too_long(name) {
            return fail(Errno::NAMETOOLONG);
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
        match free(&state.tree, folder, name) {
            Ok(true) => {}
            Ok(false) => {
                drop(state);
                return Err(self.ask_again(asked.unique));
            }
            Err(e) => return fail(e),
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
fn set_of(
    asked: &Asked<'_, '_>,
    attr: &Attr,
    changes: Changes,
    times: Times,
) -> Result<SetAttr, Errno> {
    let mut set = SetAttr {
        mode: changes.set.mode.map(|mode| mode & 0o7777),
        ..changes.set
    };
    let member = |gid| asked.caller.member(gid);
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
        // As `chown_common`: a FIFO or a socket loses them too.
        && attr.kind != FileType::Directory
        && attr.mode & SET_ID != 0
    {
        let clear = SetId::Clear {
            member: asked.caller.keeps_group_id(attr.gid),
        };
        set.mode = Some(privileges::after_change(attr.mode & 0o7777, clear));
    }
    // chmod by one outside the file's group drops set-group-id.
    if let Some(mode) = set.mode
        && asked.caller.uid() != 0
        && !member(set.gid.unwrap_or(attr.gid))
    {
        set.mode = Some(mode & !SET_GROUP);
    }
    let client = |to: SetTime| match to {
        SetTime::Server {} => SetTime::Client { time: now() },
        SetTime::Client { time } => SetTime::Client {
            time: kept(times, time),
        },
    };
    set.accessed = set.accessed.map(client);
    set.modified = set.modified.map(client);
    Ok(set)
}

/// `time` as the server's file system will have it (Linux
/// `timestamp_truncate`): outside what it keeps it is the nearer end, and at an
/// end it has no nanoseconds. A lent folder shows from the start what it will
/// show once given back.
fn kept(times: Times, time: Time) -> Time {
    let seconds = time.seconds.cast_signed();
    let held = seconds.max(times.oldest).min(times.newest);
    let end = held == times.oldest || held == times.newest;
    Time {
        seconds: held.cast_unsigned(),
        nanos: if end { 0 } else { time.nanos },
    }
}

/// What a folder's names say of one: `None` when they are not all known and it
/// is not among them, which is not that there is no such name.
pub(super) fn certain(found: tree::Find) -> Option<Option<NodeId>> {
    match found {
        tree::Find::Node(node) => Some(Some(node)),
        tree::Find::Absent => Some(None),
        tree::Find::Unknown => None,
    }
}

/// Whether `name` of `folder` is free: EEXIST if it is taken, and false when
/// that is not known.
fn free(tree: &Tree, folder: NodeId, name: &[u8]) -> Result<bool, Errno> {
    match certain(tree.find(folder, name)) {
        Some(Some(_)) => Err(Errno::EXIST),
        Some(None) => Ok(true),
        None => Ok(false),
    }
}

/// Whether `name` of `folder` may be made, as the server's file system says;
/// false when it is not known whether the name is taken.
fn vacant(tree: &Tree, folder: NodeId, name: &[u8], new: &New<'_>) -> Result<bool, Errno> {
    let attr = tree.attr(folder).ok_or(Errno::STALE)?;
    if attr.links == 0 {
        return Err(Errno::NOENT);
    }
    if !free(tree, folder, name)? {
        return Ok(false);
    }
    if matches!(new, New::Folder {}) && attr.links >= LINKS_MOST {
        return Err(Errno::MLINK);
    }
    Ok(true)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        kept::{Geometry, Kept},
        tree::{Handle, ROOT},
    };
    use std::{fs::File, io, sync::Arc};

    const GEOMETRY: Geometry = Geometry {
        slots: 1,
        opens: 1,
        locks: 1,
        nodes: 4,
    };

    /// A listed folder that had a name of it forgotten: what is not among its
    /// names is not known to be absent, so nothing is made or refused by it. A
    /// unit test: a FORGET between a listing and the look is a race no mount
    /// can be made to run.
    #[test]
    fn a_forgotten_name_leaves_the_others_unknown() -> io::Result<()> {
        let memory = rustix::fs::memfd_create("names", rustix::fs::MemfdFlags::CLOEXEC)?;
        rustix::fs::ftruncate(&memory, Kept::length(GEOMETRY))?;
        let kept = Kept::create(Arc::new(File::from(memory)), GEOMETRY)?;
        let mut tree = Tree::open(&kept)?;
        let folder = Attr {
            kind: FileType::Directory,
            links: 2,
            ..Attr::default()
        };
        tree.root(Handle([1; 16]), folder)?;
        tree.filled(ROOT, GrantId(1))?;
        let file = New::File {};
        let a = tree.learn(ROOT, b"a", Handle([2; 16]), Attr::default())?;
        assert_eq!(certain(tree.find(ROOT, b"b")), Some(None));
        assert_eq!(vacant(&tree, ROOT, b"b", &file), Ok(true));
        assert_eq!(vacant(&tree, ROOT, b"a", &file), Err(Errno::EXIST));
        assert!(tree.evict(a)?);
        for name in [b"a", b"b"] {
            assert_eq!(certain(tree.find(ROOT, name)), None);
            assert_eq!(free(&tree, ROOT, name), Ok(false));
            assert_eq!(vacant(&tree, ROOT, name, &file), Ok(false));
        }
        Ok(())
    }
}

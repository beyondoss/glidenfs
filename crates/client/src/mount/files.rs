//! Opens, data, listings and locks of files that are not owned. Data is
//! written stable, so nothing is kept here that a restarted server could lose
//! and fsync has only the log to wait for.
use super::{
    Asked, Handled, Mount, Reply, Served, Step, attr, held,
    pages::Last,
    rule::Forgotten,
    waits::{self, Want},
};
use crate::fuse::On;
use crate::{
    cache,
    fuse::{Lock, LockKind, reply},
    nfs::{self, ALL, Access, How, LockOwner, OpenId, Range},
    owner::State,
    tree,
};
use glidenfs_kernels::ownership::{
    NodeId,
    holder::{Event, Saved},
};
use glidenfs_wire::attr::FileType;
use rustix::io::Errno;
use std::sync::atomic::Ordering;

/// `O_ACCMODE` and `O_EXCL`.
const ACCESS_MODE: u32 = 3;
pub(super) const EXCLUSIVE: u32 = 0o200;
/// The most bytes of one READ answered.
pub(super) const MOST_READ: u32 = 1 << 20;
/// The offsets of `.` and `..`; the server's cookies start at 3.
const DOT: u64 = 1;
const DOT_DOT: u64 = 2;

pub(super) fn access(flags: u32) -> Access {
    match flags & ACCESS_MODE {
        0 => Access::Read,
        1 => Access::Write,
        _ => Access::Both,
    }
}

pub(super) fn range(lock: Lock) -> Range {
    Range {
        lo: lock.start,
        hi: lock.end,
        write: lock.kind == LockKind::Write,
    }
}

/// The kernel's largest offset: a lock to the end of the file.
const OFFSET_MAX: u64 = u64::MAX >> 1;

/// F_GETLK's answer to `asked`: the lock in the way, with its own kind, bytes
/// and process (0 where not known), or that there is none. A program that is told of a write lock where
/// there is a read lock gives up (SQLite opening its shared memory).
pub(super) fn answered(asked: Lock, held: Option<(Range, u32)>) -> Lock {
    match held {
        Some((held, pid)) => Lock {
            start: held.lo,
            end: held.hi.min(OFFSET_MAX),
            kind: if held.write {
                LockKind::Write
            } else {
                LockKind::Read
            },
            pid,
        },
        None => Lock {
            kind: LockKind::Unlock,
            ..asked
        },
    }
}

impl Mount {
    pub(super) fn open(&self, asked: &mut Asked<'_, '_>, flags: u32) -> Handled {
        let handle = self.target(asked)?;
        let (id, _) = asked
            .once
            .open_handle(asked.caller.cred(), &handle.0, access(flags))?;
        crate::sync::lock(&self.opens).insert(id.0, Served::of(asked.node));
        Ok(Reply::Data(
            reply::opened(id.0, cache::open_flags(flags)).to_vec(),
        ))
    }

    pub(super) fn create(
        &self,
        asked: &mut Asked<'_, '_>,
        name: &[u8],
        flags: u32,
        mode: u32,
    ) -> Handled {
        let node = asked.node;
        let folder = held(&self.owner.state(), node)?;
        let mode = mode & 0o7777;
        let how = if flags & EXCLUSIVE != 0 {
            asked.once.exclusive(mode)
        } else {
            How::Create(mode)
        };
        let mark = self.mark();
        let (id, object) =
            asked
                .once
                .open(asked.caller.cred(), &folder.0, name, access(flags), how)?;
        let entry = self.found(node, name, &object, mark)?;
        let made = self
            .owner
            .state()
            .tree
            .of_handle(super::handle(&object.handle)?);
        if let Some(made) = made {
            crate::sync::lock(&self.opens).insert(id.0, Served::of(made));
        }
        let mut data = entry.to_vec();
        data.extend_from_slice(&reply::opened(id.0, cache::open_flags(flags)));
        Ok(Reply::Data(data))
    }

    pub(super) fn read(&self, file: u64, offset: u64, size: u32) -> Handled {
        let mut data = vec![0; usize::try_from(size.min(MOST_READ)).unwrap_or(0)];
        let read = self.client.read(OpenId(file), offset, &mut data)?;
        data.truncate(read);
        Ok(Reply::Data(data))
    }

    /// An `O_APPEND` write: the server puts it at the end, once. A worker that
    /// died with one on the way cannot tell whether it ran, and says so.
    fn append_at_end(&self, asked: &Asked<'_, '_>, file: u64, data: &[u8]) -> Result<usize, Step> {
        if asked.request.recovered() && asked.request.was_in_flight() {
            return Err(nfs::Error::Indeterminate.into());
        }
        // Counted before it looks: whoever ends the process waits for it.
        self.appends.fetch_add(1, Ordering::SeqCst);
        if self.ending.load(Ordering::SeqCst) {
            self.appends.fetch_sub(1, Ordering::SeqCst);
            return Err(Step::Leave);
        }
        asked.request.set_in_flight(true);
        let done = self.client.append(OpenId(file), data);
        if matches!(done, Err(nfs::Error::Later | nfs::Error::NotRun)) {
            asked.request.set_in_flight(false);
            self.appends.fetch_sub(1, Ordering::SeqCst);
        } else {
            self.remember(asked.unique, |note| note.appended = true);
        }
        Ok(done?)
    }

    /// The kernel writes its pages out: all of them or an error. It does not
    /// read the count of such a write, so a short one would drop the rest
    /// unsaid. The call for the rest meets the server's refusal again.
    fn write_back(&self, file: u64, offset: u64, data: &[u8]) -> Result<usize, Step> {
        let mut done = 0;
        while let Some(rest) = data.get(done..).filter(|rest| !rest.is_empty()) {
            done += self
                .client
                .write_back(OpenId(file), offset + done as u64, rest)?;
        }
        Ok(done)
    }

    /// The set-id bits are the server's to take: its file system does, on a
    /// write by one without `CAP_FSETID`. A chmod of them from here would be
    /// refused to a writer who does not own the file.
    pub(super) fn write(
        &self,
        asked: &mut Asked<'_, '_>,
        file: u64,
        offset: u64,
        data: &[u8],
        (append, writeback): (bool, bool),
    ) -> Handled {
        let written = if append {
            self.append_at_end(asked, file, data)?
        } else if writeback {
            self.write_back(file, offset, data)?
        } else {
            self.client.write(OpenId(file), offset, data)?
        };
        let written = u32::try_from(written).unwrap_or(u32::MAX);
        Ok(Reply::Data(reply::size(written).to_vec()))
    }

    pub(super) fn release(
        &self,
        asked: &mut Asked<'_, '_>,
        file: u64,
        flock: Option<u64>,
    ) -> Handled {
        // Only a call that is made again is waited for: the close below lets
        // the lock go however this ends.
        if let Some(owner) = flock
            && let Err(e @ (nfs::Error::Later | nfs::Error::NotRun)) =
                asked.once.unlock(OpenId(file), LockOwner(owner), ALL)
        {
            return Err(e.into());
        }
        // The kernel releases an open once: whatever the server answers, this
        // is the end of it here, unless the call is made again.
        let closed = asked.once.close(OpenId(file));
        if let Err(e @ (nfs::Error::Later | nfs::Error::NotRun)) = closed {
            return Err(e.into());
        }
        crate::sync::lock(&self.opens).remove(&file);
        // Counted if it was answered here and then given to the server.
        let mut state = self.owner.state();
        if state.tree.attr(asked.node).is_some() {
            state.tree.closed(asked.node, file)?;
        }
        drop(state);
        closed?;
        Ok(Reply::Data(Vec::new()))
    }

    /// Release `range` of what the process `owner` holds of the file: POSIX
    /// locks are the process's, through whichever open they were taken.
    fn unlock_process(
        &self,
        asked: &Asked<'_, '_>,
        file: u64,
        owner: u64,
        range: Range,
    ) -> nfs::Result<()> {
        let node = asked.node;
        let opens: Vec<u64> = {
            let known = crate::sync::lock(&self.opens);
            let same = known.iter().filter(|(_, open)| open.node == node);
            same.map(|(id, _)| *id).chain([file]).collect()
        };
        for open in opens {
            let once = nfs::Unique(asked.unique);
            let ran = || self.ran(asked.unique);
            match self
                .client
                .request(once, &ran)
                .for_program(super::waiter(asked.request))
                .unlock(OpenId(open), LockOwner(owner), range)
            {
                Ok(()) | Err(nfs::Error::NotOpen) => {}
                // Another open of the file is what was lost, not this one.
                Err(nfs::Error::Lost) if open != file => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Every `close`: the process's locks of the file go.
    pub(super) fn flush(&self, asked: &mut Asked<'_, '_>, file: u64, owner: u64) -> Handled {
        if let Err(e) = self.unlock_process(asked, file, owner, ALL) {
            if matches!(e, nfs::Error::Lost) {
                self.told(asked)?;
            }
            return Err(e.into());
        }
        // A writer's close says a loss nobody has heard of, as Linux's NFS
        // client does. A reader's would take it unheard.
        if self.client.writes(OpenId(file)) && self.told(asked)? {
            return Ok(Reply::Fail(Errno::IO));
        }
        Ok(Reply::Data(Vec::new()))
    }

    /// Whether this request is the one told that a change of its file was
    /// lost. A call that fails for a loss asks too: the error is seen then.
    pub(super) fn told(&self, asked: &Asked<'_, '_>) -> Result<bool, Step> {
        // A program that is killed hears nothing: the loss stays to be told.
        if asked.request.answered() {
            return Ok(false);
        }
        let again = asked.request.recovered();
        let mut state = self.owner.state();
        Ok(state.tree.told(asked.node, asked.unique, again)?)
    }

    /// Everything logged before the call is durable at the server: what is not
    /// owned was written stable. It fails for a loss that took `file` or came
    /// while it waited, and once for a loss nobody has heard of: of the file's
    /// changes, or of a folder's names.
    pub(super) fn fsync(&self, asked: &mut Asked<'_, '_>, file: Option<u64>) -> Handled {
        // Read first: a loss after this is found below.
        let lost = self.owner.holder(|h| h.lost);
        let taken = file.is_some_and(|file| self.client.lost(OpenId(file)));
        if self.told(asked)? || taken {
            return Ok(Reply::Fail(Errno::IO));
        }
        let noted = self.note(asked.unique).fsync;
        // Asked since the loss: what it took is said by the mark alone, and the
        // lost log holds nothing more to wait for.
        if lost && noted.is_none() {
            return Ok(Reply::Data(Vec::new()));
        }
        let (upto, losses, saved, seen) = {
            let state = self.owner.state();
            let (upto, losses, saved) = state.saving(noted);
            (upto, losses, saved, state.ends())
        };
        match saved {
            Saved::Yes => Ok(Reply::Data(Vec::new())),
            // What another file's loss took says nothing of this one.
            Saved::Lost if self.owner.state().took(asked.node) => Ok(Reply::Fail(Errno::IO)),
            Saved::Lost => Ok(Reply::Data(Vec::new())),
            Saved::NotYet => {
                if noted.is_none() {
                    self.remember(asked.unique, |note| note.fsync = Some((upto, losses)));
                    // Sync now, not when the change is a second old.
                    let wanted = Event::Wanted { upto };
                    self.owner.event(wanted, self.owner.clock())?;
                }
                Err(Step::Park {
                    seen,
                    on: On::LogUnsent,
                })
            }
        }
    }

    pub(super) fn statfs(&self, asked: &mut Asked<'_, '_>) -> Handled {
        let root = held(&self.owner.state(), tree::ROOT)?;
        let usage = self.client.space(asked.caller.cred(), &root.0)?;
        let block = 4096u64;
        let [all, free, available] = usage.bytes.map(|bytes| bytes / block);
        let [files, files_free, _] = usage.files;
        // What is logged and not yet at the server is not free.
        let (bytes, made) = {
            let state = self.owner.state();
            (state.owned.holder().bytes, state.unmade())
        };
        let taken = bytes.div_ceil(block);
        let space = reply::Space {
            blocks: [
                all,
                free.saturating_sub(taken),
                available.saturating_sub(taken),
            ],
            files: [files, files_free.saturating_sub(made)],
            block: 4096,
        };
        Ok(Reply::Data(reply::statfs(space).to_vec()))
    }

    /// What this mount's own programs hold in the way of `owner` having
    /// `asked` of `node`: under an open answered here, or under one the server
    /// has of the file `handle` names. Lowest first.
    pub(super) fn in_the_way(
        &self,
        node: NodeId,
        handle: &[u8],
        owner: LockOwner,
        asked: Range,
    ) -> Vec<(LockOwner, Range)> {
        waits::in_the_way(self.client.locks_of(node.0, handle), owner, asked)
    }

    /// The first of [`Mount::in_the_way`], with its process.
    pub(super) fn held_here(
        &self,
        node: NodeId,
        handle: &[u8],
        owner: LockOwner,
        asked: Range,
    ) -> Option<(Range, u32)> {
        let found = self.in_the_way(node, handle, owner, asked);
        let (holder, held) = *found.first()?;
        Some((held, crate::sync::lock(&self.programs).pid(holder)))
    }

    /// Whether request `unique` may wait for `want`: not if this mount's
    /// programs would then wait for each other for ever.
    pub(super) fn may_wait(&self, unique: u64, want: Want) -> bool {
        let holders = |want: &Want| -> Vec<LockOwner> {
            let found = self.in_the_way(want.node, &want.handle, want.owner, want.range);
            found.into_iter().map(|(owner, _)| owner).collect()
        };
        crate::sync::lock(&self.programs).wait(unique, want, holders)
    }

    /// What a `setlk` answers while the lock it `want`s is held, with no
    /// RELEASE on its way when that was found ([`Mount::closing`]).
    pub(super) fn refused(
        &self,
        asked: &Asked<'_, '_>,
        want: Want,
        flock: bool,
        wait: bool,
    ) -> Handled {
        if !wait {
            return Ok(Reply::Fail(Errno::AGAIN));
        }
        // `flock` waits are not looked into, as on Linux.
        if flock || self.may_wait(asked.unique, want) {
            Err(Step::Again)
        } else {
            Ok(Reply::Fail(Errno::DEADLK))
        }
    }

    pub(super) fn getlk(
        &self,
        asked: &Asked<'_, '_>,
        file: u64,
        owner: u64,
        lock: Lock,
    ) -> Handled {
        let (id, owner) = (OpenId(file), LockOwner(owner));
        let closing = self.closing(asked);
        // This mount's own first, as the Linux NFS client asks its kernel
        // before the server: only those have a process to name.
        // Without the owner's lock, which every call of a lent folder takes.
        let mut held = if self.client.lost(id) {
            None
        } else {
            let handle = self.client.handle_of(id);
            self.held_here(asked.node, &handle, owner, range(lock))
        };
        if held.is_none() {
            let theirs = self.client.test_lock(id, owner, range(lock))?;
            held = theirs.map(|theirs| (theirs, 0));
        }
        if held.is_some() && closing {
            return Err(Step::Again);
        }
        Ok(Reply::Data(reply::lock(answered(lock, held)).to_vec()))
    }

    pub(super) fn setlk(
        &self,
        asked: &mut Asked<'_, '_>,
        file: u64,
        (owner, lock): (u64, Lock),
        flock: bool,
        wait: bool,
    ) -> Handled {
        let (id, owner) = (OpenId(file), LockOwner(owner));
        let done = self.note(asked.unique).forgotten;
        if done == Some(Forgotten::Locked) {
            return Ok(Reply::Data(Vec::new()));
        }
        // Every call but one for a write lock may let others at what was
        // written, so our mapped writes go first, as the Linux NFS client
        // does before any lock call.
        if lock.kind != LockKind::Write && done.is_none() {
            return Err(Step::Pages {
                node: asked.node,
                range: (0, 0),
                grown: None,
                then: Forgotten::Written,
                drop_pages: true,
            });
        }
        if lock.kind == LockKind::Unlock {
            if flock {
                asked.once.unlock(id, owner, range(lock))?;
            } else {
                self.unlock_process(asked, file, owner.0, range(lock))?;
            }
            return Ok(Reply::Data(Vec::new()));
        }
        let closing = self.closing(asked);
        match asked.once.lock(id, owner, range(lock)) {
            Ok(()) => {
                crate::sync::lock(&self.programs).locked(file, owner, lock.pid);
                Err(Step::Pages {
                    node: asked.node,
                    range: (0, 0),
                    grown: self.grown(asked),
                    then: Forgotten::Locked,
                    drop_pages: true,
                })
            }
            Err(nfs::Error::Status { status, .. }) if status == glidenfs_wire::status::DENIED => {
                if closing {
                    return Err(Step::Again);
                }
                let want = Want {
                    owner,
                    node: asked.node,
                    handle: self.client.handle_of(id),
                    range: range(lock),
                };
                self.refused(asked, want, flock, wait)
            }
            Err(e) => Err(e.into()),
        }
    }
}

impl Mount {
    /// The last byte of a file the server has longer than the kernel was last
    /// told, so that an `O_APPEND` under the lock starts from the true end.
    /// The lock is had either way: a file that cannot be asked about keeps its
    /// old length until the next request for its attributes, and it is said.
    fn grown(&self, asked: &Asked<'_, '_>) -> Option<Last> {
        let (told, handle) = {
            let state = self.owner.state();
            let told = state.tree.attr(asked.node)?;
            (told, state.tree.handle(asked.node)?)
        };
        if told.kind != FileType::Regular {
            return None;
        }
        let cred = asked.caller.cred();
        let last = || -> nfs::Result<Option<Last>> {
            let size = self.client.getattr(cred, &handle.0)?.size;
            let Some(at) = cache::grown(told.size, size) else {
                return Ok(None);
            };
            let mut byte = [0];
            let read = self.client.read_handle(cred, &handle.0, at, &mut byte)?;
            let byte = u8::from_ne_bytes(byte);
            Ok((read == 1).then_some(Last { at, byte }))
        };
        last().unwrap_or_else(|e| {
            crate::log(format_args!("the length under a lock is not known: {e}"));
            None
        })
    }
}

impl Mount {
    /// The inode number and `d_type` of a name the server listed, as `stat` of
    /// it answers: the server's number, or the one `node` keeps while open.
    pub(in crate::mount) fn listed(
        &self,
        state: &State,
        node: Option<NodeId>,
        entry: &nfs::Entry,
    ) -> (u64, u32) {
        let server = entry.object.fileid;
        let ino = node.map_or(server, |node| {
            let directory = entry.object.kind == FileType::Directory;
            let ours = state.tree.number(node);
            listed_number(ours, server, directory, || self.is_open(node))
        });
        (ino, attr::entry_type(entry.object.kind))
    }
}

/// `ours` while the file is open, else the server's. Only a number that
/// differs is worth asking about: `open` walks every open of the mount, and a
/// listing asks under the owner's lock.
fn listed_number(ours: u64, server: u64, directory: bool, open: impl FnOnce() -> bool) -> u64 {
    if ours != server && !directory && open() {
        ours
    } else {
        server
    }
}

/// A listing's reply being filled from the server's pages.
struct Filling {
    out: reply::Dirents,
    full: bool,
}

impl Mount {
    pub(super) fn readdir(&self, asked: &mut Asked<'_, '_>, offset: u64, size: u32) -> Handled {
        let handle = self.target(asked)?;
        let node = asked.node;
        let mut filling = Filling {
            out: reply::Dirents::new(size),
            full: false,
        };
        let dots: [(u64, &[u8]); 2] = [(DOT, b"."), (DOT_DOT, b"..")];
        for (next, name) in dots {
            if offset < next && !filling.full {
                let kind = attr::entry_type(FileType::Directory);
                let ino = self.owner.state().tree.number(node);
                filling.full = !filling.out.push(ino, next, kind, name);
            }
        }
        let mut cookie = if offset > DOT_DOT { offset } else { 0 };
        // A cookie counts only with the verifier the server gave out, which a
        // successor asks for again.
        let mut verifier = crate::sync::lock(&self.listings).get(&node).copied();
        if cookie != 0 && verifier.is_none() {
            let first = self
                .client
                .readdir(asked.caller.cred(), &handle.0, 0, [0; 8])?;
            verifier = Some(first.verifier);
        }
        let mut verifier = verifier.unwrap_or_default();
        while !filling.full {
            let page = self
                .client
                .readdir(asked.caller.cred(), &handle.0, cookie, verifier)?;
            verifier = page.verifier;
            crate::sync::lock(&self.listings).insert(node, verifier);
            let state = self.owner.state();
            for entry in &page.entries {
                let known = match state.tree.find(node, &entry.name) {
                    tree::Find::Node(known) => Some(known),
                    tree::Find::Absent | tree::Find::Unknown => None,
                };
                let (ino, kind) = self.listed(&state, known, entry);
                if !filling.out.push(ino, entry.cookie, kind, &entry.name) {
                    filling.full = true;
                    break;
                }
                cookie = entry.cookie;
            }
            if page.end || page.entries.is_empty() {
                break;
            }
        }
        Ok(Reply::Data(filling.out.bytes().to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::listed_number;

    /// A listing of the server's files asks about no open.
    #[test]
    fn a_listing_asks_only_about_a_number_of_its_own() {
        let mut asked = 0;
        for file in 0..1000 {
            let number = listed_number(file, file, false, || {
                asked += 1;
                true
            });
            assert_eq!(number, file);
        }
        assert_eq!(asked, 0);
        assert_eq!(listed_number(1, 2, true, || true), 2);
        assert_eq!(listed_number(1, 2, false, || true), 1);
        assert_eq!(listed_number(1, 2, false, || false), 2);
    }
}

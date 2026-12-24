//! The file system behind both mounts, answering with the client's choices
//! from `glidenfs_client::cache`.
//!
//! A test steers it through mount `b` with extended attributes: `user.ctl`
//! sets what mount `a` holds of a file, `user.server` reads the true bytes.
use super::model::{Held, Node, State, UNLOCK, whole};
use glidenfs_client::{
    cache,
    fuse::{
        Call, Changes, Filesystem, Lock, Notifier, Request,
        reply::{self, Listing, Space},
    },
};
use rustix::io::Errno;
use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

pub struct Store {
    state: Mutex<State>,
    notify: [Notifier; 2],
}

pub struct Served {
    pub store: std::sync::Arc<Store>,
    pub mount: usize,
}

impl Store {
    pub fn new(notify: [Notifier; 2]) -> Self {
        let mut state = State {
            next: 1,
            ..State::default()
        };
        let root = Node {
            names: Some(BTreeMap::new()),
            mode: 0o777,
            ..Node::default()
        };
        state.nodes.insert(1, root);
        Self {
            state: Mutex::new(state),
            notify,
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn forget(&self, mount: usize, node: u64) {
        if let Err(e) = self.notify[mount].inode(node) {
            eprintln!("inval inode {node}: {e}");
        }
    }

    /// Design section 5, last row: forget every file of mount `a`.
    pub fn observe_generation(&self) {
        let nodes: Vec<u64> = {
            let mut state = self.state();
            if !std::mem::take(&mut state.restored) {
                return;
            }
            state.owned.clear();
            state.nodes.keys().copied().collect()
        };
        for node in nodes {
            self.forget(0, node);
        }
    }

    /// Take `node` back from mount `a`: names and itself forgotten first.
    fn recall(&self, node: u64) {
        let names: Vec<(u64, Vec<u8>)> = {
            let mut state = self.state();
            state.owned.remove(&node);
            state
                .nodes
                .iter()
                .flat_map(|(parent, n)| {
                    let names = n
                        .names
                        .iter()
                        .flatten()
                        .filter(|(_, child)| **child == node);
                    names.map(|(name, _)| (*parent, name.clone()))
                })
                .collect()
        };
        for (parent, name) in names {
            if let Err(e) = self.notify[0].entry(parent, &name) {
                eprintln!("inval entry: {e}");
            }
        }
        self.forget(0, node);
    }

    fn control(&self, node: u64, value: &[u8]) {
        match value {
            b"own" => {
                self.state().owned.insert(node);
            }
            b"recall" => self.recall(node),
            b"coarse" => self.state().coarse = true,
            b"fine" => self.state().coarse = false,
            b"restore" => self.state().restored = true,
            b"lose" => self.state().lost = true,
            b"found" => self.state().lost = false,
            _ => eprintln!("unknown control {value:?}"),
        }
    }

    /// Answer the waiting lock requests that can now be granted.
    fn grant_waiting(&self) {
        loop {
            let (held, request) = {
                let mut state = self.state();
                let Some(at) = state
                    .waiting
                    .iter()
                    .position(|(h, _)| state.conflict(*h).is_none())
                else {
                    return;
                };
                let (held, request) = state.waiting.remove(at);
                state.take(held);
                (held, request)
            };
            self.forget(held.mount, held.node);
            request.reply(&[]);
        }
    }

    fn unlock(&self, gone: Held) {
        let mine = {
            let state = self.state();
            state.locks.iter().any(|h| {
                (h.mount, h.node, h.owner, h.flock)
                    == (gone.mount, gone.node, gone.owner, gone.flock)
            })
        };
        if !mine {
            return;
        }
        // Dirty mapped pages go to the server while the lock is still held.
        self.forget(gone.mount, gone.node);
        self.state().release(gone);
        self.grant_waiting();
    }

    fn set_lock(&self, want: Held, wait: bool, request: Request) {
        if want.lock.kind == UNLOCK {
            self.unlock(want);
            return request.reply(&[]);
        }
        {
            let mut state = self.state();
            if state.conflict(want).is_some() {
                if wait {
                    state.waiting.push((want, request));
                } else {
                    drop(state);
                    request.fail(Errno::AGAIN);
                }
                return;
            }
            state.take(want);
        }
        // What the program reads under the lock comes from the server.
        self.forget(want.mount, want.node);
        request.reply(&[]);
    }

    fn interrupt(&self, unique: u64) {
        let found = {
            let mut state = self.state();
            let at = state.waiting.iter().position(|(_, r)| r.unique() == unique);
            at.map(|at| state.waiting.remove(at).1)
        };
        if let Some(request) = found {
            request.fail(Errno::INTR);
        }
    }

    fn set_attributes(&self, mount: usize, node: u64, changes: Changes, request: Request) {
        let mut state = self.state();
        let Some(n) = state.nodes.get_mut(&node) else {
            return request.fail(Errno::NOENT);
        };
        if let Some(size) = changes.size {
            n.data.resize(usize::try_from(size).unwrap_or(0), 0);
        }
        if let Some(mode) = changes.mode {
            n.mode = mode & 0o7777;
        }
        state.touch(node);
        let valid = state.valid(mount, node);
        match state.attr(mount, node) {
            Some(attr) => request.reply(&reply::attributes(valid, &attr)),
            None => request.fail(Errno::NOENT),
        }
    }

    fn read(&self, mount: usize, node: u64, offset: u64, size: u32, request: Request) {
        let data = {
            let mut state = self.state();
            state.reads += u64::from(mount == 0);
            let data = state
                .nodes
                .get(&node)
                .map(|n| &n.data[..])
                .unwrap_or_default();
            let from = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(data.len());
            let to = from.saturating_add(size as usize).min(data.len());
            data[from..to].to_vec()
        };
        request.reply(&data);
    }

    fn extended(&self, node: u64, name: &[u8], size: u32, request: Request) {
        let value = {
            let state = self.state();
            match name {
                b"user.server" => state.nodes.get(&node).map(|n| n.data.clone()),
                b"user.reads" => Some(state.reads.to_string().into_bytes()),
                b"user.looks" => Some(state.looks.to_string().into_bytes()),
                _ => None,
            }
        };
        match value {
            None => request.fail(Errno::NODATA),
            Some(v) if size == 0 => {
                request.reply(&reply::size(u32::try_from(v.len()).unwrap_or(0)))
            }
            Some(v) if v.len() > size as usize => request.fail(Errno::RANGE),
            Some(v) => request.reply(&v),
        }
    }

    fn list(&self, node: u64, offset: u64, size: u32, request: Request) {
        let mut listing = Listing::new(size);
        {
            let state = self.state();
            let names = state.nodes.get(&node).and_then(|n| n.names.as_ref());
            let skip = usize::try_from(offset).unwrap_or(usize::MAX);
            for (at, (name, child)) in names.into_iter().flatten().enumerate().skip(skip) {
                if !listing.push(*child, at as u64 + 1, 0, name, None) {
                    break;
                }
            }
        }
        request.reply(listing.bytes());
    }

    fn names(&self, mount: usize, node: u64, request: Request) {
        let mut state = self.state();
        let Some(call) = request.call() else {
            return request.fail(Errno::NOSYS);
        };
        let answer = match call {
            Call::Lookup { name } => {
                state.looks += u64::from(mount == 0);
                state
                    .child(node, name)
                    .and_then(|c| state.entry(mount, c))
                    .ok_or(Errno::NOENT)
            }
            Call::Mkdir { name, mode } => state
                .make(node, name, mode, true)
                .and_then(|c| state.entry(mount, c))
                .ok_or(Errno::EXIST),
            Call::Unlink { name } | Call::Rmdir { name } => {
                let names = state.nodes.get_mut(&node).and_then(|n| n.names.as_mut());
                let gone = names.and_then(|n| n.remove(name));
                state.touch(node);
                drop(state);
                return match gone {
                    Some(_) => request.reply(&[]),
                    None => request.fail(Errno::NOENT),
                };
            }
            Call::Rename {
                name, to, new_name, ..
            } => {
                let names = state.nodes.get_mut(&node).and_then(|n| n.names.as_mut());
                let moved = names.and_then(|n| n.remove(name));
                let into = state.nodes.get_mut(&to).and_then(|n| n.names.as_mut());
                let done = moved.zip(into).map(|(child, into)| {
                    into.insert(new_name.to_vec(), child);
                });
                state.touch(node);
                state.touch(to);
                drop(state);
                return match done {
                    Some(()) => request.reply(&[]),
                    None => request.fail(Errno::NOENT),
                };
            }
            _ => Err(Errno::NOSYS),
        };
        drop(state);
        match answer {
            Ok(entry) => request.reply(&entry),
            Err(e) => request.fail(e),
        }
    }
}

impl Filesystem for Served {
    fn handle(&self, request: Request) {
        let (store, mount, node) = (&self.store, self.mount, request.header().nodeid);
        let Some(call) = request.call() else {
            return request.fail(Errno::NOSYS);
        };
        match call {
            Call::Lookup { .. }
            | Call::Mkdir { .. }
            | Call::Unlink { .. }
            | Call::Rmdir { .. }
            | Call::Rename { .. } => store.names(mount, node, request),
            Call::Getattr { .. } => {
                let mut state = store.state();
                state.looks += u64::from(mount == 0);
                let valid = state.valid(mount, node);
                match state.attr(mount, node) {
                    Some(attr) => request.reply(&reply::attributes(valid, &attr)),
                    None => request.fail(Errno::NOENT),
                }
            }
            Call::Setattr { changes, .. } => store.set_attributes(mount, node, changes, request),
            Call::Create { name, mode, .. } => {
                let mut state = store.state();
                let made = state
                    .child(node, name)
                    .or_else(|| state.make(node, name, mode, false));
                match made.and_then(|c| state.entry(mount, c)) {
                    Some(entry) => {
                        let mut out = entry.to_vec();
                        out.extend_from_slice(&reply::opened(1, cache::OPEN_FLAGS));
                        request.reply(&out);
                    }
                    None => request.fail(Errno::IO),
                }
            }
            Call::Open { directory, .. } => {
                let flags = if directory { 0 } else { cache::OPEN_FLAGS };
                request.reply(&reply::opened(1, flags));
            }
            Call::Read { offset, size, .. } => store.read(mount, node, offset, size, request),
            Call::Write {
                offset,
                data,
                append,
                writeback,
                ..
            } => {
                let mut state = store.state();
                let Some(n) = state.nodes.get_mut(&node) else {
                    return request.fail(Errno::NOENT);
                };
                let end = n.data.len() as u64;
                if writeback && state.lost {
                    return request.fail(Errno::IO);
                }
                let at = cache::write_at(offset, append, writeback, end);
                let Ok(at) = usize::try_from(at) else {
                    return request.fail(Errno::FBIG);
                };
                let Some(n) = state.nodes.get_mut(&node) else {
                    return request.fail(Errno::NOENT);
                };
                if n.data.len() < at + data.len() {
                    n.data.resize(at + data.len(), 0);
                }
                n.data[at..at + data.len()].copy_from_slice(data);
                let taken = u32::try_from(data.len()).unwrap_or(0);
                state.touch(node);
                drop(state);
                request.reply(&reply::size(taken));
            }
            Call::Readdir { offset, size, .. } => store.list(node, offset, size, request),
            Call::Setlk {
                owner,
                lock,
                flock,
                wait,
                ..
            } => {
                let want = Held {
                    mount,
                    node,
                    owner,
                    flock,
                    lock,
                };
                store.set_lock(want, wait, request);
            }
            Call::Getlk { owner, lock, .. } => {
                let want = Held {
                    mount,
                    node,
                    owner,
                    flock: false,
                    lock,
                };
                let found = store.state().conflict(want).map(|h| h.lock);
                request.reply(&reply::lock(found.unwrap_or(Lock {
                    kind: UNLOCK,
                    ..lock
                })));
            }
            Call::Flush { owner, .. } => {
                store.unlock(whole(mount, node, owner, false));
                request.reply(&[]);
            }
            Call::Release { flock, .. } => {
                if let Some(owner) = flock {
                    store.unlock(whole(mount, node, owner, true));
                }
                request.reply(&[]);
            }
            Call::Fsync { .. } => request.reply(&[]),
            Call::Setxattr { value, .. } => {
                store.control(node, value);
                request.reply(&[]);
            }
            Call::Getxattr { name, size } => {
                let name = name.to_vec();
                store.extended(node, &name, size, request);
            }
            Call::Statfs => request.reply(&reply::statfs(Space {
                blocks: [1 << 20; 3],
                files: [1 << 20; 2],
                block: 4096,
            })),
            Call::Interrupt { unique } => {
                store.interrupt(unique);
                request.done();
            }
            Call::Forget { .. } | Call::BatchForget { .. } => request.done(),
            _ => request.fail(Errno::NOSYS),
        }
        if mount == 0 {
            // "At the first request that sees the new generation": from another
            // thread, so that no answer waits for it.
            let store = std::sync::Arc::clone(store);
            if store.state().restored {
                std::thread::spawn(move || store.observe_generation());
            }
        }
    }
}

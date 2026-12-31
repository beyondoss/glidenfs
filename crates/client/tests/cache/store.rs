//! The file system behind both mounts, answering with the client's choices
//! from `glidenfs_client::cache`.
//!
//! A test steers it through mount `b` with extended attributes: `user.ctl`
//! sets what mount `a` holds of a file, `user.server` reads the true bytes.
use super::model::{Held, Node, State};
use glidenfs_client::{
    cache,
    fuse::{
        Call, Changes, LockKind, Notifier, Request,
        reply::{self, Dirents},
    },
    privileges::SetId,
};
mod served;

use rustix::io::Errno;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

pub struct Store {
    state: Mutex<State>,
    notify: [Notifier; 2],
}

#[derive(Clone)]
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

    /// [`cache::dropped`], as the client has it done.
    fn dropped(&self, mount: usize, node: u64, (from, len): (u64, u64)) {
        if let Err(e) = self.notify[mount].range(node, from, len) {
            eprintln!("inval inode {node} from {from}: {e}");
        }
    }

    fn forget(&self, mount: usize, node: u64) {
        if let Err(e) = self.notify[mount].inode(node) {
            eprintln!("inval inode {node}: {e}");
        }
    }

    /// After an unannounced restore: forget every file of mount `a`.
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
            b"direct" => {
                self.state().direct.insert(node);
            }
            b"lag" => {
                self.state().lagging.insert(node);
            }
            b"slow" => {
                self.state().slow.insert(node);
            }
            _ => eprintln!("unknown control {value:?}"),
        }
    }

    /// Before a program is told it has a lock: forget the file, and if it has
    /// grown, tell the kernel where it ends now (not for a file `a` owns, where
    /// nobody else can have grown it).
    fn granted(&self, mount: usize, node: u64) {
        let told = self.state().told[mount].get(&node).map(|t| t.size);
        self.forget(mount, node);
        let (at, byte) = {
            let mut state = self.state();
            if mount == 0 && state.owned.contains(&node) {
                return;
            }
            let Some(n) = state.nodes.get(&node) else {
                return;
            };
            let size = n.data.len() as u64;
            let Some(at) = told.and_then(|told| cache::grown(told, size)) else {
                return;
            };
            let byte = n.data.last().copied().unwrap_or(0);
            if let Some(told) = state.told[mount].get_mut(&node) {
                told.size = size;
            }
            (at, byte)
        };
        if let Err(e) = self.notify[mount].store(node, at, &[byte]) {
            eprintln!("store into {node}: {e}");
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
                let (held, waiting) = state.waiting.remove(at);
                // Gone: its program was interrupted.
                let Some(request) = waiting.resume() else {
                    continue;
                };
                state.take(held);
                (held, request)
            };
            self.granted(held.mount, held.node);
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
        if want.lock.kind == LockKind::Unlock {
            self.unlock(want);
            return request.reply(&[]);
        }
        {
            let mut state = self.state();
            if state.conflict(want).is_some() {
                if wait {
                    if let Some(waiting) = request.wait() {
                        state.waiting.push((want, waiting));
                    }
                } else {
                    drop(state);
                    request.fail(Errno::AGAIN);
                }
                return;
            }
            state.take(want);
        }
        // What the program reads under the lock comes from the server.
        self.granted(want.mount, want.node);
        request.reply(&[]);
    }

    fn set_attributes(&self, mount: usize, node: u64, changes: Changes, request: Request) {
        let mut state = self.state();
        let Some(n) = state.nodes.get_mut(&node) else {
            return request.fail(Errno::NOENT);
        };
        if let Some(size) = changes.set.size {
            n.data.resize(usize::try_from(size).unwrap_or(0), 0);
        }
        if let Some(mode) = changes.set.mode {
            n.mode = mode & 0o7777;
        }
        let owner = changes.set.uid.is_some() || changes.set.gid.is_some();
        if owner || changes.set.size.is_some() {
            // Judged by the group the file has before the change.
            let caller = request.header();
            let member = caller.gid == n.gid || (owner && caller.uid == 0);
            let set_id = match changes.kill {
                true => SetId::Clear { member },
                false => SetId::Keep,
            };
            n.uid = changes.set.uid.unwrap_or(n.uid);
            n.gid = changes.set.gid.unwrap_or(n.gid);
            state.changed_privileges(node, set_id);
        }
        state.touch(node);
        let valid = state.valid(mount, node);
        match state.attr(mount, node) {
            Some(attr) => request.reply(&reply::attributes(valid, &attr)),
            None => request.fail(Errno::NOENT),
        }
    }

    fn read(self: &Arc<Self>, mount: usize, node: u64, offset: u64, size: u32, request: Request) {
        if mount == 0 && self.state().slow.remove(&node) {
            // It waits, holding its pages locked in the kernel.
            let Some(waiting) = request.wait() else {
                return;
            };
            let store = Arc::clone(self);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                if let Some(request) = waiting.resume() {
                    store.read(mount, node, offset, size, request);
                }
            });
            return;
        }
        if mount == 0 && self.state().lagging.contains(&node) {
            // Its pages stay locked in the kernel meanwhile.
            std::thread::sleep(Duration::from_millis(1));
        }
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
                b"user.asked" => Some(format!("{:?}", state.asked).into_bytes()),
                b"security.capability" => state.nodes.get(&node).and_then(|n| n.capability.clone()),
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
        let mut listing = Dirents::new(size);
        {
            let state = self.state();
            let names = state.nodes.get(&node).and_then(|n| n.names.as_ref());
            let skip = usize::try_from(offset).unwrap_or(usize::MAX);
            for (at, (name, child)) in names.into_iter().flatten().enumerate().skip(skip) {
                if !listing.push(*child, at as u64 + 1, 0, name) {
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

//! Each request of a mount, to the store.
use super::{
    super::model::{Held, whole},
    Served,
};
use glidenfs_client::{
    cache,
    fuse::{
        Call, Filesystem, Lock, LockKind, Request, fopen,
        reply::{self, Space},
    },
    privileges::SetId,
};
use rustix::io::Errno;

impl Filesystem for Served {
    fn handle(&self, request: Request) {
        let (store, mount, node) = (&self.store, self.mount, request.header().nodeid);
        let Some(call) = request.call() else {
            return request.fail(Errno::NOSYS);
        };
        if mount == 0 {
            let opcode = request.header().opcode;
            *store.state().asked.entry(opcode).or_default() += 1;
        }
        if let Call::Write {
            offset,
            data,
            direct,
            ..
        } = call
            && let Some(range) = cache::dropped(offset, data.len(), direct)
            && store
                .state()
                .flushed
                .insert((mount, request.header().unique))
        {
            // As the client has it done, from another thread.
            let Some(waiting) = request.wait() else {
                return;
            };
            let (store, served) = (std::sync::Arc::clone(store), self.clone());
            std::thread::spawn(move || {
                store.dropped(mount, node, range);
                if let Some(request) = waiting.resume() {
                    served.handle(request);
                }
            });
            return;
        }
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
            Call::Create { name, mode, flags } => {
                let mut state = store.state();
                let made = state
                    .child(node, name)
                    .or_else(|| state.make(node, name, mode, false));
                match made.and_then(|c| state.entry(mount, c)) {
                    Some(entry) => {
                        let mut out = entry.to_vec();
                        out.extend_from_slice(&reply::opened(1, cache::open_flags(flags)));
                        request.reply(&out);
                    }
                    None => request.fail(Errno::IO),
                }
            }
            Call::Open {
                directory,
                flags: opened,
            } => {
                let direct = store.state().direct.contains(&node);
                let flags = match (directory, direct) {
                    (true, _) => 0,
                    (false, true) => fopen::DIRECT_IO,
                    (false, false) => cache::open_flags(opened),
                };
                request.reply(&reply::opened(1, flags));
            }
            Call::Read { offset, size, .. } => store.read(mount, node, offset, size, request),
            Call::Write {
                offset,
                data,
                append,
                writeback,
                kill,
                direct,
                ..
            } => {
                let mut state = store.state();
                let Some(end) = state.nodes.get(&node).map(|n| n.data.len() as u64) else {
                    return request.fail(Errno::NOENT);
                };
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
                let caller = request.header().gid;
                let member = state.nodes.get(&node).is_some_and(|n| n.gid == caller);
                let set_id = match kill {
                    true => SetId::Clear { member },
                    false => SetId::Keep,
                };
                state.changed_privileges(node, set_id);
                drop(state);
                if let Some(range) = cache::dropped(offset, data.len(), direct) {
                    store.dropped(mount, node, range);
                }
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
                    kind: LockKind::Unlock,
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
            Call::Setxattr { name, value, .. } => {
                if name == b"security.capability" {
                    if let Some(n) = store.state().nodes.get_mut(&node) {
                        n.capability = Some(value.to_vec());
                    }
                } else {
                    store.control(node, value);
                }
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

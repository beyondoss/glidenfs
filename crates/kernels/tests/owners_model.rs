//! Root and two users share one export through two worker threads and one
//! descriptor per access, while chmod and chown run between their steps
//! (design: real file owners, section 4.7). The identity each thread takes and
//! the yes each I/O uses come from the production kernels
//! ([`switch`], [`Approvals`]). Assumed: Linux's permission rules as
//! [`kernel_allows`] writes them, and that State orders a mode or owner change
//! against an I/O (an exclusive claim against a shared one), so the file holds
//! still from an I/O's first step to its last. Not modelled: State itself,
//! COMMIT, replay, restart and reclaim.
#![allow(clippy::indexing_slicing, reason = "the model's own fixed tables")]
use glidenfs_kernels::identity::Credentials;
use glidenfs_kernels::io_check::{Access, Approval, Approvals, Check, File};
use glidenfs_kernels::switch::{PLAN, Record, STEPS, Step};
use stateright::{Checker, Model, Property};

const WORKERS: usize = 2;
/// Root, the owner, a member of the file's first group, and that member's uid
/// and gid without the group.
const USERS: usize = 4;
const OWNER: u32 = 1000;
const GROUP: u32 = 3000;
const MODES: [u32; 3] = [0o600, 0o640, 0o660];
const GROUPS: [u32; 2] = [GROUP, OWNER];

fn user(n: usize) -> Credentials {
    let (uid, gid, groups) = match n {
        0 => (0, 0, vec![]),
        1 => (OWNER, OWNER, vec![]),
        2 => (2000, 2000, vec![GROUP]),
        _ => (2000, 2000, vec![]),
    };
    Credentials { uid, gid, groups }
}

/// Linux's read and write check, without ACLs.
fn kernel_allows(who: &Credentials, access: Access, file: File) -> bool {
    let shift = if who.uid == file.uid {
        6
    } else if who.gid == file.gid || who.groups.contains(&file.gid) {
        3
    } else {
        0
    };
    let wanted = match access {
        Access::Read => 0o4,
        Access::Write => 0o2,
        Access::Both => 0o6,
    };
    who.uid == 0 || (file.mode >> shift) & wanted == wanted
}

/// What one thread of the kernel holds.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Thread {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Worker {
    record: Record,
    thread: Thread,
    /// The I/O in hand: its user, its access and what it may do next.
    job: Option<(usize, Access, Stage)>,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Stage {
    /// State accepted the stateid.
    Accepted,
    /// The check said to ask the kernel.
    Ask,
    /// Allowed: move the bytes.
    Move,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct World {
    uid: u32,
    gid: u32,
    mode: u32,
    /// Which user's OPEN succeeded for which access (read, write).
    opens: [[bool; 2]; USERS],
    /// Approvals of the read and of the write descriptor, as the list is kept.
    approved: [Vec<(usize, File)>; 2],
    workers: [Worker; WORKERS],
    /// Bytes moved without a right to them, or a call under another identity.
    broken: bool,
}

impl World {
    fn file(&self) -> File {
        File {
            uid: self.uid,
            gid: self.gid,
            mode: self.mode,
        }
    }

    /// The production list, rebuilt from what the model hashes.
    fn approvals(&self, fd: usize) -> Approvals {
        let mut held = Approvals::new();
        for &(n, file) in &self.approved[fd] {
            held.remember(Approval {
                who: user(n),
                access: access(fd),
                file,
            });
        }
        held
    }

    /// Make worker `w` user `n` as production does: the record says whether
    /// to switch, and the plan's steps run in order.
    fn enter(&mut self, w: usize, n: usize) {
        let wanted = user(n);
        let worker = &mut self.workers[w];
        if let Some(switch) = worker.record.enter(&wanted) {
            let target = switch.wanted().clone();
            let mut done = 0;
            for step in PLAN {
                let thread = &mut worker.thread;
                let privileged = thread.uid == 0;
                match step {
                    Step::Root => thread.uid = 0,
                    Step::Groups if privileged => thread.groups.clone_from(&target.groups),
                    Step::Gid if privileged => thread.gid = target.gid,
                    Step::Uid if privileged => thread.uid = target.uid,
                    Step::Groups | Step::Gid | Step::Uid => break,
                }
                done += 1;
            }
            worker.record.finish(switch, done);
            self.broken |= done != STEPS;
        }
        let thread = &self.workers[w].thread;
        self.broken |=
            (thread.uid, thread.gid, &thread.groups) != (wanted.uid, wanted.gid, &wanted.groups);
    }
}

fn access(fd: usize) -> Access {
    if fd == 0 { Access::Read } else { Access::Write }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Chmod(u32),
    Chgrp(u32),
    Open(usize, usize, usize),
    Io(usize, usize, usize),
    Step(usize),
}

struct Owners;

impl Model for Owners {
    type State = World;
    type Action = Action;

    fn init_states(&self) -> Vec<World> {
        let worker = Worker {
            record: Record::new(),
            // Whatever its creator was: here, the file's owner.
            thread: Thread {
                uid: 0,
                gid: 0,
                groups: vec![],
            },
            job: None,
        };
        vec![World {
            uid: OWNER,
            gid: GROUP,
            mode: 0o640,
            opens: [[false; 2]; USERS],
            approved: [Vec::new(), Vec::new()],
            workers: [worker.clone(), worker],
            broken: false,
        }]
    }

    fn actions(&self, world: &World, actions: &mut Vec<Action>) {
        // State: no change of attributes while an I/O holds the file.
        if world.workers.iter().all(|w| w.job.is_none()) {
            actions.extend(MODES.map(Action::Chmod));
            actions.extend(GROUPS.map(Action::Chgrp));
        }
        for (w, worker) in world.workers.iter().enumerate() {
            if worker.job.is_some() {
                actions.push(Action::Step(w));
                continue;
            }
            for n in 0..USERS {
                for fd in 0..2 {
                    actions.push(Action::Open(w, n, fd));
                    // One mount: any of its users may present a stateid.
                    if world.opens.iter().any(|held| held[fd]) {
                        actions.push(Action::Io(w, n, fd));
                    }
                }
            }
        }
    }

    fn next_state(&self, world: &World, action: Action) -> Option<World> {
        let mut next = world.clone();
        match action {
            Action::Chmod(mode) => next.mode = mode,
            Action::Chgrp(gid) => next.gid = gid,
            Action::Open(w, n, fd) => {
                next.enter(w, n);
                let file = next.file();
                if kernel_allows(&user(n), access(fd), file) {
                    next.opens[n][fd] = true;
                    remember(&mut next.approved[fd], n, file);
                }
            }
            Action::Io(w, n, fd) => next.workers[w].job = Some((n, access(fd), Stage::Accepted)),
            Action::Step(w) => {
                let (n, wanted, stage) = next.workers[w].job?;
                let fd = usize::from(wanted == Access::Write);
                let file = next.file();
                let then = match stage {
                    Stage::Accepted => {
                        Some(match next.approvals(fd).check(&user(n), wanted, file) {
                            Check::Allow => Stage::Move,
                            Check::Ask => Stage::Ask,
                        })
                    }
                    Stage::Ask => {
                        next.enter(w, n);
                        kernel_allows(&user(n), wanted, file).then(|| {
                            remember(&mut next.approved[fd], n, file);
                            Stage::Move
                        })
                    }
                    Stage::Move => {
                        // The owner's allowance, or the kernel's yes for
                        // these attributes.
                        next.broken |=
                            user(n).uid != file.uid && !kernel_allows(&user(n), wanted, file);
                        None
                    }
                };
                next.workers[w].job = then.map(|stage| (n, wanted, stage));
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "only a permitted user moves bytes, as itself",
                |_, w: &World| !w.broken,
            ),
            Property::sometimes("an approval is used", |_, w: &World| {
                w.workers
                    .iter()
                    .any(|x| matches!(x.job, Some((2, _, Stage::Move))))
            }),
        ]
    }
}

/// The model's copy of the list, as [`Approvals::remember`] keeps it: its
/// proof says nothing else is added, and one entry per user and file is
/// enough for the states here.
fn remember(held: &mut Vec<(usize, File)>, n: usize, file: File) {
    held.retain(|&(m, _)| m != n);
    held.push((n, file));
    // No answer depends on the order; one order keeps the states apart only
    // where they differ.
    held.sort_by_key(|&(m, _)| m);
}

/// Design 4.7: red under `mut_approval_ignores_mode`,
/// `mut_approval_ignores_groups` and `mut_switch_uid_first`.
#[test]
fn two_users_and_root() {
    Owners
        .checker()
        .threads(8)
        .target_max_depth(8)
        .spawn_bfs()
        .join()
        .assert_properties();
}

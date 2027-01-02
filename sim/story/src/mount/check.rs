//! * `answered`: every call is answered.
//! * `disk`: the calls can be put in an order, each somewhere between its question and its answer, in which one local disk gives every one of
//!   the answers but those a server or client that dies excuses, below (linearizability, Herlihy and Wing 1990; the search is Wing and Gong's, remembering where it has been as Lowe's does).
//! * `server-disk`: in such an order, the disk at the end holds what the server's volume holds.

use super::disk::{Around, Disk, Wait, libc_errno::EDEADLK, libc_errno::EINTR, libc_errno::ESTALE};
use super::{By, Entry, Event, MACHINES, NAMES, Op, Outcome, PROGRAMS};
use crate::check::{Violation, broke};
use std::collections::HashSet;

/// The longest a killed server's connections take to break at the client (simos, `hooks_net::delay`): what is asked sooner may go out on one,
/// and nobody can tell it whether it ran.
const TOLD_US: u64 = 20_005;

/// The deaths of its client after which a call is answered EIO.
const GIVEN_UP: usize = 3;

/// Programs, and one that looks at the end from each machine.
const CALLERS: usize = 8;

struct Call {
    program: u8,
    id: u64,
    op: Op,
    /// None: who asked died with its machine.
    outcome: Option<Outcome>,
    /// The machine, a new one at every boot: its numbers for files begin again.
    machine: u8,
    asked: usize,
    answered: usize,
    /// The server was killed by the time it was answered; and the client had it down, or did not know it had been, for some of the time the call was out.
    after_kill: bool,
    in_kill: bool,
    /// Its machine went on as a copy while it was out.
    in_copy: bool,
    /// The client on its machine was killed while it was out.
    in_client_kill: bool,
    /// Asked while its machine had not been answered by a server started since the last one ended: the client could not know that it had.
    untold: bool,
    /// So often that the client takes it for what kills it, and makes it no more.
    given_up: bool,
    /// The names a call out at the same time may make or remove: whether a listing has them is not said (POSIX, `readdir`), and one of a
    /// rename may have both, on a local disk too.
    unsure: u8,
    /// Its program was sent a signal while it was out.
    signalled: bool,
    around: Around,
    /// A lock out over a snapshot its machine went on from as a copy.
    over_copy: bool,
}

const EIO: i32 = 5;

impl Call {
    /// [`Op::Copied`], at `at`.
    fn lost_locks(program: u8, machine: u8, at: usize) -> Self {
        let (outcome, op) = (Some(Outcome::Ok), Op::Copied);
        let quiet = (false, false, false, false, false, false, 0);
        let (after_kill, in_kill, in_copy, in_client_kill, untold, given_up, unsure) = quiet;
        let (signalled, around) = (false, Around::default());
        Self {
            program,
            id: 0,
            op,
            outcome,
            machine,
            asked: at,
            answered: usize::MAX,
            after_kill,
            in_kill,
            in_copy,
            in_client_kill,
            untold,
            given_up,
            unsure,
            signalled,
            around,
            over_copy: false,
        }
    }

    /// The orders of this call that explain its answer: the disk after each.
    fn after(&self, disk: &Disk) -> Vec<Disk> {
        let mut after = self.explained(disk);
        // The copy's session may have been asked before the client lost what it held, or after: a lock granted before is lost with the rest.
        if self.over_copy && self.outcome == Some(Outcome::Ok) {
            let lost = Call::lost_locks(self.program, self.machine, self.asked);
            let gone: Vec<Disk> = after.iter().flat_map(|disk| lost.explained(disk)).collect();
            after.extend(gone);
        }
        after
    }

    fn explained(&self, disk: &Disk) -> Vec<Disk> {
        let with = |done: &dyn Fn(&mut Disk) -> bool| {
            let mut after = disk.clone();
            done(&mut after).then_some(after)
        };
        let either = || [with(&|_| true), with(&|d| d.done(self.machine, self.program, self.id, self.op))].into_iter().flatten().collect();
        let Some(outcome) = self.outcome else { return either() };
        // A signal ends a call that did nothing.
        if self.signalled && outcome == Outcome::Errno(EINTR) {
            return vec![disk.clone()];
        }
        let failed = outcome == Outcome::Errno(EIO);
        // What may not be done twice, and was out as who had it died, may have been done or not. ARCHITECTURE.md, "Client NFS": "A call that
        // changes something and must not run twice, out when the server died or sent before the client could know that it had, may answer EIO
        // and have been done or not." A server stopped as planned has ended too, and keeps no session to answer the call again from. What it
        // saved is held to all the rest: `after_kill` is not set by it, so an open outlives it whether or not its file has a name.
        let repeats = matches!(
            self.op,
            Op::Lookup { .. }
                | Op::Read { .. }
                | Op::Write { .. }
                | Op::Fsync { .. }
                | Op::Size { .. }
                | Op::List { .. }
                | Op::TestLock { .. }
                | Op::FsyncFolder { .. }
                | Op::Readlink { .. }
                | Op::Statfs
                | Op::Refused { way: None, .. }
                | Op::Outsider { .. }
                | Op::OutsiderList { .. }
                | Op::ByHandle { .. }
        );
        let append = matches!(self.op, Op::Write { open, .. } if disk.appends(open));
        // A copy's calls out over the snapshot, likewise. ARCHITECTURE.md: "A call out when the snapshot was taken is never sent on the
        // original's session again [...]: one that may be made twice is made anew on the copy's session, and any other fails to its caller".
        if failed && self.in_copy && !repeats {
            return either();
        }
        // And a call out as its client died, sent on a session of a server that had ended: the successor cannot know whether it ran.
        let stranded = self.in_client_kill && (append || !repeats && self.untold);
        if failed && (self.in_kill && (!repeats || append) || stranded || self.given_up) {
            return either();
        }
        // A file that had no name does not survive the server, but through a clean stop. Closing it lets go of nothing.
        let failed = failed || outcome == Outcome::Errno(ESTALE) && matches!(self.op, Op::Size { .. });
        if failed && self.after_kill && self.op.open().is_some_and(|open| disk.unnamed(open)) {
            let lets_go = matches!(self.op, Op::Close { .. } | Op::Flush { .. });
            return with(&|d| !lets_go || d.done(self.machine, self.program, self.id, self.op)).into_iter().collect();
        }
        // ARCHITECTURE.md, on a copy: "costs the locks and not the other opens [...] An open with a locked range is marked lost and counted:
        // another may have been given the range." A call out over the snapshot may already find its open marked.
        if failed && self.op.open().is_some_and(|open| disk.lost(self.program, open) || self.in_copy && disk.locked(self.program, open)) {
            let lets_go = matches!(self.op, Op::Close { .. } | Op::Flush { .. });
            return with(&|d| !lets_go || d.done(self.machine, self.program, self.id, self.op)).into_iter().collect();
        }
        // The same section, of an open a copy had not used yet: "A file that is gone or may no longer be opened is lost then. This is what
        // Linux does after an expired lease." Only another machine's removal: the copy's own mount opens it again first.
        if (failed || outcome == Outcome::Errno(ESTALE)) && self.op.open().is_some_and(|open| disk.taken(self.program, open)) {
            let lets_go = matches!(self.op, Op::Close { .. } | Op::Flush { .. });
            return with(&|d| !lets_go || d.done(self.machine, self.program, self.id, self.op)).into_iter().collect();
        }
        if let (Op::List { folder }, Outcome::Names(seen)) = (self.op, outcome) {
            return with(&|d| (d.list(folder) ^ seen) & !self.unsure == 0).into_iter().collect();
        }
        with(&|d| d.answers(self.machine, self.program, self.id, self.op, outcome, &self.around)).into_iter().collect()
    }
}

fn kind(op: Op) -> String {
    format!("{op:?}").split([' ', '{']).next().unwrap_or_default().to_lowercase()
}

pub fn judge(history: &[Event]) -> Result<(), Violation> {
    let mut calls: [Vec<Call>; CALLERS] = Default::default();
    let mut waiting: [Option<(u64, Op, usize, bool, bool)>; CALLERS] = [None; CALLERS];
    let mut kills = Vec::new();
    let mut stops = Vec::new();
    let mut copies = Vec::new();
    // A program with a call out when its machine was copied loses its locks once that call is over.
    let mut copied = [false; CALLERS];
    let mut client_kills: Vec<(u8, usize)> = Vec::new();
    let mut signalled = [false; CALLERS];
    let mut volume: Option<&[Entry]> = None;
    let mut boots = [0_u8; MACHINES as usize];
    // Calls that end when their machine, up again, has first been answered: the server then has nothing left of what it was before.
    let mut ending: [Vec<(u8, usize)>; MACHINES as usize] = Default::default();
    // Until when a call may be asked of the server that is gone.
    let mut gone = 0;
    // When the last server ended, and which machines have not been answered by one since.
    let mut ended = 0;
    let mut untold = [false; MACHINES as usize];
    for (at, event) in history.iter().enumerate() {
        match *event {
            Event::Asked { program, id, op, at_us } => {
                waiting[usize::from(program)] = Some((id, op, at, at_us < gone, untold[usize::from(program % MACHINES)]));
                signalled[usize::from(program)] = false;
            }
            Event::Signalled { program, .. } => signalled[usize::from(program)] = true,
            Event::OnDisk { ref entries } => volume = Some(entries),
            Event::Answered { program, id, outcome, by, .. } => {
                let Some((asked_id, op, asked, down, unheard)) = waiting[usize::from(program)].take() else { continue };
                assert_eq!(asked_id, id, "a program has one call out");
                let deaths = client_kills.iter().filter(|(machine, k)| *machine == program % MACHINES && *k > asked).count();
                for (program, n) in ending[usize::from(program % MACHINES)].drain(..) {
                    calls[usize::from(program)][n].answered = at;
                }
                // A lock out over the snapshot is made anew on the copy's session (ARCHITECTURE.md: "one that may be made twice is made anew"): it is
                // the copy's, and the ones lost are those held before it.
                let over_copy = copied[usize::from(program)] && matches!(op, Op::Lock { .. });
                if over_copy && std::mem::take(&mut copied[usize::from(program)]) {
                    let machine = program % MACHINES + MACHINES * boots[usize::from(program % MACHINES)];
                    calls[usize::from(program)].push(Call::lost_locks(program, machine, asked));
                }
                calls[usize::from(program)].push(Call {
                    program,
                    id,
                    op,
                    outcome: Some(outcome),
                    machine: program % MACHINES + MACHINES * boots[usize::from(program % MACHINES)],
                    asked,
                    answered: at,
                    after_kill: !kills.is_empty(),
                    in_kill: down || kills.iter().chain(&stops).any(|k| *k > asked),
                    in_copy: copies.iter().any(|&(machine, k)| machine == program % MACHINES && k > asked),
                    unsure: 0,
                    in_client_kill: deaths > 0,
                    untold: unheard,
                    given_up: deaths >= GIVEN_UP,
                    signalled: signalled[usize::from(program)],
                    // Its own machine's, or the machine of whoever took the lock: a program of either.
                    around: Around { waiting: Vec::new(), restarted: !client_kills.is_empty() },
                    over_copy,
                });
                // A change the server was asked for, answered: the client has a session of the server that is there.
                if by == By::Server && outcome != Outcome::Errno(EIO) && asked > ended {
                    untold[usize::from(program % MACHINES)] = false;
                }
                if std::mem::take(&mut copied[usize::from(program)]) {
                    let machine = program % MACHINES + MACHINES * boots[usize::from(program % MACHINES)];
                    calls[usize::from(program)].push(Call::lost_locks(program, machine, at));
                }
            }
            Event::Copied { machine, .. } => {
                copies.push((machine, at));
                for program in (0..PROGRAMS).filter(|p| p % MACHINES == machine) {
                    if waiting[usize::from(program)].is_some() {
                        copied[usize::from(program)] = true;
                    } else {
                        let machine = machine + MACHINES * boots[usize::from(machine)];
                        calls[usize::from(program)].push(Call::lost_locks(program, machine, at));
                    }
                }
            }
            Event::WentDown { machine, .. } => {
                let n = usize::from(machine);
                for program in (0..PROGRAMS).filter(|p| p % MACHINES == machine) {
                    let theirs = &mut calls[usize::from(program)];
                    let was = waiting[usize::from(program)].take().map(|(id, op, asked, ..)| (id, op, asked, None));
                    for (id, op, asked, outcome) in was.into_iter().chain([(0, Op::Gone, at, Some(Outcome::Ok))]) {
                        ending[n].push((program, theirs.len()));
                        theirs.push(Call {
                            program,
                            id,
                            op,
                            outcome,
                            machine: machine + MACHINES * boots[n],
                            asked,
                            answered: usize::MAX,
                            after_kill: false,
                            in_kill: false,
                            in_client_kill: false,
                            in_copy: false,
                            untold: false,
                            given_up: false,
                            unsure: 0,
                            signalled: false,
                            around: Around::default(),
                            over_copy: false,
                        });
                    }
                }
                boots[n] += 1;
            }
            // A planned stop counts for the calls out over it alone.
            Event::ServerStopped { .. } => {
                stops.push(at);
                (ended, untold) = (at, [true; MACHINES as usize]);
                gone = u64::MAX;
            }
            Event::ServerResumed { at_us } => gone = at_us + TOLD_US,
            Event::ServerKilled { .. } => {
                kills.push(at);
                (ended, untold) = (at, [true; MACHINES as usize]);
                gone = u64::MAX;
            }
            Event::ServerStarted { at_us } => gone = at_us + TOLD_US,
            Event::ClientKilled { machine, .. } => client_kills.push((machine, at)),
            Event::Unanswered { program, id, at_us } => {
                let op = waiting[usize::from(program)].map(|w| w.1);
                return Err(broke(
                    "answered",
                    &op.map(kind).unwrap_or_default(),
                    format!("call {id} of program {program}, {op:?}, had no answer at {at_us} us"),
                ));
            }
            _ => {}
        }
    }
    if !matches!(history.last(), Some(Event::Over { .. })) {
        return Err(broke("answered", "cut-short", "the story did not run to its end".into()));
    }
    unsure(&mut calls);
    waits(&mut calls);
    order(&calls, volume)
}

/// Each call refused for a circle of waits gets the waits that were out meanwhile.
fn waits(calls: &mut [Vec<Call>; CALLERS]) {
    let out: Vec<_> = calls
        .iter()
        .flatten()
        .filter_map(|c| match c.op {
            Op::Lock { open, from, to, exclusive, wait: true, by } => {
                Some((c.asked, c.answered, Wait { program: c.program, open, from, to, exclusive, by }))
            }
            _ => None,
        })
        .collect();
    for call in calls.iter_mut().flatten().filter(|c| c.outcome == Some(Outcome::Errno(EDEADLK))) {
        call.around.waiting =
            out.iter().filter(|(asked, answered, w)| w.program != call.program && *asked < call.answered && *answered > call.asked).map(|w| w.2).collect();
    }
}

fn unsure(calls: &mut [Vec<Call>; CALLERS]) {
    let names = |op| match op {
        Op::Create { name, .. } | Op::Unlink { name } | Op::Link { name, .. } | Op::Symlink { name } | Op::Mknod { name, .. } => {
            [Some(name), None]
        }
        Op::Rename { name, to } => [Some(name), Some(to)],
        _ => [None; 2],
    };
    let changes: Vec<_> = calls.iter().flatten().flat_map(|c| names(c.op).into_iter().flatten().map(|name| (name, c.asked, c.answered))).collect();
    for call in calls.iter_mut().flatten() {
        let Op::List { folder } = call.op else { continue };
        for (name, asked, answered) in &changes {
            if name / NAMES == folder && *asked < call.answered && *answered > call.asked {
                call.unsure |= 1 << (name % NAMES);
            }
        }
    }
}

/// Search for the order, depth first.
fn order(calls: &[Vec<Call>; CALLERS], volume: Option<&[Entry]>) -> Result<(), Violation> {
    type Place = [u16; CALLERS];
    let all: usize = calls.iter().map(Vec::len).sum();
    let mut been: HashSet<(Place, Disk)> = HashSet::new();
    let mut stack = vec![([0; CALLERS], Disk::default(), 0_usize)];
    // The furthest any order got, and what each program would do next there.
    let mut best = (0, [0; CALLERS], Disk::default());
    // How the disk of an order that explains every answer differs from the server's.
    let mut differs = None;
    while let Some((place, disk, done)) = stack.pop() {
        if done == all {
            match volume.and_then(|volume| disk.differs(volume)) {
                None => return Ok(()),
                Some(how) => differs = differs.or(Some(how)),
            }
        }
        if done > best.0 {
            best = (done, place, disk.clone());
        }
        let next = |p: usize| calls[p].get(usize::from(place[p]));
        // A call may go next only if no other was answered before it was asked.
        let first = (0..CALLERS).filter_map(|p| next(p).map(|c| c.answered)).min().unwrap_or(usize::MAX);
        for p in 0..CALLERS {
            let Some(call) = next(p).filter(|c| c.asked < first) else { continue };
            for after in call.after(&disk) {
                let mut there = place;
                there[p] += 1;
                if been.insert((there, after.clone())) {
                    stack.push((there, after, done + 1));
                }
            }
        }
        if been.len() > 2_000_000 {
            return Err(broke("checker", "too-many-orders", format!("gave up after {} of {all} calls", best.0)));
        }
    }
    if let Some(how) = differs {
        return Err(broke("server-disk", "volume", how));
    }
    // The call answered first of those that fit nowhere is the one to look at.
    let stuck = (0..CALLERS).filter_map(|p| calls[p].get(usize::from(best.1[p]))).min_by_key(|c| c.answered);
    let stuck = stuck.expect("not all are done");
    let how = match stuck.outcome {
        Some(Outcome::Errno(e)) => format!("{}-errno-{e}", kind(stuck.op)),
        _ => kind(stuck.op),
    };
    Err(broke(
        "disk",
        &how,
        format!(
            "no local disk answers so: program {}'s call {} {:?} = {:?}, after {} of {all} calls{}",
            stuck.program,
            stuck.id,
            stuck.op,
            stuck.outcome,
            best.0,
            best.2.knows(stuck.machine, stuck.op)
        ),
    ))
}

//! The server around the state: it runs each COMPOUND through `admit`,
//! `operation`, `finished` and `complete`, as production does, and keeps what
//! is the request's own: the operations, the results, and the current
//! filehandle and stateid.

use super::disk::{Disk, ROOT};
use super::owners;
use super::wire::{Answer, Call, Header, M, Op, Reply, Res};
use crate::op::{Locker, StateId};
use crate::plan::Entry;
use crate::reply::{Change, Status};
use crate::session::{Admission, Arrival, Sequence};
use crate::types::{Channel, ClientId, Conn, Handle, Key, RequestId, SessionId};
use crate::{Outcome, Plan, State, Ticket, Turn};
use std::collections::BTreeMap;
use std::{vec, vec::Vec};

/// One admitted request the server is running.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Cont {
    pub handle: Handle,
    pub conn: Conn,
    pub serial: u32,
    /// The user of a scenario with real owners.
    pub user: Option<u8>,
    fresh: u64,
    pub ops: Vec<Op>,
    pub results: Vec<Res>,
    current: Option<u8>,
    current_state: Option<StateId>,
    /// What a LOOKUP opened, with the directory's token, before `found`.
    pub looked: Option<(u64, Entry<M>)>,
    /// An object opened by its handle, with the stamp taken before, waiting
    /// for `admit_reopened`.
    pub opened: Option<(u64, Entry<M>)>,
    /// Times this LOOKUP looked, or this handle was opened again.
    looks: u8,
    /// What a GETATTR was given to report, before it reads.
    pub reading: Option<(u64, bool)>,
    /// An operation is with State: running or parked.
    out: bool,
    /// The judge has seen its reply.
    pub judged: bool,
}

impl Cont {
    /// The operation running.
    pub fn at(&self) -> usize {
        self.results.len()
    }

    pub fn over(&self) -> bool {
        self.at() >= self.ops.len() || self.results.last().is_some_and(Res::failed)
    }

    /// Ready for its next call into State.
    pub fn ready(&self) -> bool {
        !self.out
    }

    /// Nothing of it has run, or what did is to run again.
    pub fn untouched(&self) -> bool {
        !self.out && self.results.is_empty()
    }

    /// The COMPOUND from its first operation, on the same slot: what
    /// `Admitted::run` does with a request its reader gave back.
    fn run_again(&mut self) {
        self.results.clear();
        self.current = None;
        self.current_state = None;
        self.looked = None;
        self.opened = None;
        self.looks = 0;
        self.reading = None;
        self.out = false;
    }

    fn done(&mut self, res: Res) {
        match res {
            Res::Opened { file, stateid, .. } => {
                self.current = Some(file);
                self.current_state = Some(stateid);
            }
            Res::Stateid(stateid) => {
                self.current_state = (stateid != StateId::INVALID).then_some(stateid);
            }
            // CREATE's object is the current filehandle; REMOVE and LINK
            // keep theirs.
            Res::Changed { object, .. }
                if matches!(self.ops.get(self.at()), Some(Op::Create { .. })) =>
            {
                self.set_current(object);
            }
            _ => {}
        }
        self.results.push(res);
        self.out = false;
    }

    /// A new current filehandle has no current stateid (§16.2.3.1.2).
    fn set_current(&mut self, file: u8) {
        if self.current != Some(file) {
            self.current_state = None;
        }
        self.current = Some(file);
    }
}

pub type Conts = BTreeMap<Key, Cont>;

/// What one event led to.
#[derive(Default)]
pub struct Out {
    pub answers: Vec<Answer>,
    pub plans: Vec<Plan<M>>,
    /// The server refused a user before asking State.
    pub refused: bool,
    /// An object was admitted by its handle.
    pub reopened: bool,
    /// One was not, for a name that may have gone since it was opened.
    pub reopen_raced: bool,
    pub retired: Vec<u8>,
    /// Attributes a client was sent: object, change value, contents.
    pub read: Vec<(u8, u64, super::world::Content)>,
}

/// An input to the server.
pub enum Event {
    /// The connection's reader gives up a request it found parked.
    Withdraw(Key),
    Call(Call),
    Finished(Ticket, crate::Done<M>),
    /// Call a request that is ready into State once.
    Advance(Key),
    Timeout(Key),
    Tick,
    Closed(Conn),
}

const CHANNEL: Channel = Channel {
    request: 1 << 20,
    response: 1 << 20,
    cached: 2048,
    ops: 16,
    slots: 0,
};

/// The operation as State takes it, or the server's own answer.
fn resolve(cont: &Cont, op: Op) -> Result<crate::Op<M>, Status> {
    use crate::Op as S;
    let file = || cont.current.ok_or(Status::NoFileHandle);
    // CURRENT is the one this COMPOUND last produced.
    let meant = |id: StateId| {
        if id == StateId::CURRENT {
            cont.current_state.ok_or(Status::BadStateid)
        } else {
            Ok(id)
        }
    };
    let last = cont.at() + 1 == cont.ops.len();
    Ok(match op {
        Op::PutFh { .. } | Op::Lookup { .. } | Op::GetAttr => return Err(Status::Inval),
        Op::ExchangeId {
            owner,
            verifier,
            update,
            machine,
        } => S::ExchangeId {
            owner,
            verifier,
            update,
            machine,
            fresh: ClientId(cont.fresh),
        },
        Op::CreateSession {
            client,
            serial,
            slots,
            backchannel,
            bad_callback,
        } => S::CreateSession {
            client,
            serial,
            fore: Channel { slots, ..CHANNEL },
            back: CHANNEL,
            backchannel,
            callback: if bad_callback {
                Err(Status::NoEnt)
            } else {
                Ok(0)
            },
            fresh: SessionId(u128::from(cont.fresh)),
        },
        Op::DestroySession { session } => S::DestroySession { session, last },
        Op::BindConn {
            session,
            backchannel,
        } => S::BindConn {
            session,
            backchannel,
        },
        Op::DestroyClientId { client } => S::DestroyClientId { client },
        Op::Open {
            dir,
            name,
            owner,
            share,
            how,
            truncate,
        } => S::Open {
            dir,
            name,
            owner,
            share,
            how,
            truncate,
        },
        Op::OpenFh {
            owner,
            share,
            reclaim,
        } => S::OpenFh {
            file: file()?,
            owner,
            share,
            reclaim,
            held: false,
        },
        Op::Close { stateid } => S::Close {
            file: file()?,
            stateid: meant(stateid)?,
        },
        Op::Downgrade { stateid, share } => S::Downgrade {
            file: file()?,
            stateid: meant(stateid)?,
            share,
        },
        Op::Lock {
            locker,
            offset,
            length,
            write,
            reclaim,
        } => S::Lock {
            file: file()?,
            locker: match locker {
                Locker::New { open, owner } => Locker::New {
                    open: meant(open)?,
                    owner,
                },
                Locker::Existing(id) => Locker::Existing(meant(id)?),
            },
            offset,
            length,
            write,
            reclaim,
            held: false,
        },
        Op::LockTest {
            owner,
            offset,
            length,
            write,
        } => S::LockTest {
            file: file()?,
            owner,
            offset,
            length,
            write,
        },
        Op::Unlock {
            stateid,
            offset,
            length,
        } => S::Unlock {
            file: file()?,
            stateid: meant(stateid)?,
            offset,
            length,
        },
        Op::FreeStateid { stateid } => S::FreeStateid {
            stateid: meant(stateid)?,
        },
        Op::TestStateid { stateids } => S::TestStateid { stateids },
        Op::ReclaimComplete => S::ReclaimComplete,
        Op::Read { stateid } => S::Read {
            file: file()?,
            stateid: meant(stateid)?,
        },
        Op::Write { stateid, stable } => S::Write {
            file: file()?,
            stateid: meant(stateid)?,
            stable,
        },
        Op::SetAttr { stateid, sets } => S::SetAttr {
            object: file()?,
            stateid: meant(stateid)?,
            sets,
        },
        // A change of mode or owner is a SETATTR that sets no size.
        Op::Chmod { .. } | Op::Chown { .. } => S::SetAttr {
            object: file()?,
            stateid: StateId::ANONYMOUS,
            sets: crate::op::Sets::Attributes,
        },
        Op::Commit => S::Commit { file: file()? },
        Op::List { dir } => S::List { dir },
        Op::Create { dir, name, .. } => S::Create { dir, name },
        Op::Link { dir, name } => S::Link {
            object: file()?,
            dir,
            name,
        },
        Op::Remove { dir, name } => S::Remove { dir, name },
        Op::Rename {
            from,
            name,
            to,
            newname,
        } => S::Rename {
            from,
            name,
            to,
            newname,
        },
    })
}

fn absorb(conts: &mut Conts, outcome: Outcome<M>, out: &mut Out) {
    out.retired.extend(outcome.retired);
    out.plans.extend(outcome.plans);
    for (id, turn) in outcome.turns {
        match turn {
            Turn::Run(plan) => out.plans.push(plan),
            Turn::Done(res) => {
                if let Some(cont) = conts.values_mut().find(|c| c.handle.id() == id) {
                    cont.done(res);
                }
            }
        }
    }
}

/// One step of a GETATTR. Another request can run between the two.
fn get_attr(state: &mut State<M>, disk: &Disk, cont: &mut Cont, out: &mut Out) {
    let Some(object) = cont.current else {
        cont.results.push(Res::Failed(Status::NoFileHandle));
        return;
    };
    let Some((value, busy)) = cont.reading.take() else {
        cont.reading = Some(state.report_change(object));
        return;
    };
    // A change that began or ended since: read again.
    if !busy && !state.still_speaks_for(object, value) {
        return;
    }
    out.read.push((object, value, disk.content(object)));
    cont.results.push(Res::Ok);
}

/// The directories an operation names.
fn dirs(op: &Op) -> [Option<u8>; 2] {
    match *op {
        Op::Open { dir, .. }
        | Op::Create { dir, .. }
        | Op::Link { dir, .. }
        | Op::Remove { dir, .. } => [Some(dir), None],
        Op::Rename { from, to, .. } => [Some(from), Some(to)],
        _ => [None, None],
    }
}

/// One step of resolving a handle that was given up, as PUTFH does: the file
/// is opened with nothing reserved, then `admit_reopened`. Another request can
/// run between the two, and `None` is the first of them.
fn resolve_handle(
    state: &mut State<M>,
    disk: &mut Disk,
    cont: &mut Cont,
    file: u8,
    out: &mut Out,
) -> Option<Status> {
    if let Some((stamp, entry)) = cont.opened.take() {
        // Admitted for whichever operand asked for it, then `file` is looked at.
        let object = entry.object;
        let (admitted, outcome) = state.admit_reopened(&cont.handle, stamp, entry);
        out.retired.extend(outcome.retired);
        out.reopened |= admitted.is_ok();
        out.reopen_raced |= admitted == Err(Status::Delay);
        match admitted {
            Err(Status::Delay) if object == file && cont.looks < 2 => cont.looks += 1,
            _ if object == file => return Some(admitted.err().unwrap_or(Status::Ok)),
            _ => {}
        }
    }
    if state.view(file).is_some() {
        return Some(Status::Ok);
    }
    let Some(kind) = disk.inodes.get(&file).map(|i| i.kind) else {
        return Some(Status::NoEnt);
    };
    if file != ROOT && disk.links(file) == 0 {
        return Some(Status::NoEnt);
    }
    let entry = Entry {
        object: file,
        kind,
        fd: disk.open(file),
    };
    cont.opened = Some((state.stamp(), entry));
    None
}

/// One step of a LOOKUP: the look with nothing reserved, or `found`. Another
/// request can run between the two.
fn lookup(
    state: &mut State<M>,
    disk: &mut Disk,
    cont: &mut Cont,
    (dir, name): (u8, u8),
    out: &mut Out,
) {
    let Some((token, entry)) = cont.looked.take() else {
        let Some(view) = state.view(dir) else {
            cont.results.push(Res::Failed(Status::Delay));
            return;
        };
        let Some(object) = disk.get(disk.inode_of(view.pin), name) else {
            cont.results.push(Res::Failed(Status::NoEnt));
            return;
        };
        let kind = disk.inodes[&object].kind;
        let entry = Entry {
            object,
            kind,
            fd: disk.open(object),
        };
        cont.looks += 1;
        cont.looked = Some((view.token, entry));
        return;
    };
    let object = entry.object;
    let (result, outcome) = state.found(&cont.handle, dir, token, &name, entry);
    out.retired.extend(outcome.retired);
    match result {
        Ok(()) => {
            cont.set_current(object);
            cont.results.push(Res::Changed {
                object,
                dir: Change::default(),
            });
        }
        // Look again.
        Err(Status::Delay) if cont.looks < 2 => {}
        Err(status) => cont.results.push(Res::Failed(status)),
    }
}

/// One call into State for a ready request: its next operation, or, when
/// there is none left, its completion.
fn advance(
    state: &mut State<M>,
    conts: &mut Conts,
    disk: &mut Disk,
    now: u64,
    key: Key,
    out: &mut Out,
) {
    loop {
        let Some(cont) = conts.get_mut(&key) else {
            return;
        };
        if cont.over() {
            break;
        }
        let op = cont.ops[cont.at()].clone();
        match op {
            Op::PutFh { file } => {
                let Some(status) = resolve_handle(state, disk, cont, file, out) else {
                    return;
                };
                if status == Status::Ok {
                    cont.set_current(file);
                    cont.results.push(Res::Ok);
                } else {
                    cont.results.push(Res::Failed(status));
                }
                continue;
            }
            Op::GetAttr => {
                get_attr(state, disk, cont, out);
                if cont.reading.is_some() {
                    return;
                }
                continue;
            }
            Op::Lookup { dir, name } => {
                if cont.looked.is_none() && resolve_handle(state, disk, cont, dir, out).is_none() {
                    return;
                }
                lookup(state, disk, cont, (dir, name), out);
                if cont.looked.is_some() {
                    return;
                }
                continue;
            }
            _ => {}
        }
        // With real owners, COMMIT and an OPEN by handle are checked before
        // State takes anything.
        if let Some(user) = cont.user
            && let Some(file) = cont.current
        {
            let may = match &op {
                Op::Commit => owners::may_commit(disk, user, file),
                Op::OpenFh { share, reclaim, .. } => {
                    owners::may_open(disk, user, file, owners::share(share.access), *reclaim)
                }
                _ => true,
            };
            if !may {
                out.refused = true;
                cont.results.push(Res::Failed(Status::Perm));
                continue;
            }
        }
        // The server resolves every handle an operation names, as PUTFH does.
        for dir in dirs(&op).into_iter().flatten() {
            if resolve_handle(state, disk, cont, dir, out).is_none() {
                return;
            }
        }
        match resolve(cont, op) {
            Err(status) => cont.results.push(Res::Failed(status)),
            Ok(op) => {
                cont.out = true;
                let outcome = state.operation(now, &cont.handle, op);
                absorb(conts, outcome, out);
                return;
            }
        }
    }
    let Some(cont) = conts.remove(&key) else {
        return;
    };
    let reply = Reply {
        sequence: Status::Ok,
        flags: state.status_flags(&cont.handle),
        results: cont.results,
    };
    let outcome = state.complete(now, cont.handle, Some(reply.clone()));
    out.answers.push(Answer {
        conn: cont.conn,
        key,
        serial: cont.serial,
        reply,
        ran: true,
    });
    absorb(conts, outcome, out);
}

fn call(
    state: &mut State<M>,
    conts: &mut Conts,
    disk: &mut Disk,
    now: u64,
    call: Call,
    out: &mut Out,
) {
    let sequence = match call.header {
        Header::Bare => None,
        Header::Sequence {
            session,
            slot,
            serial,
            cache,
        } => Some(Sequence {
            session,
            slot,
            serial,
            cache,
            highest_granted: call.highest_granted,
            refuse_run: call.refuse_run,
        }),
    };
    let count = u32::try_from(call.ops.len()).unwrap_or(u32::MAX);
    let user = owners::user_of(call.caller.user);
    let (admission, outcome) = state.admit(
        now,
        Arrival {
            conn: call.conn,
            caller: call.caller,
            identity: call.identity,
            bytes: 0,
            ops: count.saturating_add(u32::from(sequence.is_some())),
            sequence,
        },
    );
    absorb(conts, outcome, out);
    let key = sequence.map_or(Key::Bare(call.conn), |s| Key::Slot(s.session, s.slot));
    let serial = sequence.map_or(0, |s| s.serial);
    let answer = |reply| Answer {
        conn: call.conn,
        key,
        serial,
        reply,
        ran: false,
    };
    match admission {
        Admission::Run(handle, _) => {
            conts.insert(
                key,
                Cont {
                    handle,
                    conn: call.conn,
                    serial,
                    user,
                    fresh: call.fresh,
                    ops: call.ops,
                    results: Vec::new(),
                    current: None,
                    current_state: None,
                    looked: None,
                    opened: None,
                    looks: 0,
                    reading: None,
                    out: false,
                    judged: false,
                },
            );
            advance(state, conts, disk, now, key, out);
        }
        Admission::Replay { reply, .. } => out.answers.push(answer(reply)),
        Admission::Uncached(flags) => {
            let results = vec![Res::Failed(Status::RetryUncached)];
            let mut reply = Reply::new(Status::Ok, results);
            reply.flags = flags;
            out.answers.push(answer(reply));
        }
        Admission::Refused(status) => {
            let reply = match sequence {
                Some(_) => Reply::new(status, Vec::new()),
                None => Reply::new(Status::Ok, vec![Res::Failed(status)]),
            };
            out.answers.push(answer(reply));
        }
    }
}

pub fn step(
    state: &mut State<M>,
    conts: &mut Conts,
    disk: &mut Disk,
    now: u64,
    event: Event,
) -> Out {
    let mut out = Out::default();
    let outcome = match event {
        Event::Call(c) => {
            call(state, conts, disk, now, c, &mut out);
            return out;
        }
        Event::Advance(key) => {
            advance(state, conts, disk, now, key, &mut out);
            return out;
        }
        Event::Finished(ticket, done) => state.finished(now, ticket, done),
        Event::Timeout(key) => {
            let Some(id) = conts.get(&key).map(|c| c.handle.id()) else {
                return out;
            };
            state.timeout(now, id)
        }
        Event::Withdraw(key) => {
            let Some(cont) = conts.get_mut(&key) else {
                return out;
            };
            let id = cont.handle.id();
            // `Core::run` without waiting: an answer of `timeout` says the
            // request still waited and is withdrawn. It is not a result.
            let mut outcome = state.timeout(now, id);
            let turns = outcome.turns.len();
            outcome
                .turns
                .retain(|(of, turn)| *of != id || !matches!(turn, Turn::Done(_)));
            if outcome.turns.len() < turns {
                cont.run_again();
            }
            outcome
        }
        Event::Tick => state.tick(now),
        Event::Closed(conn) => {
            state.closed(conn);
            return out;
        }
    };
    absorb(conts, outcome, &mut out);
    out
}

/// The requests of `conts` by name.
pub fn request_of(conts: &Conts, id: RequestId) -> Option<(Key, &Cont)> {
    conts
        .iter()
        .find(|(_, c)| c.handle.id() == id)
        .map(|(k, c)| (*k, c))
}

//! What each reply promises, checked against the disk and against what the
//! client was told before.

use super::properties::*;
use super::server::{self, Cont, Event};
use super::wire::{Answer, Op, Reply, Res};
use super::world::{Scenario, Spec, Witness, World, bit, client_id};
use crate::Key;
use crate::holding::Held;
use crate::op::{Sets, StateId};
use crate::reply::Status;
use crate::{How, ObjectKind, Stable};
use glidenfs_kernels::grace::Kind;
use std::vec::Vec;

#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct Track {
    pub issued: bool,
    pub answered: Option<Reply>,
    pub dead: bool,
    /// The version its running WRITE put in the file.
    pub wrote: u8,
    /// Operations whose effect reached the disk and was not undone.
    pub effect: u16,
    /// Results already judged.
    judged: u8,
    pub made: Option<u8>,
    pub moved: Option<u8>,
    /// Version a COMMIT must find durable.
    pub need: u8,
}

/// A stateid a client holds, as far as its replies say.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Told {
    pub client: u8,
    /// The stateid's `other`.
    pub id: u64,
    pub file: u8,
    /// Access and deny of an open, zero for a lock stateid.
    pub share: (u32, u32),
    /// The open a lock stateid is under.
    pub under: Option<u64>,
}

impl Told {
    pub fn deny(&self) -> u32 {
        self.share.1
    }
}

/// Whether the operation asks to reclaim.
fn reclaims(op: &Op) -> bool {
    matches!(
        op,
        Op::OpenFh { reclaim: true, .. } | Op::Lock { reclaim: true, .. }
    )
}

/// The stateid an operation names.
fn named(op: &Op) -> Option<StateId> {
    match op {
        Op::Close { stateid }
        | Op::Downgrade { stateid, .. }
        | Op::Unlock { stateid, .. }
        | Op::FreeStateid { stateid }
        | Op::Read { stateid }
        | Op::Write { stateid, .. }
        | Op::SetAttr { stateid, .. }
        | Op::Lock {
            locker: crate::op::Locker::Existing(stateid),
            ..
        } => Some(*stateid),
        Op::Lock {
            locker: crate::op::Locker::New { open, .. },
            ..
        } => Some(*open),
        _ => None,
    }
}

/// Where a COMPOUND stands as its results are read.
#[derive(Clone, Copy, Default)]
struct Walk {
    file: Option<u8>,
    stateid: Option<u64>,
}

impl Scenario {
    /// Feed one event to the real `step` and judge everything it says.
    pub fn step(&self, w: &mut World, event: Event, retry: Option<usize>) -> Vec<Answer> {
        let before = Before::of(w, &event);
        let now = w.now;
        let out = server::step(&mut w.state, &mut w.conts, &mut w.disk, now, event);
        self.check_step(w, &before, &out);
        if out.refused {
            w.witness(super::world::Witness::Refused);
        }
        if out.reopened {
            w.witness(Witness::Reopened);
        }
        if out.reopen_raced {
            w.witness(Witness::ReopenRaced);
        }
        // Results of requests still running are judged as they appear.
        let running: Vec<(usize, Vec<Res>)> = w
            .conts
            .iter()
            .filter(|(key, c)| !(matches!(key, Key::Bare(_)) && c.over()))
            .filter_map(|(key, cont)| {
                let answer = Answer {
                    conn: cont.conn,
                    key: *key,
                    serial: cont.serial,
                    reply: Reply::new(Status::Ok, Vec::new()),
                    ran: false,
                };
                Some((self.index(w, &answer)?, cont.results.clone()))
            })
            .collect();
        for (index, results) in running {
            self.judge_results(w, index, &results);
        }
        for plan in &out.plans {
            if w.pending.iter().any(|(p, _)| p.ticket == plan.ticket) {
                w.broke |= RAN_TWICE;
            }
            w.pending.push((plan.clone(), None));
        }
        // Order among plans in flight carries no meaning.
        w.pending.sort_by_key(|(p, _)| p.ticket.0);
        self.close(w, &out.retired);
        self.judge_bare(w);
        for answer in &out.answers {
            if let Key::Slot(_, slot) = answer.key
                && slot > self.window
            {
                match answer.reply.sequence {
                    Status::BadSlot => w.witness(Witness::SlotRetired),
                    Status::Ok if answer.ran => w.broke |= PAST_WINDOW,
                    _ => {}
                }
            }
            if answer.ran && self.index(w, answer).is_some_and(|i| self.spec(i).refused) {
                w.witness(Witness::RefusedRan);
            }
        }
        for (n, answer) in out.answers.iter().enumerate() {
            let Some(index) = self.index(w, answer) else {
                continue;
            };
            // A retry's own answer comes first, before anything it wakes.
            // Without SEQUENCE: judged already, or told to wait at the door
            // because requests still with the server fill `Limits::bare`.
            let full = answer.reply.results == [Res::Failed(Status::Delay)] && !w.conts.is_empty();
            let early = matches!(answer.key, Key::Bare(_)) && (answer.ran || full);
            if !(early || retry == Some(index) && n == 0) {
                self.judge(w, index, &answer.reply);
            }
        }
        out.answers
    }

    /// A request without SEQUENCE is judged when State decides its result,
    /// not when the server sends it: a retry may overtake it in between, and
    /// no slot orders the two.
    fn judge_bare(&self, w: &mut World) {
        let decided: Vec<(Key, usize, Reply)> = w
            .conts
            .iter()
            .filter(|(key, c)| matches!(key, Key::Bare(_)) && c.over() && !c.judged)
            .filter_map(|(key, c)| {
                let reply = Reply::new(Status::Ok, c.results.clone());
                let answer = Answer {
                    conn: c.conn,
                    key: *key,
                    serial: c.serial,
                    reply: reply.clone(),
                    ran: false,
                };
                Some((*key, self.index(w, &answer)?, reply))
            })
            .collect();
        for (key, index, reply) in decided {
            if let Some(cont) = w.conts.get_mut(&key) {
                cont.judged = true;
            }
            self.judge(w, index, &reply);
        }
    }

    pub fn judge_retry(&self, w: &mut World, index: usize, reply: &Reply) {
        let spec = self.spec(index);
        let uncached = reply.results == [Res::Failed(Status::RetryUncached)];
        if reply.sequence == Status::Delay {
            if w.calls[index].answered.is_none() {
                w.witness(Witness::RetryDelayed);
            }
            return;
        }
        // The session went with its client, or the client destroyed it, or
        // its slot was recalled.
        let recalled = reply.sequence == Status::BadSlot && w.recalled & bit(spec.client) != 0;
        if reply.sequence == Status::BadSession || recalled {
            return;
        }
        match &w.calls[index].answered {
            Some(first) if spec.slot.is_none() => {
                // Without SEQUENCE only CREATE_SESSION has a reply cache, and
                // only what consumed its csa_sequence is in it.
                let cached = matches!(spec.ops.first(), Some(Op::CreateSession { .. }))
                    && matches!(
                        first.results[..],
                        [Res::Session { .. } | Res::Failed(Status::NoSpace)]
                    );
                let delayed = reply.results == [Res::Failed(Status::Delay)];
                if cached && !delayed && first != reply {
                    w.broke |= TWICE;
                }
            }
            Some(first) if first == reply => w.witness(Witness::Replayed),
            Some(_) if uncached && !spec.cache => w.witness(Witness::Uncached),
            // Another answer to an answered request, or one before it.
            _ => w.broke |= TWICE,
        }
    }

    /// A reply that is not a retry's.
    pub fn judge(&self, w: &mut World, index: usize, reply: &Reply) {
        // SEQUENCE refused it: nothing ran and nothing was recorded.
        if reply.sequence != Status::Ok {
            return;
        }
        let bare = self.spec(index).slot.is_none();
        // A bare request's DELAY is kept nowhere, so it may arrive after the
        // answer to the request sent again.
        let delayed = bare && reply.results == [Res::Failed(Status::Delay)];
        if delayed && w.calls[index].answered.is_some() {
            return;
        }
        if let Some(first) = &w.calls[index].answered {
            // A bare request that consumed nothing runs anew when sent again.
            let kept = matches!(
                first.results[..],
                [Res::Session { .. } | Res::Failed(Status::NoSpace)]
            );
            // A retry that arrives between CREATE_SESSION's result and the
            // original's completion is answered from the cache first.
            if bare && kept && first == reply {
                return;
            }
            if !bare || kept {
                w.broke |= TWICE;
                return;
            }
            w.calls[index].judged = 0;
        }
        // Without SEQUENCE a DELAY is kept nowhere: the same request may be
        // sent again and run (RFC 8881 §15.1.1.3).
        if bare && reply.results == [Res::Failed(Status::Delay)] {
            self.judge_results(w, index, &reply.results);
            w.calls[index].judged = 0;
            return;
        }
        w.calls[index].answered = Some(reply.clone());
        self.judge_results(w, index, &reply.results);
    }

    fn judge_results(&self, w: &mut World, index: usize, results: &[Res]) {
        let spec = self.spec(index);
        let judged = usize::from(w.calls[index].judged);
        let mut walk = Walk::default();
        for (at, (op, res)) in spec.ops.iter().zip(results).enumerate() {
            if let Op::PutFh { file } = op {
                walk.file = Some(*file);
            }
            let target = named(op).map(|s| {
                if s == StateId::CURRENT {
                    walk.stateid.unwrap_or_default()
                } else {
                    s.other
                }
            });
            if at >= judged {
                w.calls[index].judged = at as u8 + 1;
                if res.failed() {
                    self.judge_failure(w, index, (at, op), walk_of(walk, target), res);
                } else {
                    self.judge_success(w, index, (spec, op), walk_of(walk, target), res);
                }
            }
            match res {
                Res::Opened { file, stateid, .. } => {
                    walk.file = Some(*file);
                    walk.stateid = Some(stateid.other);
                }
                Res::Stateid(stateid) => walk.stateid = Some(stateid.other),
                Res::Changed { object, .. }
                    if matches!(op, Op::Lookup { .. } | Op::Create { .. }) =>
                {
                    walk.file = Some(*object);
                }
                _ => {}
            }
        }
    }

    fn judge_failure(
        &self,
        w: &mut World,
        index: usize,
        (at, op): (usize, &Op),
        walk: Walk,
        res: &Res,
    ) {
        let target = named(op).and(walk.stateid);
        let client = self.spec(index).client;
        let changed = w.calls[index].effect & (1 << at) != 0 && !matches!(op, Op::Write { .. });
        if changed && !w.state.failed {
            w.broke |= DISAGREE;
        }
        if matches!(res, Res::Denied { .. }) {
            w.witness(Witness::LockDenied);
            return;
        }
        let Res::Failed(status) = *res else {
            return;
        };
        if let Op::CreateSession {
            client,
            bad_callback: true,
            ..
        } = op
            && status == Status::NoEnt
        {
            w.bad_offers |= bit(super::world::index_of(*client));
            w.witness(Witness::CallbackRefused);
        }
        if matches!(
            op,
            Op::Open {
                how: How::Guarded,
                ..
            }
        ) && status == Status::Exist
        {
            w.witness(Witness::LookRefused);
        }
        // A stateid the client still holds is never "no such stateid", and
        // only one of the operation's type and file has an old seqid (§8.2.4).
        let held = w
            .told
            .iter()
            .find(|t| t.client == client && Some(t.id) == target);
        let fits = held.is_some_and(|t| {
            walk.file == Some(t.file)
                && match op {
                    Op::Close { .. } | Op::Downgrade { .. } => t.under.is_none(),
                    Op::Unlock { .. } => t.under.is_some(),
                    _ => true,
                }
        });
        if status == Status::BadStateid && fits {
            w.broke |= HELD_IS_BAD;
        }
        if status == Status::OldStateid && held.is_some() && !fits {
            w.broke |= STALE_OF_ANOTHER;
        }
        self.judge_liveness(w, index, op, status);
        match status {
            Status::Exist => w.witness(Witness::Exists),
            Status::Delay => w.witness(Witness::Delayed),
            Status::FileOpen => w.witness(Witness::Held),
            _ => {}
        }
        let locked = w
            .told
            .iter()
            .any(|t| t.client == client && t.under.is_some());
        let witness = match (op, status) {
            (Op::DestroySession { .. }, Status::Delay) => Witness::DestroyDelayed,
            (Op::DestroySession { .. }, Status::ConnNotBound) => Witness::NotBound,
            (Op::CreateSession { .. }, Status::Delay) => Witness::ReplaceDelayed,
            (_, Status::ShareDenied) => Witness::ShareDenied,
            (_, Status::ReclaimConflict) => Witness::ReclaimConflict,
            (_, Status::Expired) => Witness::Expired,
            (_, Status::Locked) => Witness::IoDenied,
            (_, Status::NoGrace) => Witness::NoGrace,
            (_, Status::Grace) => Witness::InGrace,
            (_, Status::Quota | Status::NoSpace) => Witness::TableFull,
            // A client that holds a lock and is told SERVERFAULT by LOCK met a
            // bound, its state's or the table's.
            (Op::Lock { .. }, Status::ServerFault) if locked => Witness::RangeBound,
            (Op::Lock { .. }, Status::ServerFault) => Witness::TableFull,
            (Op::Unlock { .. }, Status::LockRange) => Witness::LockRange,
            (Op::Remove { .. } | Op::Rename { .. }, Status::FileOpen) => Witness::FileOpen,
            (Op::Open { .. } | Op::OpenFh { .. }, Status::Io) => Witness::OpenFailed,
            (_, Status::BadStateid) => Witness::BadStateid,
            (Op::Open { .. } | Op::OpenFh { .. } | Op::Create { .. }, Status::ServerFault) => {
                Witness::TableFull
            }
            (Op::ExchangeId { .. }, Status::Delay) => Witness::TableFull,
            _ => return,
        };
        w.witness(witness);
    }

    /// No answer may tell a client to wait for something that will not come,
    /// or refuse it on account of the dead.
    fn judge_liveness(&self, w: &mut World, index: usize, op: &Op, status: Status) {
        let client = self.spec(index).client;
        let quiet = (0..w.calls.len()).all(|i| {
            i == index
                || self.spec(i).client != client
                || !w.calls[i].issued
                || w.calls[i].dead
                || w.calls[i].answered.is_some()
        });
        // Nothing under way: no plan, and every request only awaits completion.
        let settled = w.pending.is_empty() && w.conts.values().all(Cont::over);
        match (op, status) {
            // A write that failed may work the next time.
            (_, Status::Delay) if w.write_failed => {}
            (Op::Open { .. } | Op::OpenFh { .. }, Status::Delay) if settled => {
                w.broke |= ENDLESS_DELAY;
            }
            (Op::DestroySession { .. }, Status::Delay) if quiet => w.broke |= TOLD_BUSY,
            (Op::DestroyClientId { client: target }, Status::ClientIdBusy | Status::Delay)
                if quiet =>
            {
                let holds = w.told.iter().any(|t| client_id(t.client) == *target)
                    || w.state.sessions.iter().any(|(_, s)| s.client == *target);
                if !holds && w.pending.is_empty() {
                    w.broke |= TOLD_BUSY;
                }
            }
            // A lock table full of other clients' locks: the caller has
            // nothing to unlock, so DELAY would never end.
            (Op::Lock { .. }, Status::Delay)
                if settled
                    && !w
                        .told
                        .iter()
                        .any(|t| t.client == client && t.under.is_some()) =>
            {
                w.broke |= ENDLESS_DELAY;
            }
            (Op::Lock { .. }, Status::ServerFault) => {
                if self.dead_hold_locks(w) {
                    w.broke |= REFUSED_FOR_THE_DEAD;
                }
            }
            (Op::ExchangeId { .. }, Status::Delay)
            | (Op::CreateSession { .. }, Status::NoSpace)
            | (Op::Open { .. } | Op::OpenFh { .. }, Status::Quota | Status::ServerFault) => {
                if self.dead_hold_room(w, op) {
                    w.broke |= REFUSED_FOR_THE_DEAD;
                }
            }
            _ => {}
        }
    }

    /// Whether an idle client with a lapsed lease holds a lock state.
    fn dead_hold_locks(&self, w: &World) -> bool {
        w.state.clients.iter().any(|(id, c)| {
            c.busy.is_none()
                && c.running == 0
                && w.state.lapsed(c, w.now)
                && w.state.of_client(id).into_iter().any(|s| {
                    w.state
                        .states
                        .get(s)
                        .is_some_and(|h| matches!(h.held, Held::Lock { .. }))
                })
        })
    }

    /// Whether an idle client with a lapsed lease holds room `op` needed.
    fn dead_hold_room(&self, w: &World, op: &Op) -> bool {
        w.state.clients.iter().any(|(id, c)| {
            let holds = match op {
                Op::ExchangeId { .. } => true,
                Op::CreateSession { .. } => w.state.sessions.iter().any(|(_, s)| s.client == id),
                _ => !w.state.of_client(id).is_empty(),
            };
            holds && c.busy.is_none() && c.running == 0 && w.state.lapsed(c, w.now)
        })
    }

    /// A success only after its effect is durable, and only when the rules
    /// that guard it hold.
    fn judge_success(
        &self,
        w: &mut World,
        index: usize,
        (spec, op): (Spec, &Op),
        walk: Walk,
        res: &Res,
    ) {
        // Session and lock state is memory: only what touches a disk counts.
        // A listing reports nothing written, and is served on a fenced export
        // as LOOKUP and GETATTR are.
        let memory = matches!(
            op,
            Op::ExchangeId { .. }
                | Op::BindConn { .. }
                | Op::DestroySession { .. }
                | Op::PutFh { .. }
                | Op::TestStateid { .. }
                | Op::FreeStateid { .. }
                | Op::LockTest { .. }
                | Op::List { .. }
        );
        if w.flush_failed && !memory {
            w.broke |= AFTER_FAILED_FLUSH;
        }
        match res {
            Res::Opened { file, .. } => w.seen |= 1 << file,
            Res::Changed { object, .. } if matches!(op, Op::Lookup { .. }) => {
                w.seen |= 1 << object;
            }
            _ => {}
        }
        self.judge_state(w, spec, op, walk, res);
        if let Op::CreateSession { client, .. } = op
            && w.bad_offers & bit(super::world::index_of(*client)) != 0
        {
            w.broke |= OFFER_FORGOTTEN;
        }
        if w.state.book.waiting() {
            // I/O only under what this client reclaimed: `told` is emptied
            // by a restart, and GRANT_IN_GRACE keeps all else out of it.
            let reclaimed = w.told.iter().any(|t| {
                t.client == spec.client && Some(t.id) == walk.stateid && Some(t.file) == walk.file
            });
            match op {
                Op::Read { .. }
                | Op::Write { .. }
                | Op::SetAttr {
                    sets: Sets::Size, ..
                } if reclaimed => w.witness(Witness::IoInGrace),
                Op::Read { .. }
                | Op::Write { .. }
                | Op::SetAttr { .. }
                | Op::Link { .. }
                | Op::Remove { .. }
                | Op::Rename { .. } => w.broke |= GRACE_IO,
                _ => {}
            }
        }
        if matches!(op, Op::Write { .. }) {
            w.witness(Witness::Written);
        }
        if let (
            Op::ExchangeId {
                owner, verifier, ..
            },
            Res::Client { client, .. },
        ) = (op, res)
            && !w.names.iter().any(|(id, ..)| id == client)
        {
            w.names.push((*client, owner.clone(), *verifier));
            w.names.sort();
        }
        if !self.durable(w, index, spec, op, walk, res) {
            w.broke |= NOT_DURABLE;
        }
    }

    /// Keep the client's view of what it holds, and check the grace rules.
    fn judge_state(&self, w: &mut World, spec: Spec, op: &Op, walk: Walk, res: &Res) {
        let client = spec.client;
        let grants = matches!(op, Op::Open { .. } | Op::OpenFh { .. } | Op::Lock { .. });
        if grants && !reclaims(op) && w.state.book.waiting() {
            w.broke |= GRANT_IN_GRACE;
        }
        if grants && self.ungranted & bit(client) != 0 {
            w.granted |= bit(client);
        }
        if reclaims(op) {
            w.reclaimed_at = Some(w.now);
            w.witness(Witness::Reclaimed);
            if w.disk.lost & bit(client) != 0 || self.forfeited_before(client) {
                w.broke |= STALE_RECLAIM;
            }
        }
        let theirs = |t: &Told, id: u64| t.client == client && t.id == id;
        match (op, res) {
            (
                Op::Open {
                    share, truncate, ..
                },
                Res::Opened { file, stateid, .. },
            ) => {
                let access = share.access | if *truncate { 2 } else { 0 };
                told_open(w, client, stateid.other, *file, (access, share.deny));
                w.witness(Witness::Opened);
            }
            (Op::OpenFh { share, .. }, Res::Opened { file, stateid, .. }) => {
                told_open(w, client, stateid.other, *file, (share.access, share.deny));
                w.witness(Witness::Opened);
            }
            (Op::Downgrade { share, .. }, Res::Stateid(stateid)) => {
                for t in w.told.iter_mut().filter(|t| theirs(t, stateid.other)) {
                    t.share = (share.access, share.deny);
                }
                w.witness(Witness::Downgraded);
            }
            (Op::Close { .. }, _) => {
                let open = walk.stateid.unwrap_or_default();
                w.told
                    .retain(|t| !(theirs(t, open) || t.client == client && t.under == Some(open)));
                w.witness(Witness::Closed);
            }
            (Op::Lock { .. }, Res::Stateid(stateid)) => {
                let under = w.state.open_behind(stateid.other);
                let told = Told {
                    client,
                    id: stateid.other,
                    file: walk.file.unwrap_or_default(),
                    share: (0, 0),
                    under,
                };
                if !w.told.contains(&told) {
                    w.told.push(told);
                }
                w.witness(Witness::Locked);
            }
            (Op::Unlock { .. }, _) => w.witness(Witness::Unlocked),
            (Op::FreeStateid { .. }, _) => {
                let id = walk.stateid.unwrap_or_default();
                // Freeing a revoked open acknowledges its locks too.
                w.told
                    .retain(|t| !(theirs(t, id) || t.client == client && t.under == Some(id)));
                w.witness(Witness::Freed);
            }
            (Op::TestStateid { stateids }, Res::Tested(statuses)) => {
                for (id, status) in stateids.iter().zip(statuses) {
                    if *status == Status::BadStateid && w.told.iter().any(|t| theirs(t, id.other)) {
                        w.broke |= HELD_IS_BAD;
                    }
                }
                w.witness(Witness::Tested);
            }
            _ => {}
        }
        w.told.sort_unstable();
    }

    /// The previous instance recorded that this client lost state.
    fn forfeited_before(&self, client: u8) -> bool {
        self.recovery
            .is_some_and(|r| r.contains(&(client, Kind::Participant)))
    }

    fn durable(
        &self,
        w: &mut World,
        index: usize,
        spec: Spec,
        op: &Op,
        walk: Walk,
        res: &Res,
    ) -> bool {
        let at = |w: &World, d: u8, n: u8| w.disk.durable.get(&(d, n)).copied();
        let kept = |w: &World, f: u8| w.disk.inodes[&f].durable;
        let file = walk.file.or(w.calls[index].made);
        match *op {
            Op::Open {
                dir,
                name,
                truncate,
                how,
                ..
            } => {
                if truncate {
                    w.witness(Witness::Truncated);
                }
                if how != How::Existing && w.calls[index].made.is_some() {
                    w.witness(Witness::Made);
                }
                let f = at(w, dir, name);
                f.is_some_and(|f| !truncate || kept(w, f) == 0)
                    && self.may_reclaim_later(w, spec.client)
            }
            // A reclaim that outlives the grace period keeps what it got but
            // not the right to reclaim it again (§8.4.3, second edge case).
            Op::OpenFh { reclaim: true, .. } => true,
            Op::OpenFh { .. } => self.may_reclaim_later(w, spec.client),
            Op::Lookup { .. } => {
                w.witness(Witness::Looked);
                true
            }
            Op::Create { dir, name, .. } => {
                w.witness(Witness::Made);
                at(w, dir, name).is_some()
            }
            Op::Link { dir, name } => {
                w.witness(Witness::Linked);
                at(w, dir, name) == file
            }
            Op::Remove { dir, name } => {
                w.witness(Witness::Removed);
                at(w, dir, name).is_none()
            }
            Op::Rename {
                from,
                name,
                to,
                newname,
            } => {
                w.witness(Witness::Renamed);
                let Some(moved) = w.calls[index].moved else {
                    return true;
                };
                if w.disk.inodes[&moved].kind == ObjectKind::Directory {
                    w.witness(Witness::DirVictim);
                }
                at(w, to, newname) == Some(moved)
                    && ((from, name) == (to, newname) || at(w, from, name) != Some(moved))
            }
            Op::Commit => {
                w.witness(Witness::Committed);
                file.is_none_or(|f| kept(w, f) >= w.calls[index].need)
            }
            Op::Write { .. } => {
                let (Some(f), Res::Written { committed }) = (file, res) else {
                    return false;
                };
                let version = core::mem::take(&mut w.calls[index].wrote);
                let acked = w.acked.entry(f).or_default();
                *acked = (*acked).max(version);
                let owed = w.calls[index].need.max(version);
                w.calls[index].need = owed;
                match committed {
                    Stable::FileSync => {
                        w.witness(Witness::Synced);
                        // A stable write drains the writes before it, so a
                        // failed writeback of those cannot pass it by.
                        kept(w, f) >= owed
                    }
                    Stable::Unstable => {
                        w.witness(Witness::Unstable);
                        true
                    }
                }
            }
            Op::SetAttr { sets, .. } if sets != Sets::Attributes => {
                w.witness(Witness::Set);
                file.is_none_or(|f| kept(w, f) == 0)
            }
            Op::CreateSession { client, .. } => {
                w.witness(Witness::Created);
                w.disk.confirmed & bit(super::world::index_of(client)) != 0
            }
            Op::ExchangeId { .. } => {
                if spec.client >= self.clients {
                    w.witness(Witness::NewClient);
                }
                true
            }
            Op::DestroyClientId { client } => {
                w.witness(Witness::ClientGone);
                let gone = super::world::index_of(client);
                w.told.retain(|t| t.client != gone);
                w.disk.confirmed & bit(gone) == 0
            }
            Op::DestroySession { .. } => {
                w.witness(Witness::Destroyed);
                true
            }
            Op::ReclaimComplete => {
                self.recovery.is_none() || w.disk.records[usize::from(spec.client)].is_some()
            }
            _ => true,
        }
    }

    /// §8.4.3: a client's record says it may reclaim before it holds anything,
    /// unless it has a loss it has not acknowledged.
    fn may_reclaim_later(&self, w: &World, client: u8) -> bool {
        self.recovery.is_none()
            || w.disk.records[usize::from(client)] == Some(Kind::Eligible)
            || w.state.has_revoked(client_id(client))
    }
}

/// The walk as this operation sees it, with the stateid it names.
fn walk_of(walk: Walk, target: Option<u64>) -> Walk {
    Walk {
        file: walk.file,
        stateid: target.or(walk.stateid),
    }
}

fn told_open(w: &mut World, client: u8, id: u64, file: u8, (access, deny): (u32, u32)) {
    match w.told.iter_mut().find(|t| t.client == client && t.id == id) {
        Some(t) => t.share = (t.share.0 | access, t.share.1 | deny),
        None => w.told.push(Told {
            client,
            id,
            file,
            share: (access, deny),
            under: None,
        }),
    }
}

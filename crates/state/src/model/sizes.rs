//! Tests at the sizes a server runs with, through `drive`.
#![allow(clippy::panic)]

use super::wire::M;
use crate::Recovered;
use crate::session::{Admission, Arrival, Sequence, Slot};
use crate::{
    Caller, Channel, ClientId, ClientImage, Conn, Done, Handle, HeldImage, Host, How, Image,
    Limits, Op, Opened, Outcome, RECORD_BYTES, RequestId, Res, SESSION_BYTES, SLOT_BYTES, SLOTS,
    SessionId, Share, State, StateImage, Status, Turn, Work, drive,
};
use crate::{Entry, ObjectKind};
use glidenfs_kernels::{
    admission::Principal, budget::ASSURED_SLOTS, grace::Kind, range::Range,
    session_replay::identity,
};
use std::{println, sync::Arc, vec::Vec};

/// A LOOKUP's answer, and whether the directory read as changing.
type Told = (Result<(), Status>, bool);

/// `drive` over a disk that always succeeds.
struct Server {
    state: State<M>,
    /// Turns handed to requests that were parked.
    resumed: Vec<(RequestId, Turn<M>)>,
    executed: usize,
    /// What another request is told while a file is being made in place.
    looking: Option<(Handle, Vec<Told>)>,
}

impl Server {
    fn new() -> Self {
        let mut state = State::new(Limits::export(), None, 1);
        let root = Entry {
            object: 0,
            kind: ObjectKind::Directory,
            fd: 1,
        };
        let (rooted, _) = state.root(&Principal::Peer(0), root);
        assert_eq!(rooted, Ok(()));
        Self {
            state,
            resumed: Vec::new(),
            executed: 0,
            looking: None,
        }
    }

    fn admit(&mut self, principal: u32, sequence: Option<Sequence>, ops: u32) -> Handle {
        let (admission, _) = self.state.admit(
            0,
            Arrival {
                conn: Conn(u64::from(principal)),
                caller: Caller {
                    principal: Principal::Peer(principal),
                    user: None,
                },
                identity: identity(&[], 0),
                bytes: 0,
                ops,
                sequence,
            },
        );
        match admission {
            Admission::Run(handle, _) => handle,
            other => panic!("not admitted: {other:?}"),
        }
    }

    fn run(&mut self, handle: &Handle, op: Op<M>) -> Option<Res<M>> {
        drive(self, Some(handle.id()), |state, now| {
            state.operation(now, handle, op)
        })
    }

    fn complete(&mut self, handle: Handle) {
        let answered = drive(self, None, |state, now| state.complete(now, handle, None));
        assert!(answered.is_none());
    }

    /// One session operation as a request of its own.
    fn alone(&mut self, principal: u32, op: Op<M>) -> Option<Res<M>> {
        let handle = self.admit(principal, None, 1);
        let res = self.run(&handle, op);
        self.complete(handle);
        res
    }
}

impl Host<M> for Server {
    fn locked(&mut self, call: impl FnOnce(&mut State<M>, u64) -> Outcome<M>) -> Outcome<M> {
        call(&mut self.state, 0)
    }

    fn execute(&mut self, work: Work<M>) -> Done<M> {
        self.executed += 1;
        match work {
            Work::Lookup { .. } => Done::Found([None, None]),
            Work::Build {
                name: Some(name), ..
            } if self.looking.is_some() => {
                // The file is there: two LOOKUPs, of it and of its neighbour.
                if let Some((handle, told)) = self.looking.as_mut() {
                    let token = self.state.view(0).map(|v| v.token).unwrap_or_default();
                    for (shown, object) in [(name, 60), (name + 1, 61)] {
                        let entry = Entry {
                            object,
                            kind: ObjectKind::File,
                            fd: object,
                        };
                        let (found, _) = self.state.found(handle, 0, token, &shown, entry);
                        let busy = self.state.report_change(0).1;
                        told.push((found, busy));
                    }
                }
                Done::Named {
                    entry: Entry {
                        object: 60,
                        kind: ObjectKind::File,
                        fd: 5,
                    },
                    data: Some(6),
                }
            }
            Work::Build { .. } => Done::Built {
                entry: Entry {
                    object: 50,
                    kind: ObjectKind::Directory,
                    fd: 2,
                },
                staged: Some(100),
                data: None,
            },
            Work::OpenFile { .. } => Done::Opened(3),
            _ => Done::Ok,
        }
    }

    fn resume(&mut self, id: RequestId, turn: Turn<M>) {
        self.resumed.push((id, turn));
    }

    fn close(&mut self, _fd: u8) {}
}

fn exchange(owner: u64) -> Op<M> {
    Op::ExchangeId {
        owner: owner.to_be_bytes().to_vec(),
        verifier: 1,
        update: false,
        machine: None,
        fresh: ClientId(owner),
    }
}

fn create_session(client: u64, fresh: u128, slots: u32) -> Op<M> {
    let channel = Channel {
        request: 1 << 20,
        response: 1 << 20,
        cached: 2048,
        ops: 16,
        slots,
    };
    Op::CreateSession {
        client: ClientId(client),
        serial: 1,
        fore: channel,
        back: channel,
        backchannel: false,
        callback: Ok(0),
        fresh: SessionId(fresh),
    }
}

/// Session memory: with the production limits every client the book can hold
/// gets a session inside 64 MiB. The first get the 64 slots they ask for, as
/// many as leave the rest 16 each, and past the budget is refused with NOSPC.
#[test]
fn an_export_holds_a_session_for_every_recorded_client() {
    let mut server = Server::new();
    let (limit, records) = (server.state.limits.sessions, server.state.limits.records);
    let ask = |server: &mut Server, n: u32| {
        let id = u64::from(n) + 1;
        server.alone(n % 8, exchange(id));
        server.alone(n % 8, create_session(id, 10_000 + u128::from(n), SLOTS))
    };
    let mut full = 0;
    for n in 0..u32::try_from(records).expect("records") {
        match ask(&mut server, n) {
            Some(Res::Session { fore, .. }) if fore.slots == SLOTS => {
                assert_eq!(full, n, "64 slots after 16 were granted");
                full += 1;
            }
            Some(Res::Session { fore, .. }) if fore.slots == ASSURED_SLOTS => {}
            other => panic!("session {n}: {other:?}"),
        }
    }
    println!(
        "{full} of {records} sessions have {SLOTS} slots, {} bytes of {}",
        server.state.sessions.bytes(),
        limit.bytes
    );
    let charge = |slots: u32| SESSION_BYTES + slots as usize * SLOT_BYTES;
    assert_eq!(
        full as usize,
        (limit.bytes - records * charge(ASSURED_SLOTS)) / (charge(SLOTS) - charge(ASSURED_SLOTS))
    );
    assert!(server.state.sessions.within());
    // Past them, what is left is handed out and then refused.
    let mut n = u32::try_from(records).expect("records");
    let refusal = loop {
        match ask(&mut server, n) {
            Some(Res::Session { .. }) => n += 1,
            other => break other,
        }
    };
    assert!(
        matches!(refusal, Some(Res::Failed(Status::NoSpace))),
        "{refusal:?}"
    );
    assert!(server.state.sessions.within());
    // A slot's record and a principal name of 256 bytes fit its overhead.
    let record = size_of::<Slot<Arc<[u8]>>>() + 256;
    assert!(record <= RECORD_BYTES, "{record}");
}

/// A COMPOUND runs every plan once. An operation that has to wait leaves
/// `drive` with nothing in hand, and whoever frees what it wants runs it.
#[test]
fn drive_runs_each_plan_once_and_a_waiting_request_holds_no_thread() {
    let mut server = Server::new();
    server.alone(1, exchange(1));
    server.alone(1, create_session(1, 2, 2));
    let on = |slot, serial| {
        Some(Sequence {
            session: SessionId(2),
            slot,
            serial,
            cache: false,
            highest_granted: u32::MAX,
            refuse_run: None,
        })
    };
    let complete = server.admit(1, on(1, 1), 2);
    server.run(&complete, Op::ReclaimComplete);
    server.complete(complete);
    server.executed = 0;

    let make = || Op::Create { dir: 0, name: 1 };
    // The first stops at its lookup, holding the directory.
    let first = server.admit(1, on(0, 1), 2);
    let mut out = server.state.operation(0, &first, make());
    let Some(Turn::Run(plan)) = out.take(first.id()) else {
        panic!("no plan");
    };
    let second = server.admit(1, on(1, 2), 2);
    assert_eq!(server.run(&second, make()), None);
    assert_eq!((server.resumed.len(), server.executed), (0, 0));

    let done = server.execute(plan.work);
    let res = drive(&mut server, Some(first.id()), |state, now| {
        state.finished(now, plan.ticket, done)
    });
    assert!(
        matches!(res, Some(Res::Changed { object: 50, .. })),
        "{res:?}"
    );
    // The second got its turn from the first: a plan to run.
    let (id, turn) = server.resumed.pop().unwrap_or_else(|| panic!("not woken"));
    assert_eq!(id, second.id());
    let Turn::Run(plan) = turn else {
        panic!("not a plan");
    };
    let done = server.execute(plan.work);
    let res = drive(&mut server, Some(id), |state, now| {
        state.finished(now, plan.ticket, done)
    });
    assert!(matches!(res, Some(Res::Changed { .. })), "{res:?}");
    // A look, a build and a publication each.
    assert_eq!(server.executed, 6);
    assert!(server.state.reserved.idle());
}

/// Audit F5 at real sizes: one principal loops EXCHANGE_ID, CREATE_SESSION and
/// DESTROY_SESSION with 4096 new owners. It keeps at most its share of records
/// and every request is still answered with success.
#[test]
fn one_principal_cannot_grow_the_client_table() {
    let mut server = Server::new();
    let share = Limits::export().clients.share;
    for n in 1..=4096_u64 {
        let session = SessionId(10_000 + u128::from(n));
        let destroy = Op::DestroySession {
            session,
            last: true,
        };
        for op in [exchange(n), create_session(n, session.0, 1), destroy] {
            let result = server.alone(0, op);
            assert!(!matches!(result, None | Some(Res::Failed(_))), "{result:?}");
        }
        assert!(server.state.clients.iter().count() <= share);
    }
}

/// A client's tables are charged to the principal that established it, so one
/// that sends from several (SP4_NONE lets any admitted principal use the
/// session, RFC 8881 §2.10.8.3) holds one share, not one per principal.
#[test]
fn a_clients_state_is_charged_to_its_principal_whoever_sends() {
    let (mine, other) = (Principal::Peer(1), Principal::Peer(2));
    let mut server = Server::new();
    server.alone(1, exchange(1));
    server.alone(1, create_session(1, 2, 1));
    let on = |serial| {
        Some(Sequence {
            session: SessionId(2),
            slot: 0,
            serial,
            cache: false,
            highest_granted: u32::MAX,
            refuse_run: None,
        })
    };
    let complete = server.admit(1, on(1), 2);
    server.run(&complete, Op::ReclaimComplete);
    server.complete(complete);

    // The other principal finds a file, then opens it.
    let handle = server.admit(2, on(2), 2);
    assert_eq!(server.state.requests.held(&other), 0);
    let token = server.state.view(0).map(|v| v.token).unwrap_or_default();
    let entry = Entry {
        object: 7,
        kind: ObjectKind::File,
        fd: 4,
    };
    let (found, _) = server.state.found(&handle, 0, token, &0, entry);
    assert_eq!(found, Ok(()));
    let open = Op::OpenFh {
        file: 7,
        owner: Vec::from([1]),
        share: Share { access: 1, deny: 0 },
        reclaim: false,
        held: false,
    };
    let res = server.run(&handle, open);
    assert!(matches!(res, Some(Res::Opened { .. })), "{res:?}");
    server.complete(handle);
    assert_eq!(server.state.states.held(&mine), 1);
    assert_eq!(server.state.states.held(&other), 0);
    assert_eq!(server.state.nodes.held(&other), 0);
    assert_eq!(server.state.nodes.owner(7), Some(&mine));
}

/// RFC 8881 §8.4.3: once another may be granted a lock a client held, "the
/// server must reject a reclaim from client A with NFS4ERR_NO_GRACE". A start
/// with limits too small for what was saved would lose state on a file that is
/// still there, so it does not load the client: no state, and no record.
#[test]
fn a_start_without_room_for_a_saved_lock_drops_the_client() {
    let held = |other, held| StateImage {
        other,
        client: ClientId(1),
        file: 7,
        seq: 1,
        owner: Vec::from([1]),
        held,
    };
    let open = HeldImage::Open {
        modes: (1, 0),
        grants: ([true, false, false], [true, false, false]),
        fds: [true, false],
    };
    let image = Image {
        time: 1,
        issued: 2,
        clients: Vec::from([ClientImage {
            id: ClientId(1),
            owner: Vec::from([1]),
            verifier: 1,
            principal: Principal::Peer(1),
            machine: None,
            created: None,
            record: Some(Kind::Eligible),
            complete: true,
            courtesy: None,
        }]),
        stateids: Vec::from([held(1, open), held(2, HeldImage::Lock { open: 1 })]),
        ranges: Vec::from([(
            2,
            Range {
                lo: 0,
                hi: 9,
                write: false,
            },
        )]),
    };
    type Shrink = fn(&mut Limits);
    let cases: [(&str, Shrink, bool); 4] = [
        ("all fits", |_| {}, true),
        ("no range", |l| l.ranges.count = 0, false),
        ("no lock stateid", |l| l.states.count = 1, false),
        ("no handle", |l| l.handles.count = 0, false),
    ];
    for (case, shrink, loaded) in cases {
        let mut limits = Limits::export();
        shrink(&mut limits);
        let resumed = State::<M>::resume(
            limits,
            1,
            image.clone(),
            |_| true,
            |object, wanted: [bool; 2]| {
                Some(Opened {
                    entry: Entry {
                        object,
                        kind: ObjectKind::File,
                        fd: 1,
                    },
                    fds: wanted.map(|wanted| wanted.then_some(2)),
                })
            },
        )
        .unwrap();
        let record = Recovered {
            owner: Vec::from([1]),
            verifier: 1,
            kind: Kind::Eligible,
            principal: Principal::Peer(1),
        };
        assert_eq!(
            resumed.records,
            Vec::from_iter(loaded.then_some(record)),
            "{case}"
        );
        assert_eq!(resumed.dropped, usize::from(!loaded), "{case}");
        assert_eq!(resumed.state.states.iter().count() == 0, !loaded, "{case}");
    }
}

/// A file made under its name before State records it may still be taken back:
/// a LOOKUP of that name waits (NFS4ERR_DELAY), another name in the directory
/// is found, and the directory reads as changing.
#[test]
fn a_file_being_made_in_place_is_not_found_by_its_name() {
    let mut server = Server::new();
    let on = |serial| {
        Some(Sequence {
            session: SessionId(2),
            slot: 0,
            serial,
            cache: false,
            highest_granted: u32::MAX,
            refuse_run: None,
        })
    };
    server.alone(1, exchange(1));
    server.alone(1, create_session(1, 2, 2));
    let complete = server.admit(1, on(1), 2);
    server.run(&complete, Op::ReclaimComplete);
    server.complete(complete);

    let other = server.admit(2, None, 1);
    server.looking = Some((other, Vec::new()));
    let creating = server.admit(1, on(2), 2);
    let res = server.run(
        &creating,
        Op::Open {
            dir: 0,
            name: 3,
            owner: Vec::from([1]),
            share: Share { access: 2, deny: 0 },
            how: How::Unchecked,
            truncate: false,
        },
    );
    assert!(matches!(res, Some(Res::Opened { .. })), "{res:?}");
    let told = server.looking.map(|(_, told)| told).unwrap_or_default();
    assert_eq!(told, [(Err(Status::Delay), true), (Ok(()), true)]);
}

//! Stateright chooses each client history, including expiry and restart.
//! Replay against private on-disk snapshots, through the export's core and its
//! record writes. Never derive the oracle from the server's book, snapshot
//! encoding or decision kernel.
use super::*;
use crate::status::{COMPLETE_ALREADY, GRACE, INVAL, IO, NO_GRACE};
use crate::{core::Running, session::Bindings, volume::records::Records};
use ::stateright::{Checker, Model, Property, StateRecorder};
use glidenfs_kernels::grace::Kind;
use glidenfs_state::Op;
use std::collections::HashSet;

/// The two clients, as the oracle names them, and their `co_ownerid`s.
const CLIENTS: [(u64, &[u8]); 2] = [(A, b"first"), (B, b"second")];
const A: u64 = 1;
const B: u64 = 2;
const OP_DESTROY_CLIENTID: u32 = 57;
const OP_CLOSE: u32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Prior {
    Absent,
    Participant,
    FailedInstall,
    Holder,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Event {
    Silent,
    Finish,
    Retire,
    Replace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Prepare(Prior),
    Client(u64, Event),
    Expire,
    Restart,
}

// Preserve ordering in the state. Two paths can lead to identical live
// permissions yet leave different durable records after another boot.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
struct History {
    prior: Vec<Prior>,
    events: Vec<(u64, Event)>,
    expiry: Option<usize>,
    restarted: bool,
}

struct Recovery;

impl Model for Recovery {
    type State = History;
    type Action = Action;

    fn init_states(&self) -> Vec<History> {
        vec![History::default()]
    }

    fn actions(&self, state: &History, out: &mut Vec<Action>) {
        if state.restarted {
            return;
        }
        if state.prior.len() < CLIENTS.len() {
            out.extend(
                [
                    Prior::Absent,
                    Prior::Participant,
                    Prior::FailedInstall,
                    Prior::Holder,
                ]
                .map(Action::Prepare),
            );
            return;
        }
        if state.expiry.is_none() {
            out.push(Action::Expire);
        }
        for (id, _) in CLIENTS {
            if !state.events.iter().any(|(client, _)| *client == id) {
                out.extend(
                    [Event::Silent, Event::Finish, Event::Retire, Event::Replace]
                        .map(|event| Action::Client(id, event)),
                );
            }
        }
        if state.events.len() == CLIENTS.len() {
            out.push(Action::Restart);
        }
    }

    fn next_state(&self, old: &History, action: Action) -> Option<History> {
        let mut state = old.clone();
        match action {
            Action::Prepare(prior) => state.prior.push(prior),
            Action::Client(id, event) => state.events.push((id, event)),
            Action::Expire => state.expiry = Some(state.events.len()),
            Action::Restart => state.restarted = true,
        }
        Some(state)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![Property::<Self>::always(
            "reclaim rights and grace survive two boots",
            |_, h| !h.restarted || boots(|path| replay(path, h)).is_ok(),
        )]
    }
}

/// A directory for one history: the records, and the volume under `v000`.
fn boots(test: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    let path = std::env::temp_dir().join(format!(
        "glidenfs-recovery-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&path)?;
    std::fs::create_dir(path.join("v000"))?;
    std::fs::write(path.join("v000/item"), b"")?;
    let result = test(&path);
    std::fs::remove_dir_all(path)?;
    result
}

fn require(matches: bool) -> Result<()> {
    if matches { Ok(()) } else { Err(IO) }
}

/// A server started now over the records, its clock stopped: clients join at
/// second 1, so grace ends a second before their leases do.
fn server(path: &Path) -> Result<Served> {
    let mut served = Served::new(&path.join("v000"))?;
    served.export.recover_from(path)?;
    served.export.core.freeze_for_test();
    served.export.core.run_to_for_test(1);
    Ok(served)
}

/// A confirmed client with a request running on its session.
struct Peer {
    bindings: Bindings,
    session: [u8; 16],
    client: u64,
    running: Option<Running>,
}

fn confirm(server: &Served, owner: &[u8], verifier: u64) -> Result<Peer> {
    let export = &server.export;
    let mut args = Output::default();
    args.quad(verifier);
    args.opaque(owner)?;
    args.words(&[0, 0, 0]);
    let mut reply = Output::default();
    export.exchange(&args.0, &mut reply)?;
    let client = Input(&reply.0).quad()?;
    let mut args = Output::default();
    args.quad(client);
    args.words(&[1, 0]);
    for _ in 0..2 {
        args.words(&[0, 65536, 65536, 256, 16, 1, 0]);
    }
    args.words(&[0, 0]);
    let mut bindings = Bindings::default();
    let mut reply = Output::default();
    export.create_session(&args.0, &mut reply, &mut bindings)?;
    let session = Input(&reply.0).fixed()?;
    let running = Some(export.hold_slot(session, 0, 1)?);
    Ok(Peer {
        bindings,
        session,
        client,
        running,
    })
}

impl Peer {
    fn running(&self) -> Result<&Running> {
        self.running.as_ref().ok_or(IO)
    }

    fn files<'a>(&'a self, server: &'a Served) -> Result<Files<'a>> {
        Ok(server.export.volume.compound(
            &server.export.core,
            self.running()?,
            server.export.volume.own(),
            None,
        ))
    }

    fn complete(&self, server: &Served) -> Result<()> {
        self.files(server)?
            .run(Op::ReclaimComplete, shared::no_work)
            .map(drop)
    }

    /// OPEN for reading with size 0: the open passes, the truncation through
    /// its read-only descriptor does not.
    fn truncate_read_only(&self, server: &Served) -> Result<()> {
        let mut files = self.files(server)?;
        files.set(Handle::Real(server.root_id()));
        let mut args = Output::default();
        args.words(&[0, 1, 0]);
        args.quad(0);
        args.opaque(b"owner")?;
        args.words(&[1, 0, 1, 16, 8, 0, 0, 0]); // UNCHECKED4 size 0, CLAIM_NULL
        args.opaque(b"item")?;
        files.open(
            &mut Input(&args.0),
            &mut Output::default(),
            Budget::UNLIMITED,
        )
    }

    /// OPEN `name` under the root by handle, then CLOSE it: the first new
    /// state, with no open left.
    fn open(&self, server: &Served, name: &[u8]) -> Result<()> {
        let mut files = self.files(server)?;
        files.set(Handle::Real(server.child(server.root_id(), name)?));
        let mut args = Output::default();
        args.words(&[0, 3, 0]);
        args.quad(0);
        args.opaque(b"owner")?;
        args.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
        files.open(
            &mut Input(&args.0),
            &mut Output::default(),
            Budget::UNLIMITED,
        )?;
        let mut close = Output::default();
        close.words(&[0, 1, 0, 0, 0]); // the current stateid
        files.operation(
            OP_CLOSE,
            &mut Input(&close.0),
            &mut Output::default(),
            Budget::UNLIMITED,
        )
    }

    /// DESTROY_SESSION, then DESTROY_CLIENTID.
    fn retire(&mut self, server: &Served) -> Result<()> {
        self.running = None;
        server
            .export
            .destroy_session(self.session, &mut self.bindings)?;
        server.export.lone(
            &mut self.bindings,
            OP_DESTROY_CLIENTID,
            &self.client.to_be_bytes(),
            &mut Output::default(),
        )
    }
}

// The oracle tracks whether each client should hold grace open and
// whether it previously installed state. An install failure must not
// create reclaim authority even if its reservation reached disk.
fn replay(path: &Path, h: &History) -> Result<()> {
    let mut enrolled = HashSet::new();
    let mut holders = HashSet::new();
    let first = server(path)?;
    for ((id, name), prior) in CLIENTS.into_iter().zip(&h.prior) {
        let peer = confirm(&first, name, 1)?;
        if *prior != Prior::Absent {
            peer.complete(&first)?;
            enrolled.insert(id);
        }
        match prior {
            Prior::Holder => {
                peer.open(&first, b"item")?;
                holders.insert(id);
            }
            // Fails in the disk work, after the record is written.
            Prior::FailedInstall => require(peer.truncate_read_only(&first) == Err(INVAL))?,
            _ => {}
        }
    }
    drop(first);
    let second = server(path)?;
    let mut peers = Vec::new();
    for (id, name) in CLIENTS {
        let peer = confirm(&second, name, 1)?;
        check_client(&second, &peer, id, &enrolled, &holders)?;
        peers.push((id, name, peer));
    }
    let mut waiting = enrolled.clone();
    for step in 0..=h.events.len() {
        if h.expiry == Some(step) {
            let deadline = second.export.core.lease_for_test();
            second.export.core.run_to_for_test(deadline);
            for id in waiting.drain() {
                enrolled.remove(&id);
                holders.remove(&id);
            }
        }
        check(&second, &peers, &waiting, &holders)?;
        let Some(&(id, event)) = h.events.get(step) else {
            continue;
        };
        if event == Event::Silent {
            continue;
        }
        let (_, name, peer) = peers.iter_mut().find(|p| p.0 == id).ok_or(IO)?;
        if event == Event::Finish {
            peer.complete(&second)?;
            enrolled.insert(id);
            require(peer.complete(&second) == Err(COMPLETE_ALREADY))?;
        } else {
            if event == Event::Retire {
                peer.retire(&second)?;
            } else {
                peer.running = None;
                *peer = confirm(&second, name, 2)?;
                require(second.export.core.grace_refusal(peer.running()?, true) == Some(NO_GRACE))?;
            }
            enrolled.remove(&id);
            holders.remove(&id);
        }
        waiting.remove(&id);
        check(&second, &peers, &waiting, &holders)?;
    }
    drop(peers);
    drop(second);
    third_boot(path, enrolled, &holders)
}

fn third_boot(path: &Path, mut enrolled: HashSet<u64>, holders: &HashSet<u64>) -> Result<()> {
    let server = server(path)?;
    let mut peers = Vec::new();
    // A client that has not even confirmed yet can hold grace open.
    for (id, name) in CLIENTS {
        let peer = confirm(&server, name, 1)?;
        check_client(&server, &peer, id, &enrolled, holders)?;
        require(refusal(&server, &peer, false)? == Some(GRACE))?;
        peer.complete(&server)?;
        enrolled.remove(&id);
        check_client(&server, &peer, id, &enrolled, holders)?;
        if !enrolled.is_empty() {
            require(refusal(&server, &peer, false)? == Some(GRACE))?;
        }
        peers.push((id, name, peer));
    }
    // Only a client that installed state is eligible on disk.
    let records = Records::load(
        &std::fs::File::open(path)?,
        crate::testing::book_keys(),
        |epoch| Ok(epoch.unwrap_or(0)),
    )?;
    let kept = records.found();
    for (id, name, peer) in &peers {
        require(refusal(&server, peer, false)?.is_none())?;
        let owner = records.owner(name);
        let eligible = kept
            .iter()
            .any(|(o, _, kind)| *o == owner && *kind == Kind::Eligible);
        require(eligible == holders.contains(id))?;
    }
    check(&server, &peers, &enrolled, holders)
}

fn reclaiming(server: &Served) -> bool {
    server
        .export
        .core
        .state_for_test(|state| state.reclaiming_for_test())
}

fn refusal(server: &Served, peer: &Peer, reclaim: bool) -> Result<Option<Status>> {
    Ok(server.export.core.grace_refusal(peer.running()?, reclaim))
}

fn check(
    server: &Served,
    peers: &[(u64, &[u8], Peer)],
    waiting: &HashSet<u64>,
    holders: &HashSet<u64>,
) -> Result<()> {
    for (id, _, peer) in peers {
        // A client that destroyed itself has no session to ask with.
        if peer.running.is_some() {
            check_client(server, peer, *id, waiting, holders)?;
        }
    }
    require(reclaiming(server) != waiting.is_empty())
}

fn check_client(
    server: &Served,
    peer: &Peer,
    id: u64,
    waiting: &HashSet<u64>,
    holders: &HashSet<u64>,
) -> Result<()> {
    require(reclaiming(server) != waiting.is_empty())?;
    let reclaim = if waiting.contains(&id) && holders.contains(&id) {
        None
    } else {
        Some(NO_GRACE)
    };
    require(refusal(server, peer, true)? == reclaim)
}

#[test]
#[ignore = "Stateright replays real snapshots, run with TMPDIR=/dev/shm"]
fn two_restarts() {
    let (visit, states) = StateRecorder::new_with_accessor();
    let checker = Recovery.checker().visitor(visit).spawn_bfs().join();
    assert!(checker.is_done());
    checker.assert_properties();
    let terminal: HashSet<_> = states().into_iter().filter(|s| s.restarted).collect();
    let original = terminal
        .iter()
        .filter(|s| {
            !s.prior.contains(&Prior::FailedInstall)
                && matches!(s.events.as_slice(), [(A, _), (B, _)])
        })
        .count();
    eprintln!(
        "{} unique states, {} terminal histories, {original} original",
        checker.unique_state_count(),
        terminal.len()
    );
    assert_eq!(original, 576);
    assert_eq!(terminal.len(), 2048);
}

const OP_LOCK: u32 = 12;

/// §15.1.9.4: a server "is not obliged" to reject a reclaim of a lock it does
/// not know (RECLAIM_BAD is optional), so an eligible client's reclaim is
/// granted. Pinned here as the documented choice (audit LK-56).
#[test]
fn lk_56_a_reclaim_of_a_lock_the_server_never_granted_is_accepted() -> Result<()> {
    boots(|path| {
        let first = server(path)?;
        for (_, name) in CLIENTS {
            let peer = confirm(&first, name, 1)?;
            peer.complete(&first)?;
            peer.open(&first, b"item")?;
        }
        drop(first);
        let second = server(path)?;
        let node = second.child(second.root_id(), b"item")?;
        // A write lock on [4, 7) and a read lock on [100, 101), never held.
        for ((_, name), (kind, offset, length)) in CLIENTS.into_iter().zip([(2, 4, 3), (1, 100, 1)])
        {
            let peer = confirm(&second, name, 1)?;
            let mut files = peer.files(&second)?;
            files.set(Handle::Real(node));
            let mut open = Output::default();
            open.words(&[0, 3, 0]);
            open.quad(0);
            open.opaque(name)?;
            open.words(&[0, 1, 0]); // OPEN4_NOCREATE, CLAIM_PREVIOUS
            let mut reply = Output::default();
            files.open(&mut Input(&open.0), &mut reply, Budget::UNLIMITED)?;
            let stateid = StateId::decode(&mut Input(&reply.0))?;
            let mut lock = Output::default();
            lock.words(&[kind, 1]);
            lock.quad(offset);
            lock.quad(length);
            lock.words(&[1, 0]);
            stateid.encode(&mut lock);
            lock.word(0);
            lock.quad(0);
            lock.opaque(name)?;
            files.operation(
                OP_LOCK,
                &mut Input(&lock.0),
                &mut Output::default(),
                Budget::UNLIMITED,
            )?;
        }
        Ok(())
    })
}

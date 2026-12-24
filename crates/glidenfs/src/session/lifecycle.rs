//! RFC 8881 §§18.35–37: session and client life cycles, as a client drives
//! them. A request a client cannot hold open is admitted on `Core` and left
//! running; State's clock is moved by the test.
use super::*;
use crate::status::{
    BAD_SESSION, CONN_NOT_BOUND_TO_SESSION, DELAY, FALSE_RETRY, INVAL, MISORDERED, NO_SPACE,
    NOTSUPP, STALE_CLIENT,
};
use crate::{
    core::{Admission, Running},
    lease::LEASE_SECONDS,
    testing::{AsSession, session_bytes},
    volume::Volume,
    xdr::Status,
};
use std::io;
use std::sync::atomic::AtomicBool;

/// A session ID as the wire carries it.
type Sid = [u8; 16];

/// The lease State keeps: one second more than the client is told (its clock
/// has whole seconds).
const LEASE: u64 = LEASE_SECONDS as u64 + 1;
const OP_DESTROY_CLIENTID: u32 = 57;

fn volume() -> Result<Volume> {
    Ok(Volume::new(std::path::Path::new("."))?)
}

fn export() -> Result<Export> {
    crate::testing::export(volume()?)
}

/// An export whose clock only the test moves.
fn frozen() -> Result<Export> {
    let export = export()?;
    export.core.freeze_for_test();
    Ok(export)
}

/// EXCHANGE_ID for the owner "client": (client, sequence, flags).
fn exchange(export: &Export, verifier: u64, flags: u32) -> Result<(ClientId, u32, u32)> {
    let mut arg = Output::default();
    arg.quad(verifier);
    arg.opaque(b"client")?;
    arg.words(&[flags, 0, 0]);
    let mut reply = Output::default();
    export.exchange(&arg.0, &mut reply)?;
    let mut x = Input(&reply.0);
    Ok((ClientId(x.quad()?), x.word()?, x.word()?))
}

/// CREATE_SESSION asking both channels for `channel`, with an AUTH_NONE
/// callback offer under `program`.
fn create_shaped(
    export: &Export,
    client: ClientId,
    seq: u32,
    channel: [u32; 6],
    program: u32,
    bindings: &mut Bindings,
) -> Result<Sid> {
    let mut arg = Output::default();
    arg.quad(client.0);
    arg.words(&[seq, 0]);
    let [request, response, cached, ops, slots, rdma] = channel;
    for _ in 0..2 {
        arg.words(&[0, request, response, cached, ops, slots, rdma]);
    }
    arg.words(&[program, 1, 0]);
    let mut reply = Output::default();
    export.create_session(&arg.0, &mut reply, bindings)?;
    Ok(Input(&reply.0).fixed()?)
}

fn create_on(
    export: &Export,
    client: ClientId,
    seq: u32,
    cached: u32,
    bindings: &mut Bindings,
) -> Result<Sid> {
    create_shaped(
        export,
        client,
        seq,
        [8192, 8192, cached, 128, 8, 0],
        123,
        bindings,
    )
}

fn create(export: &Export, client: ClientId, seq: u32) -> Result<Sid> {
    create_on(export, client, seq, 8192, &mut Bindings::default())
}

/// Whether `session` is still there.
fn alive(export: &Export, session: Sid) -> bool {
    export.client_of(session).is_ok()
}

/// SEQUENCE `serial` on `slot` of `session`, admitted and left to the caller.
fn arrive(export: &Export, session: Sid, slot: u32, serial: u32, request: &[u8]) -> Admission {
    let identity = match export.core.identity(request) {
        Ok(identity) => identity,
        Err(status) => return Admission::Refused(status),
    };
    export.core.admit(
        glidenfs_state::Arrival {
            conn: Bindings::default().conn(),
            caller: caller(&test_principal(), None),
            identity,
            bytes: request.len() + 80,
            ops: 2,
            sequence: Some(glidenfs_state::Sequence {
                session: AsSession::id(session),
                slot,
                serial,
                cache: true,
                highest_granted: u32::MAX,
                refuse_run: None,
            }),
        },
        |_| None,
    )
}

fn run_of(admission: Admission) -> Result<Running> {
    match admission {
        Admission::Run(running, _) => Ok(running),
        Admission::Refused(status) => Err(status),
        Admission::Replay { .. } | Admission::Uncached(_) => Err(BAD_XDR),
    }
}

fn refusal_of(admission: Admission) -> Option<Status> {
    match admission {
        Admission::Refused(status) => Some(status),
        _ => None,
    }
}

// Kept: its NOTSUPP arm needs an integrity-protected (krb5i) connection, which the in-process harness lacks; the INVAL arm is nfs::tests::lifecycle_wire::cl_ssv_requires_both_algorithm_lists_and_a_window.
#[test]
fn ssv_requires_both_algorithm_lists_and_a_window_even_with_integrity() -> Result<()> {
    for (hashes, ciphers, window) in [(0, 1, 4), (1, 0, 4), (1, 1, 0), (1, 1, 4)] {
        let mut args = Output::default();
        args.words(&[2, 0, 0]);
        for count in [hashes, ciphers] {
            args.word(count);
            if count == 1 {
                args.opaque(&[6, 1, 42])?;
            }
        }
        args.words(&[window, 0]); // zero requested handles is legal
        let mut x = Input(&args.0);
        let offer = StateProtection::read(&mut x)?;
        x.end()?;
        if hashes == 0 || ciphers == 0 || window == 0 {
            assert_eq!(offer.validate(true), Err(INVAL));
        } else {
            // Structural validation succeeded. Negotiation remains unsupported.
            assert_eq!(offer.validate(true), Err(NOTSUPP));
        }
    }
    Ok(())
}

// Kept: its //= type=test annotation is the Duvet grant link verify/duvet/test_audit.py and evidence.py GRANT_TESTS pin by name; its wire twin is nfs::tests::lifecycle_wire::cs_a_session_declines_persistence_even_when_requested.
#[test]
fn create_session_declines_persistence_even_when_requested() -> Result<()> {
    let export = export()?;
    let (client, ..) = exchange(&export, 1, 0)?;
    let offer = |seq, flags| -> Result<u32> {
        let mut arg = Output::default();
        arg.quad(client.0);
        arg.words(&[seq, flags]);
        for _ in 0..2 {
            arg.words(&[0, 8192, 8192, 8192, 16, 1, 0]);
        }
        arg.words(&[123, 1, 0]);
        let mut reply = Output::default();
        export.create_session(&arg.0, &mut reply, &mut Bindings::default())?;
        let mut result = Input(&reply.0);
        result.take(16)?;
        assert_eq!(result.word()?, seq);
        Ok(result.word()?)
    };
    //= rfc8881.txt#section-18.36.3
    //= type=test
    //# If the server does not or cannot
    //# provide a persistent reply cache, the server MUST NOT set
    //# CREATE_SESSION4_FLAG_PERSIST in the field csr_flags.
    for (seq, asked) in [(1, 1), (2, 3), (3, 0)] {
        assert_eq!(offer(seq, asked)? & 1, 0, "asked {asked}");
    }
    Ok(())
}

// A session that ended leaves nothing behind: no record, no callback channel,
// and a replayed CREATE_SESSION associates the connection only while the
// session lives. The connection a CREATE_SESSION was replayed on is associated
// too (§2.10.3.1), so DESTROY_SESSION is accepted from it (§18.37.3).
#[test]
fn reconnect_and_churn_do_not_retain_destroyed_sessions() -> Result<()> {
    let export = export()?;
    let (client, ..) = exchange(&export, 1, 0)?;
    let mut original = Bindings::default();
    let mut reconnected = Bindings::default();
    for batch in 0..4 {
        let mut ids = Vec::new();
        for i in 1..=256 {
            let seq = batch * 256 + i;
            let id = create_on(&export, client, seq, 256, &mut original)?;
            for link in [&mut reconnected, &mut original] {
                assert_eq!(create_on(&export, client, seq, 256, link)?, id);
            }
            ids.push(id);
        }
        for (i, &id) in ids.iter().enumerate() {
            let link = if i.is_multiple_of(2) {
                &mut original
            } else {
                &mut reconnected
            };
            export.destroy_session(id, link)?;
        }
        assert_eq!(export.census().1, 0);
        assert!(
            ids.iter()
                .all(|&id| export.core.backchannels.get(AsSession::id(id)).is_none())
        );
        let mut fresh = Bindings::default();
        let stale = create_on(&export, client, (batch + 1) * 256, 256, &mut fresh)?;
        assert_eq!(Some(&stale), ids.last());
        assert!(fresh.fore.is_empty());
        assert_eq!(
            export.destroy_session(stale, &mut fresh),
            Err(BAD_SESSION),
            "a replay revives nothing"
        );
    }
    let id = create_on(&export, client, 1025, 256, &mut original)?;
    assert_eq!(
        export.destroy_session(id, &mut Bindings::default()),
        Err(CONN_NOT_BOUND_TO_SESSION),
        "a connection that carried nothing"
    );
    Ok(())
}

// §18.36.4 and §15.1.1.3: a new incarnation cannot replace a client with a
// request running (DELAY); the retry with the same csa_sequence runs again.
#[test]
fn delayed_replacement_preserves_old_session_and_replays_error() -> Result<()> {
    let export = export()?;
    let (old, ..) = exchange(&export, 1, 0)?;
    let first = create(&export, old, 1)?;
    let running = export.hold_slot(first, 0, 1)?;
    let (next, ..) = exchange(&export, 2, 0)?;
    assert_eq!(create(&export, next, 1), Err(DELAY));
    assert_eq!(export.client_of(first)?, old);
    drop(running);
    let second = create(&export, next, 1)?;
    assert_eq!(export.client_of(second)?, next);
    assert_eq!(export.client_of(first), Err(BAD_SESSION));
    // Once a session exists, a replay of that sequence returns it (§18.36.4).
    assert_eq!(create(&export, next, 1)?, second);
    Ok(())
}

#[test]
fn a_delayed_create_session_does_not_consume_its_sequence() -> Result<()> {
    let export = export()?;
    let (old, ..) = exchange(&export, 1, 0)?;
    let first = create(&export, old, 1)?;
    let running = export.hold_slot(first, 0, 1)?;
    let (next, ..) = exchange(&export, 2, 0)?;
    assert_eq!(create(&export, next, 1), Err(DELAY));
    // The slot is unchanged, so skipping ahead is still misordered.
    assert_eq!(create(&export, next, 2), Err(MISORDERED));
    drop(running);
    create(&export, next, 1)?;
    Ok(())
}

// RFC 8881 §2.10.6.2: a retry gets DELAY only while the original runs. One
// that never finishes spent its sequence ID and cached no reply.
#[test]
fn an_execution_that_never_finishes_leaves_an_uncached_retryable_slot() -> Result<()> {
    let export = export()?;
    let (client, ..) = exchange(&export, 1, 0)?;
    let session = create(&export, client, 1)?;
    let running = run_of(arrive(&export, session, 0, 1, b"req"))?;
    assert_eq!(
        refusal_of(arrive(&export, session, 0, 1, b"req")),
        Some(DELAY)
    );
    // The error path of the caller drops the request unfinished.
    drop(running);
    assert!(matches!(
        arrive(&export, session, 0, 1, b"req"),
        Admission::Uncached(_)
    ));
    assert_eq!(
        refusal_of(arrive(&export, session, 0, 1, b"other")),
        Some(FALSE_RETRY)
    );
    run_of(arrive(&export, session, 0, 2, b"next"))?;
    Ok(())
}

// §2.10.6.1: two copies of one request racing for a slot execute once, and
// each slot then replays its own reply.
#[test]
fn concurrent_slots_admit_one_execution_each_then_replay_their_own_error() -> Result<()> {
    let export = export()?;
    let (client, ..) = exchange(&export, 1, 0)?;
    let session = create(&export, client, 1)?;
    let pending = std::sync::Barrier::new(16);
    std::thread::scope(|scope| -> Result<()> {
        let jobs: Vec<_> = (0..16_u32)
            .map(|job| {
                let (export, pending) = (&export, &pending);
                scope.spawn(move || -> Result<bool> {
                    let slot = job / 2;
                    let request = slot.to_be_bytes();
                    let admission = arrive(export, session, slot, 1, &request);
                    // No winner can complete until both contenders for every
                    // slot have been through admission.
                    pending.wait();
                    match admission {
                        Admission::Run(running, _) => {
                            export
                                .core
                                .complete(running, Some(request.as_slice().into()));
                            Ok(true)
                        }
                        Admission::Refused(status) if status == DELAY => Ok(false),
                        _ => Err(MISORDERED),
                    }
                })
            })
            .collect();
        let mut jobs = jobs.into_iter();
        while let Some(first) = jobs.next() {
            let second = jobs.next().ok_or(MISORDERED)?;
            assert_ne!(
                // discard: a panicked job's payload is not an error value
                first.join().map_err(|_| MISORDERED)??,
                // discard: a panicked job's payload is not an error value
                second.join().map_err(|_| MISORDERED)??
            );
        }
        Ok(())
    })?;
    for slot in 0..8_u32 {
        let request = slot.to_be_bytes();
        let Admission::Replay { reply, .. } = arrive(&export, session, slot, 1, &request) else {
            return Err(MISORDERED);
        };
        assert_eq!(&*reply, request.as_slice());
    }
    Ok(())
}

// §8.3: a client with a request running is not expired, and its lease runs
// from the last reply.
#[test]
fn expiry_retires_the_whole_client_only_after_the_last_reply() -> Result<()> {
    let export = frozen()?;
    let (client, ..) = exchange(&export, 1, 0)?;
    let a = create(&export, client, 1)?;
    let b = create(&export, client, 2)?;
    let pending = export.hold_slot(a, 0, 1)?;
    let replay = export.hold_slot(b, 0, 1)?;
    export.core.run_to_for_test(LEASE);
    assert!(alive(&export, b));
    drop(replay);
    export.core.run_to_for_test(LEASE * 2);
    assert!(alive(&export, a));
    drop(pending);
    export.core.run_to_for_test(LEASE * 3 - 1);
    assert!(alive(&export, b));
    export.core.run_to_for_test(LEASE * 3);
    assert!(!alive(&export, a));
    assert!(!alive(&export, b));
    assert_eq!(create(&export, client, 3), Err(STALE_CLIENT));
    Ok(())
}

// §2.10.6.1.2 and §8.3: a refused SEQUENCE renews nothing, and an
// unconfirmed client goes with its lease.
#[test]
fn failed_sequence_and_unconfirmed_clients_do_not_pin_capacity() -> Result<()> {
    let export = frozen()?;
    let (client, ..) = exchange(&export, 1, 0)?;
    let a = create(&export, client, 1)?;
    let (unconfirmed, ..) = exchange(&export, 2, 0)?;
    export.core.step_clock_for_test(LEASE - 1);
    assert_eq!(export.hold_slot(a, 0, 5).err(), Some(MISORDERED));
    export.core.run_to_for_test(LEASE);
    assert!(!alive(&export, a));
    assert_eq!(create(&export, unconfirmed, 1), Err(STALE_CLIENT));
    Ok(())
}

/// Fails the socket write, and destroys the client from inside it when
/// `leaving`.
struct Broken<'a> {
    export: &'a Export,
    session: Sid,
    attempted: bool,
    leaving: Option<ClientId>,
}

impl Broken<'_> {
    fn leave(&self, client: ClientId) -> Result<()> {
        let mut bindings = Bindings::default();
        self.export.bind(&mut bindings, self.session, 1)?;
        self.export.destroy_session(self.session, &mut bindings)?;
        self.export.lone(
            &mut bindings,
            OP_DESTROY_CLIENTID,
            &client.0.to_be_bytes(),
            &mut Output::default(),
        )
    }
}

impl io::Write for Broken<'_> {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        self.attempted = true;
        if let Some(client) = self.leaving {
            assert_eq!(self.leave(client), Ok(()));
        }
        Err(io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// The request is complete, its lease renewed and its slot free before its
// reply is written. The last pass is RFC 8881 §18.50.3: "If there are
// sessions (both idle and non-idle), opens, locks, delegations, layouts,
// and/or wants (Section 18.49) associated with the unexpired lease of the
// client ID, the server MUST return NFS4ERR_CLIENTID_BUSY." A reply still
// being written is none of these: once its session is destroyed, so can the
// client ID be.
#[test]
fn failed_writes_and_cached_replies_renew_through_the_socket_write() -> Result<()> {
    let export = frozen()?;
    let (client, ..) = exchange(&export, 1, 0)?;
    let session = create(&export, client, 1)?;
    // AUTH_SYS, empty machine and group list. LOOKUPP has no filehandle,
    // so successful SEQUENCE is followed by an operation error.
    let mut req = Output::default();
    req.words(&[
        0, 1, 0, 2, 100003, 4, 1, 1, 20, 0, 0, 1000, 1000, 0, 0, 0, 0, 1, 2, 53,
    ]);
    req.0.extend_from_slice(&session);
    req.words(&[1, 0, 7, 1, 16]);
    req.patch(
        0,
        // discard: TryFromIntError carries no information; the size is the caller's
        0x8000_0000 | u32::try_from(req.0.len() - 4).map_err(|_| BAD_XDR)?,
    )?;
    for (at, leaving) in [(10, None), (20, None), (30, Some(client))] {
        export.core.run_to_for_test(at);
        let mut broken = Broken {
            export: &export,
            session,
            attempted: false,
            leaving,
        };
        let result = crate::rpc::connection(
            req.0.as_slice(),
            &mut broken,
            &export,
            &AtomicBool::new(false),
        );
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(io::ErrorKind::BrokenPipe)
        );
        assert!(broken.attempted);
        if leaving.is_some() {
            assert_eq!(export.census(), (0, 0));
        } else {
            assert_eq!(export.renewed(session), Some(at));
        }
    }
    Ok(())
}

/// CREATE_SESSION asking for 16 fore and 47 back slots: the session and the
/// fore and back slots granted.
fn offered_session(
    export: &Export,
    client: ClientId,
    seq: u32,
    fore_slots: u32,
    bindings: &mut Bindings,
) -> Result<(Sid, u32, u32)> {
    let mut args = Output::default();
    args.quad(client.0);
    args.words(&[seq, 0]);
    for slots in [fore_slots, 47] {
        args.words(&[0, 69632, 69632, 2128, 35, slots, 0]);
    }
    args.words(&[123, 1, 0]);
    let mut response = Output::default();
    export.create_session(&args.0, &mut response, bindings)?;
    let mut r = Input(&response.0);
    let id = r.fixed()?;
    r.take(8 + 16)?;
    assert_eq!(r.word()?, 16);
    let fore = r.word()?;
    r.take(4 + 16)?;
    assert_eq!(r.word()?, 35);
    let back = r.word()?;
    r.take(4)?;
    r.end()?;
    Ok((id, fore, back))
}

// §18.36.4: a full export answers NOSPC, the answer is the CREATE_SESSION
// slot's cached result, and a destroyed session's space serves the next one.
#[test]
fn replay_space_is_reserved_only_once_and_cached_failure_survives_reuse() -> Result<()> {
    let export = crate::testing::export_with_replay(volume()?, 2 * session_bytes(16))?;
    let (client, ..) = exchange(&export, 1, 0)?;
    let mut link = Bindings::default();
    let mut ids = Vec::new();
    for seq in 1..=2 {
        let result = offered_session(&export, client, seq, 16, &mut link)?;
        assert_eq!((result.1, result.2), (16, 47));
        assert_eq!(
            offered_session(&export, client, seq, 16, &mut link)?,
            result
        );
        ids.push(result.0);
    }
    assert_eq!(
        offered_session(&export, client, 3, 16, &mut link),
        Err(NO_SPACE)
    );
    export.destroy_session(*ids.first().ok_or(BAD_SESSION)?, &mut link)?;
    assert_eq!(
        offered_session(&export, client, 3, 16, &mut link),
        Err(NO_SPACE),
        "the cached answer"
    );
    assert_eq!(offered_session(&export, client, 4, 16, &mut link)?.1, 16);
    Ok(())
}

// A new incarnation of a client replaces the old one's session, so it needs no
// more room than that session holds: on a full export it is granted once the
// old one is idle.
#[test]
fn replacement_waits_for_a_live_session_then_reuses_the_exact_budget() -> Result<()> {
    let export = crate::testing::export_with_replay(volume()?, session_bytes(1))?;
    let mut link = Bindings::default();
    let (first, ..) = exchange(&export, 1, 0)?;
    let (id, 1, _) = offered_session(&export, first, 1, 1, &mut link)? else {
        return Err(NO_SPACE);
    };
    let running = export.hold_slot(id, 0, 1)?;
    let (next, ..) = exchange(&export, 2, 0)?;
    assert_eq!(offered_session(&export, next, 1, 1, &mut link), Err(DELAY));
    assert!(alive(&export, id));
    drop(running);
    // DELAY did not consume csa_sequenceid 1 (RFC 8881 §15.1.1.3).
    assert_eq!(offered_session(&export, next, 1, 1, &mut link)?.1, 1);
    assert!(!alive(&export, id));
    Ok(())
}

// SQ16, SL26, CB27. RFC 8881 2.10.6.2: with no connection bound to the
// session's backchannel "the server MUST indicate that the session has no
// backchannel by setting the SEQ4_STATUS_CB_PATH_DOWN_SESSION flag bit in the
// response to the next SEQUENCE" (18.46.3: it "remains set on all SEQUENCE
// responses of the session until a connection is associated with the
// session's a backchannel"). The client-wide CB_PATH_DOWN (0x1) is set too,
// since the client then has no operational path at all.
#[test]
fn losing_the_only_back_connection_sets_cb_path_down_session_until_one_is_bound() -> Result<()> {
    let export = export()?;
    let (client, ..) = exchange(&export, 1, 0)?;
    let session = create(&export, client, 1)?;
    let flags_at = |serial: u32| -> Result<u32> {
        let mut call = Output::default();
        call.words(&[0, 1, 1, 53]);
        call.0.extend_from_slice(&session);
        call.words(&[serial, 0, 0, 0]);
        let mut reply = Output::default();
        crate::nfs::compound(
            &mut Input(&call.0),
            &mut reply,
            &export,
            &mut crate::nfs::Call::new(call.0.len() + 64, &mut Bindings::default()),
        )?;
        let mut x = Input(&reply.0);
        assert_eq!(x.word()?, 0);
        // Tag, result count, SEQUENCE and its status, session and four words.
        x.take(4 + 4 + 8 + 16 + 16)?;
        Ok(x.word()?)
    };
    let path_down = callback::CB_PATH_DOWN_SESSION;
    assert_eq!(flags_at(1)? & path_down, 0, "never bound");
    let flush = |link: &mut Bindings| {
        link.back
            .flush(&mut Output::default(), &mut io::sink())
            // discard: test fixture
            .map_err(|_| BAD_XDR)
    };
    let mut first = Bindings::default();
    export.bind(&mut first, session, 2)?;
    flush(&mut first)?;
    drop(first);
    for serial in 2..5 {
        let flags = flags_at(serial)?;
        assert_eq!(flags & path_down, path_down, "SEQUENCE {serial}");
        assert_eq!(
            flags & callback::CB_PATH_DOWN,
            callback::CB_PATH_DOWN,
            "client-wide, SEQUENCE {serial}"
        );
    }
    let mut second = Bindings::default();
    export.bind(&mut second, session, 2)?;
    assert_eq!(flags_at(5)? & path_down, 0, "rebound");
    Ok(())
}

// §8.4.3: a lapsed client whose record cannot be withdrawn from disk is not
// let back in.
#[test]
fn failed_withdrawal_keeps_expired_sessions_out_of_admission() -> Result<()> {
    let path = std::env::temp_dir().join(format!(
        "glidenfs-expire-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&path)?;
    let result = (|| {
        let mut export = export()?;
        export.recover_from(&path)?;
        export.core.freeze_for_test();
        let (client, ..) = exchange(&export, 1, 0)?;
        let session = create(&export, client, 1)?;
        let done = export.hold_slot(session, 0, 1)?;
        export.core.complete(done, None);
        let staging = path.join(".glidenfs-clients.tmp");
        if staging.try_exists()? {
            std::fs::remove_file(&staging)?;
        }
        std::fs::create_dir(&staging)?;
        export.core.run_to_for_test(1000);
        assert!(export.hold_slot(session, 0, 2).is_err());
        export.core.run_to_for_test(2000);
        assert!(export.hold_slot(session, 0, 2).is_err());
        Ok(())
    })();
    std::fs::remove_dir_all(path)?;
    result
}

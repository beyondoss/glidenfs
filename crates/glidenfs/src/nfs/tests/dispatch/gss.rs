//! Kerberos connections run requests side by side, like any other (RFC 2203,
//! RFC 8881 §2.10.6). Real loopback TCP and the production `tcp_connection`;
//! the client half is written from RFC 2203 §5.3 against libgssapi and shares
//! no encoder with the server. Run under the disposable realm:
//! `bash verify/kerberos.sh cargo test -p glidenfs --features krb5i,fixture dispatch::gss`.
use super::*;
use crate::rpc::krb5i::Acceptor;
use libgssapi::{
    context::{ClientCtx, CtxFlags, SecurityContext},
    name::Name,
    oid::{GSS_MECH_KRB5, GSS_NT_KRB5_PRINCIPAL},
};

const SERVICE: &str = "nfs/localhost@GLIDENFS.TEST";
/// RFC 2203 §5: `rpc_gss_service_t`.
const NONE: u32 = 1;
const INTEGRITY: u32 = 2;
const PRIVACY: u32 = 3;
const SERVICES: [u32; 3] = [NONE, INTEGRITY, PRIVACY];
/// RFC 2203 §5: `rpc_gss_proc_t`.
const DATA: u32 = 0;
const DESTROY: u32 = 3;
/// RFC 2203 §5.3.3.3: the two `auth_stat` values it adds.
const CREDPROBLEM: u32 = 13;
const CTXPROBLEM: u32 = 14;
const LARGE: u32 = 256 * 1024;

/// An established context, from the client's side.
struct Context {
    ctx: ClientCtx,
    handle: [u8; 16],
}

fn context(f: &Fixture) -> Result<Context> {
    let target = Name::new(SERVICE.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL))
        .map_err(std::io::Error::other)?;
    let want = CtxFlags::GSS_C_INTEG_FLAG | CtxFlags::GSS_C_MUTUAL_FLAG | CtxFlags::GSS_C_CONF_FLAG;
    let mut ctx = ClientCtx::new(None, target, want, Some(GSS_MECH_KRB5));
    let handle = f
        .export
        .integrity
        .as_ref()
        .ok_or_else(|| std::io::Error::other("no acceptor"))?
        .adopt_for_test(&mut ctx)?;
    Ok(Context { ctx, handle })
}

/// A Kerberos export that accepts all three services.
fn kerberos() -> Result<Fixture> {
    let mut f = Fixture::new()?;
    let services = glidenfs_kernels::admission::Services {
        none: true,
        integrity: true,
        privacy: true,
    };
    f.export.integrity = Some(Acceptor::new(SERVICE, "alice@GLIDENFS.TEST")?.accept(services)?);
    Ok(f)
}

fn put(out: &mut Vec<u8>, words: &[u32]) {
    out.extend(words.iter().flat_map(|w| w.to_be_bytes()));
}

fn put_opaque(out: &mut Vec<u8>, bytes: &[u8]) {
    put(out, &[u32::try_from(bytes.len()).unwrap_or(u32::MAX)]);
    out.extend_from_slice(bytes);
    out.extend(std::iter::repeat_n(0, bytes.len().wrapping_neg() & 3));
}

impl Context {
    /// The record (mark included) of one call: the header and its MIC (RFC
    /// 2203 §5.3.1), then `args` as the service protects them (§5.3.2).
    fn record(
        &mut self,
        (xid, seq): (u32, u32),
        (control, service): (u32, u32),
        args: &[u8],
    ) -> Result<Vec<u8>> {
        let mut call = Vec::new();
        let procedure = u32::from(control == DATA);
        put(&mut call, &[xid, 0, 2, 100_003, 4, procedure, 6]);
        let mut cred = Vec::new();
        put(&mut cred, &[1, control, seq, service]);
        put_opaque(&mut cred, &self.handle);
        put_opaque(&mut call, &cred);
        let mic = self.ctx.get_mic(&call).map_err(std::io::Error::other)?;
        put(&mut call, &[6]);
        put_opaque(&mut call, &mic);
        if control == DATA {
            let mut body = seq.to_be_bytes().to_vec();
            body.extend_from_slice(args);
            match service {
                NONE => call.extend_from_slice(args),
                INTEGRITY => {
                    put_opaque(&mut call, &body);
                    let tag = self.ctx.get_mic(&body).map_err(std::io::Error::other)?;
                    put_opaque(&mut call, &tag);
                }
                _ => {
                    let wrapped = self.ctx.wrap(true, &body).map_err(std::io::Error::other)?;
                    put_opaque(&mut call, &wrapped);
                }
            }
        }
        let mut record = Vec::new();
        put(
            &mut record,
            &[0x8000_0000 | u32::try_from(call.len()).unwrap_or(0)],
        );
        record.extend(call);
        Ok(record)
    }

    /// Check an accepted, successful reply to (`xid`, `seq`): the verifier
    /// is the MIC of the sequence number (§5.3.3.2) and the results are
    /// protected as the call's service says. The procedure's results.
    fn open(&mut self, reply: &[u8], (xid, seq): (u32, u32), service: u32) -> Result<Vec<u8>> {
        let mut x = Input(reply);
        let head = [x.word()?, x.word()?, x.word()?, x.word()?];
        assert_eq!(head, [xid, 1, 0, 6], "not accepted: {reply:02x?}");
        let verifier = x.opaque(400)?;
        self.ctx
            .verify_mic(&seq.to_be_bytes(), verifier)
            .map_err(std::io::Error::other)?;
        assert_eq!(x.word()?, 0, "accept_stat");
        let data = match service {
            NONE => return Ok(x.0.to_vec()),
            INTEGRITY => {
                let data = x.opaque(usize::MAX)?;
                let tag = x.opaque(400)?;
                self.ctx
                    .verify_mic(data, tag)
                    .map_err(std::io::Error::other)?;
                data.to_vec()
            }
            _ => {
                let wrapped = x.opaque(usize::MAX)?;
                // RFC 4121 §4.2.2: the Sealed flag.
                assert_eq!(wrapped.get(2).map(|flags| flags & 2), Some(2));
                self.ctx
                    .unwrap(wrapped)
                    .map_err(std::io::Error::other)?
                    .to_vec()
            }
        };
        x.end()?;
        assert_eq!(data.get(..4), Some(&seq.to_be_bytes()[..]), "seq_num");
        Ok(data[4..].to_vec())
    }
}

/// COMPOUND4args: SEQUENCE on `slot` at `serial`, then `ops`.
fn compound(
    f: &Fixture,
    session: SessionId,
    (slot, serial): (u32, u32),
    ops: &[&[u32]],
) -> Result<Vec<u8>> {
    let mut x = f.steps(session, serial, ops)?;
    x.patch(36, slot)?;
    x.patch(40, slot)?;
    Ok(x.0)
}

fn record(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut mark = [0; 4];
    stream.read_exact(&mut mark)?;
    let mut body = vec![0; (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize];
    stream.read_exact(&mut body)?;
    Ok(body)
}

/// COMPOUND4res status and the status of SEQUENCE.
fn statuses(results: &[u8]) -> Result<(u32, u32)> {
    let mut x = Input(results);
    let status = x.word()?;
    x.opaque(16)?;
    let _count = x.word()?;
    let _op = x.word()?;
    Ok((status, x.word()?))
}

fn xid_of(reply: &[u8]) -> Result<u32> {
    Ok(Input(reply).word()?)
}

/// Hold the operations of every request of `session` on slot 0 until the
/// gate opens, counting the requests that run.
fn hold_slot_zero(
    session: SessionId,
    gate: &Arc<Gate>,
    runs: &Arc<AtomicUsize>,
) -> impl Drop + use<> {
    let (gate, runs) = (Arc::clone(gate), Arc::clone(runs));
    seam::arm_before_operations(crate::testing::AsSession::id(session), move |slot, _| {
        runs.fetch_add(1, Ordering::SeqCst);
        if slot == 0 {
            gate.wait(WAIT);
        }
        Box::new(())
    })
}

/// RFC 2203 §5.2.3.1: "The server will accept "seq_window" requests at a
/// time, and these may be out of order." Under every service a request held
/// in its operations does not stop the next one, whose reply arrives first
/// and verifies under its own sequence number.
///
/// RFC 2203 §5.3.3.1: "If the server determines that it has already seen a
/// sequence number within the window, the request is silently discarded."
/// The held call, sent again byte for byte, gets no reply at all.
#[test]
fn two_requests_of_one_kerberos_connection_overlap_and_a_replay_is_dropped() -> Result<()> {
    let f = kerberos()?;
    let mut gss = context(&f)?;
    let mut seq = 0;
    for service in SERVICES {
        let session = session_with(&f, 4, 8192)?;
        let (gate, runs) = (Arc::new(Gate::default()), Arc::new(AtomicUsize::new(0)));
        let _hold = hold_slot_zero(session, &gate, &runs);
        let _release = gate.opens_on_drop();
        serve(&f, 4, |client, _, _| {
            let (held, next, last) = (seq + 1, seq + 2, seq + 3);
            seq += 3;
            let first = gss.record(
                (1, held),
                (DATA, service),
                &compound(&f, session, (0, 1), &[ON_A_WORKER])?,
            )?;
            let mut wire = first.clone();
            wire.extend_from_slice(&first);
            wire.extend(gss.record(
                (2, next),
                (DATA, service),
                &compound(&f, session, (1, 1), &[ON_A_WORKER])?,
            )?);
            client.write_all(&wire)?;
            let reply = record(client)?;
            assert_eq!(xid_of(&reply)?, 2, "service {service}: {reply:02x?}");
            assert_eq!(statuses(&gss.open(&reply, (2, next), service)?)?, (0, 0));
            gate.open();
            let reply = record(client)?;
            assert_eq!(statuses(&gss.open(&reply, (1, held), service)?)?, (0, 0));
            // Nothing was sent for the replay: the next reply is the next call's.
            client.write_all(&gss.record(
                (3, last),
                (DATA, service),
                &compound(&f, session, (2, 1), &[ON_A_WORKER])?,
            )?)?;
            let reply = record(client)?;
            assert_eq!(statuses(&gss.open(&reply, (3, last), service)?)?, (0, 0));
            assert_eq!(runs.load(Ordering::SeqCst), 3, "service {service}");
            Ok(())
        })?;
    }
    Ok(())
}

/// How a context ends while a request made under it runs.
#[derive(Clone, Copy, Debug)]
enum Ending {
    Destroyed,
    Expired,
}

/// RFC 2203 §5.3.3.3: "due to resource constraints, the server may destroy a
/// context prematurely ... The server rejects the request, with the reason
/// RPCSEC_GSS_CREDPROBLEM", and "if security credentials become stale while
/// in use (due to ticket expiry in the case of the Kerberos V5 mechanism, for
/// example), the failures which result cause the RPCSEC_GSS_CTXPROBLEM reason
/// to be returned. In these cases also, the client must refresh the context,
/// and retry the request."
///
/// The request that was running is denied, not answered under a context that
/// is gone. Its retry under a new context (a new RPC sequence number, the
/// same slot and sequence ID) gets the cached reply, protected anew, and the
/// operations ran once (RFC 8881 §2.10.6.1).
#[test]
fn a_context_that_ends_while_a_request_runs_denies_it_and_the_retry_replays() -> Result<()> {
    for ending in [Ending::Destroyed, Ending::Expired] {
        for service in SERVICES {
            let f = kerberos()?;
            let mut old = context(&f)?;
            let session = session_caching(&f, 4, 8192, 4096)?;
            let (gate, runs) = (Arc::new(Gate::default()), Arc::new(AtomicUsize::new(0)));
            let _hold = hold_slot_zero(session, &gate, &runs);
            let _release = gate.opens_on_drop();
            let mut args = compound(&f, session, (0, 1), &[ON_A_WORKER])?;
            // sa_cachethis, after the session, sequence and two slot words:
            // the retry is answered from the slot.
            args[44..48].copy_from_slice(&1_u32.to_be_bytes());
            serve(&f, 4, |client, _, _| {
                client.write_all(&old.record((1, 1), (DATA, service), &args)?)?;
                let deadline = Instant::now() + WAIT;
                while runs.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(1));
                }
                let reason = match ending {
                    Ending::Destroyed => {
                        client.write_all(&old.record((2, 2), (DESTROY, service), &[])?)?;
                        let reply = record(client)?;
                        assert_eq!(xid_of(&reply)?, 2, "{ending:?} {service}");
                        CREDPROBLEM
                    }
                    Ending::Expired => {
                        let acceptor = f.export.integrity.as_ref();
                        acceptor
                            .ok_or_else(|| std::io::Error::other("no acceptor"))?
                            .expire_for_test(&old.handle)?;
                        CTXPROBLEM
                    }
                };
                gate.open();
                let reply = record(client)?;
                let mut x = Input(&reply);
                let words = [x.word()?, x.word()?, x.word()?, x.word()?, x.word()?];
                assert_eq!(words, [1, 1, 1, 1, reason], "{ending:?} {service}");
                x.end()?;
                let mut new = context(&f)?;
                client.write_all(&new.record((3, 1), (DATA, service), &args)?)?;
                let reply = record(client)?;
                let results = new.open(&reply, (3, 1), service)?;
                assert_eq!(statuses(&results)?, (0, 0), "{ending:?} {service}");
                assert_eq!(runs.load(Ordering::SeqCst), 1, "{ending:?} {service}");
                Ok(())
            })?;
        }
    }
    Ok(())
}

/// RFC 8881 §18.36.3 lets the server lower a channel's sizes; a Kerberos
/// export grants 256 KiB and headers. A READ that needs a large buffer comes
/// back whole and verifies under every service.
#[test]
fn a_large_read_comes_back_whole_under_every_service() -> Result<()> {
    let f = kerberos()?;
    let data: Vec<u8> = (0..LARGE)
        .map(|n| n.to_le_bytes()[0] ^ n.to_le_bytes()[2])
        .collect();
    fs::write(f.root.join("big"), &data)?;
    let mut gss = context(&f)?;
    let session = session_with(&f, 4, LARGE + 4096)?;
    let [root, v000, name] = file(b"big");
    let read = [25, 0, 0, 0, 0, 0, 0, LARGE];
    serve(&f, 4, |client, _, _| {
        for (n, service) in (1..).zip(SERVICES) {
            let args = compound(&f, session, (0, n), &[&root, &v000, &name, &read])?;
            client.write_all(&gss.record((n, n), (DATA, service), &args)?)?;
            let reply = record(client)?;
            let results = gss.open(&reply, (n, n), service)?;
            assert_eq!(statuses(&results)?, (0, 0), "service {service}");
            let body = results
                .len()
                .checked_sub(data.len())
                .ok_or_else(|| std::io::Error::other(format!("short: {} bytes", results.len())))?;
            assert_eq!(results[body..], data[..], "service {service}");
        }
        Ok(())
    })
}

/// A revocation is acknowledged when `drained` (ARCHITECTURE.md, "trusted
/// controller": "replies already admitted have left"). A reply queued behind a
/// client that does not read has not left.
#[test]
fn a_revoked_grant_drains_only_after_the_queued_replies_have_left() -> Result<()> {
    const REQUESTS: u32 = 8;
    const SIZE: u32 = 65536;
    let f = kerberos()?;
    fs::write(f.root.join("big"), vec![7; SIZE as usize])?;
    let mut gss = context(&f)?;
    let session = session_with(&f, REQUESTS, SIZE + 4096)?;
    let runs = Arc::new(AtomicUsize::new(0));
    let _count = count_runs(session, &runs);
    let [root, v000, name] = file(b"big");
    let read = [25, 0, 0, 0, 0, 0, 0, SIZE];
    serve(&f, 4, |client, server, staff| {
        narrow(client, server)?;
        for n in 0..REQUESTS {
            let args = compound(&f, session, (n, 1), &[&root, &v000, &name, &read])?;
            client.write_all(&gss.record((n + 1, n + 1), (DATA, INTEGRITY), &args)?)?;
        }
        let deadline = Instant::now() + WAIT;
        while (runs.load(Ordering::SeqCst) < REQUESTS as usize || staff.busy() != 0)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(runs.load(Ordering::SeqCst), REQUESTS as usize);
        let grant = &f
            .export
            .integrity
            .as_ref()
            .ok_or_else(|| std::io::Error::other("no acceptor"))?
            .grant;
        grant.revoke();
        assert!(!grant.drained(), "drained with replies still queued");
        for _ in 0..REQUESTS {
            record(client)?;
        }
        let deadline = Instant::now() + WAIT;
        while !grant.drained() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(grant.drained(), "every reply has left");
        Ok(())
    })
}

/// RFC 2203 §5.3.3.4.2: the results of an integrity call are signed after
/// they exist. With a request waiting behind it, a READ whose reply is to be
/// protected leaves the reader, which goes on verifying; one with nothing to
/// protect stays where reads stay.
#[test]
fn a_read_to_be_signed_leaves_the_reader_when_another_waits() -> Result<()> {
    for (service, on_a_worker) in [(NONE, false), (INTEGRITY, true), (PRIVACY, true)] {
        let f = kerberos()?;
        fs::write(f.root.join("big"), vec![7; 4096])?;
        let mut gss = context(&f)?;
        let session = session_caching(&f, 4, 8192, 4096)?;
        let workers = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _seen = {
            let workers = Arc::clone(&workers);
            seam::arm_before_operations(crate::testing::AsSession::id(session), move |slot, _| {
                if let Ok(mut seen) = workers.lock() {
                    let worker = std::thread::current().name() == Some(WORKER_NAME);
                    seen.push((slot, worker));
                }
                Box::new(())
            })
        };
        let [root, v000, name] = file(b"big");
        let read = [25, 0, 0, 0, 0, 0, 0, 4096];
        serve(&f, 4, |client, _, _| {
            let mut wire = Vec::new();
            for slot in 0..2 {
                let args = compound(&f, session, (slot, 1), &[&root, &v000, &name, &read])?;
                wire.extend(gss.record((slot + 1, slot + 1), (DATA, service), &args)?);
            }
            client.write_all(&wire)?;
            record(client)?;
            record(client)?;
            Ok(())
        })?;
        let seen = workers.lock().map(|seen| seen.clone()).unwrap_or_default();
        let first = seen.iter().find(|(slot, _)| *slot == 0);
        assert_eq!(
            first,
            Some(&(0, on_a_worker)),
            "service {service}: {seen:?}"
        );
    }
    Ok(())
}

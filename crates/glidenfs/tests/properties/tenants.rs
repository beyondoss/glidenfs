//! Tenant isolation over the wire (verify/isolation-design.md M1-M4): one
//! process serves two exports on two loopback listeners. Each test is
//! tenant A trying to see or change what tenant B sees, as a client of B's
//! listener or by exhausting a per-export budget, and names the audit rows it
//! closes. Tenant B is the victim and must behave as if A did not exist.
use super::wire::{Client, Dec, Enc, How, StateId, nfs};
use super::{Res, check};
use std::{
    ffi::OsString,
    path::PathBuf,
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// Two exports served by one process, owned by one test: the listener port
/// and root of each. A test that exhausts a per-export budget (the two cap
/// tests below) would otherwise leave it exhausted for every test that shares
/// the exports, so which test saw DELAY depended on thread scheduling.
///
/// Only one `Pair` runs at a time. `serve_until` reserves 64 MiB of the
/// process-wide 512 MiB replay budget for every export it serves
/// (`session/space.rs` `Partition::new`) and refuses to start when the budget
/// is gone ("insufficient process replay budget"). The shared server takes
/// one export; four concurrent pairs made the ninth export fail, so a fourth
/// two-export test could not start the shared server. Serialising pairs, and
/// joining the server on drop so its reservation is returned before the next
/// pair starts, keeps the process at three exports however many tests there are.
struct Pair {
    exports: [(u16, PathBuf); 2],
    stop: &'static AtomicBool,
    thread: Option<std::thread::JoinHandle<std::io::Result<()>>>,
    _turn: MutexGuard<'static, ()>,
}

static ONE_PAIR: Mutex<()> = Mutex::new(());

impl Pair {
    fn start(test: &str) -> Res<Self> {
        let turn = ONE_PAIR.lock().unwrap_or_else(PoisonError::into_inner);
        // Both probes stay open until both ports are chosen, so the two
        // exports cannot be handed the same port.
        let probe = || std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string());
        let (first, second) = (probe()?, probe()?);
        let port_of = |l: &std::net::TcpListener| {
            l.local_addr().map(|a| a.port()).map_err(|e| e.to_string())
        };
        let (port_a, port_b) = (port_of(&first)?, port_of(&second)?);
        let one = |side: &str, port: u16| -> Res<(u16, PathBuf)> {
            let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("glidenfs-{test}-{side}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("v000")).map_err(|e| e.to_string())?;
            Ok((port, root))
        };
        let exports = [one("a", port_a)?, one("b", port_b)?];
        drop((first, second));
        let mut args: Vec<OsString> = Vec::new();
        for (port, root) in &exports {
            args.extend([
                "127.0.0.1".into(),
                port.to_string().into(),
                root.clone().into(),
                "127.0.0.1".into(),
            ]);
        }
        let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let thread = std::thread::spawn(move || glidenfs::serve_until(&args, stop));
        let mut pair = Self {
            exports,
            stop,
            thread: Some(thread),
            _turn: turn,
        };
        for (port, _) in &pair.exports {
            let up = (0..400).any(|_| {
                std::net::TcpStream::connect(("127.0.0.1", *port)).is_ok() || {
                    std::thread::sleep(Duration::from_millis(25));
                    false
                }
            });
            if !up {
                // Say why: the server's own error, not a bare timeout.
                let why = match pair.thread.take().filter(|t| t.is_finished()) {
                    Some(t) => format!("serve_until returned {:?}", t.join()),
                    None => "no error from serve_until".to_string(),
                };
                return Err(format!("an export never accepted a connection: {why}"));
            }
        }
        Ok(pair)
    }

    fn client(&self, export: usize, owner: &str) -> Res<Client> {
        let (port, root) = self.exports.get(export).ok_or("no such export")?;
        Client::on(*port, root.clone(), 4, owner.as_bytes())
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// RFC 8881 §4.1 (a file handle is "a server-assigned identifier... for a
/// file system object" valid on its own server) and §15.1.2.1: NFS4ERR_STALE
/// is the answer for a handle the server does not recognise. RFC 8881
/// §2.10.6.1: the slot table belongs to the session, and a session id the
/// server did not create is NFS4ERR_BADSESSION (§15.1.9.2). So tenant A's
/// handle, presented on tenant B's listener, is STALE for every operation that
/// would read or authorise (ACCESS, OPEN, READ, GETATTR), and tenant A's
/// session id replayed on B returns no cached reply. Closes ST-O27, R-02,
/// NR-34 (cross-tenant half) and SL23 (cross-tenant half); the intra-export
/// principal half of SL23 is a lead decision.
#[test]
fn tenant_a_handles_and_sessions_mean_nothing_on_tenant_b() {
    check(|| {
        let pair = Pair::start("handles")?;
        let mut a = pair.client(0, "iso-a")?;
        let mut b = pair.client(1, "iso-b")?;
        let secret = a.open(1, 0, b"iso-a-owner", How::Create(b"secret"))?;
        let probes: [(&str, u32, Vec<u32>); 3] = [
            ("ACCESS", nfs::ACCESS, vec![0x3f]),
            ("GETATTR", nfs::GETATTR, vec![1, 1 << 1]),
            ("READ", nfs::READ, vec![0, 0, 0, 0, 0, 0, 16]),
        ];
        for (label, op, args) in probes {
            for fh in [&secret.fh, &a.dir] {
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH).opaque(fh).word(op).words(&args);
                let got = Dec(&b.run(&ops, 2)?.rest).op(nfs::PUTFH)?;
                if got != nfs::STALE {
                    return Err(format!("{label} on tenant A's handle gave {got} on B"));
                }
            }
        }
        // The same OPEN by name on A's directory handle reaches nothing.
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&a.dir);
        ops.words(&[nfs::OPEN, 0, 1, 0])
            .quad(b.clientid)
            .opaque(b"x");
        ops.words(&[0, 0]).opaque(b"secret");
        let got = Dec(&b.run(&ops, 2)?.rest).op(nfs::PUTFH)?;
        if got != nfs::STALE {
            return Err(format!("OPEN through A's directory handle gave {got} on B"));
        }
        // A's session id on B's listener: BADSESSION and no reply bytes.
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&secret.fh);
        let first = a.run(&ops, 1)?;
        let own = a.seq.first().copied().unwrap_or(0);
        let a_session = a.session;
        b.session = a_session;
        let replay = b.call(0, (own, 0, 0, true), &ops, 1)?;
        if replay.sequence != nfs::BADSESSION || !replay.rest.is_empty() {
            return Err(format!("replaying A's slot on B gave {}", replay.sequence));
        }
        if first.sequence != nfs::OK {
            return Err("A's own request failed".to_string());
        }
        Ok(())
    });
}

/// RFC 8881 §2.10.8.3 (session hijacking): with SP4_NONE state protection,
/// BIND_CONN_TO_SESSION and DESTROY_SESSION name a session by its ID alone
/// and need no principal, so the only protection is that an ID the server did
/// not issue is NFS4ERR_BADSESSION (§15.1.9.2: "the specified session ID is
/// unknown to the server"; the sentence is §15.1.9.2's, not §2.10.8.3's). So
/// tenant A's session ID, offered to tenant B's listener in
/// BIND_CONN_TO_SESSION and DESTROY_SESSION, is BADSESSION and A's session
/// survives; the neighbours of
/// A's ID (every byte flipped in turn, ID plus one, all zeros) are BADSESSION
/// on A's own export; and ten sessions of one export share no 8-byte prefix,
/// which a counter or a clock would. Closes SS19.
#[test]
fn a_session_id_is_not_guessable_and_means_nothing_on_another_export() {
    const BIND_CONN_TO_SESSION: u32 = 41;
    check(|| {
        let pair = Pair::start("sessionids")?;
        let mut a = pair.client(0, "sid-a")?;
        let mut b = pair.client(1, "sid-b")?;
        let status = |c: &mut Client, op: u32, id: &[u8; 16]| -> Res<u32> {
            let mut ops = Enc::default();
            ops.word(op).fixed(id);
            if op == BIND_CONN_TO_SESSION {
                ops.words(&[3, 0]);
            }
            let conn = c.conns.first_mut().ok_or("no connection")?;
            let reply = conn.compound(&ops, 1)?;
            Dec(&reply.results).op(op)
        };
        for op in [BIND_CONN_TO_SESSION, nfs::DESTROY_SESSION] {
            let got = status(&mut b, op, &a.session)?;
            if got != nfs::BADSESSION {
                return Err(format!("op {op} with A's session on B gave {got}"));
            }
        }
        let mut guesses: Vec<[u8; 16]> = vec![[0; 16]];
        for i in 0..16 {
            let mut flipped = a.session;
            if let Some(byte) = flipped.get_mut(i) {
                *byte ^= 1;
            }
            guesses.push(flipped);
        }
        let mut next = u128::from_be_bytes(a.session).wrapping_add(1).to_be_bytes();
        guesses.push(next);
        next = u128::from_be_bytes(a.session).wrapping_sub(1).to_be_bytes();
        guesses.push(next);
        for guess in &guesses {
            for op in [BIND_CONN_TO_SESSION, nfs::DESTROY_SESSION] {
                let got = status(&mut a, op, guess)?;
                if got != nfs::BADSESSION {
                    return Err(format!("op {op} with guessed id {guess:02x?} gave {got}"));
                }
            }
        }
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&a.dir);
        if a.run(&ops, 1)?.sequence != nfs::OK {
            return Err("A's session did not survive the guesses".to_string());
        }
        let mut prefixes = std::collections::HashSet::new();
        let mut keep = Vec::new();
        for i in 0..10 {
            let c = pair.client(0, &format!("sid-many-{i}"))?;
            let prefix: [u8; 8] = c.session.first_chunk().copied().ok_or("short id")?;
            if !prefixes.insert(prefix) {
                return Err("two sessions share an 8-byte ID prefix".to_string());
            }
            keep.push(c);
        }
        Ok(())
    });
}

/// RFC 8881 §18.16.4: OPEN may "return NFS4ERR_DELAY" when the server cannot
/// grant now; §2.10.6.2 and §15.1.1.3: DELAY is a retry-later answer. A
/// per-export cap on open state is therefore a legal refusal, but only for
/// the export that exhausted it. Tenant A opens until refused; tenant B's
/// OPEN, which scans only B's state under B's mutexes, still succeeds. Closes
/// ST-O38 (cap per export, not per process) and ST-T14 (the O(n*m) scan is
/// bounded by the per-export cap and never runs over another tenant's state).
#[test]
fn an_export_at_its_open_cap_leaves_the_other_export_its_opens() {
    check(|| {
        let pair = Pair::start("open-cap")?;
        let mut a = pair.client(0, "cap-a")?;
        let mut b = pair.client(1, "cap-b")?;
        let mut held = 0_u32;
        let refused = loop {
            let name = format!("f{held}");
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(&a.dir);
            ops.words(&[nfs::OPEN, 0, 1, 0]).quad(a.clientid);
            ops.opaque(name.as_bytes());
            ops.words(&[1, 0, 2, 0, 2, 4, 0o600, 0])
                .opaque(name.as_bytes());
            let done = a.run(&ops, 2)?;
            let mut d = Dec(&done.rest);
            d.ok(nfs::PUTFH)?;
            let status = d.op(nfs::OPEN)?;
            if status != nfs::OK {
                break status;
            }
            held += 1;
            if held > 2000 {
                return Err("tenant A was never refused".to_string());
            }
        };
        if refused != nfs::DELAY {
            return Err(format!("A's open past the cap gave {refused}, not DELAY"));
        }
        let mine = b.open(1, 0, b"cap-b-owner", How::Create(b"mine"))?;
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH)
            .opaque(&mine.fh)
            .words(&[nfs::CLOSE, 0])
            .stateid(StateId {
                seq: mine.id.seq,
                other: mine.id.other,
            });
        b.forget(mine.id.other);
        let closed = Dec(&b.run(&ops, 2)?.rest).op(nfs::PUTFH)?;
        if closed != nfs::OK {
            return Err(format!("B's PUTFH after A's exhaustion gave {closed}"));
        }
        Ok(())
    });
}

/// One LOCK of byte `at` by a new lock-owner named `name` (RFC 8881 §18.10.2
/// open_to_lock_owner4): the status of the LOCK operation.
fn lock_new_owner(c: &mut Client, open: &super::wire::Open, name: &str, at: u64) -> Res<u32> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH).opaque(&open.fh);
    ops.words(&[nfs::LOCK, 2, 0]).quad(at).quad(1);
    ops.word(1).word(0).stateid(open.id).word(0);
    ops.quad(c.clientid).opaque(name.as_bytes());
    let done = c.run(&ops, 2)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTFH)?;
    d.op(nfs::LOCK)
}

/// RFC 8881 §18.10.3: LOCK may return NFS4ERR_DELAY when the server cannot
/// record the lock now (§15.1.1.3, retry later). A per-export lock-owner
/// budget is therefore a legal refusal, but only for the export that spent
/// it. Tenant A creates lock-owners until refused; tenant B's first lock is
/// still granted. Closes TI-27 (and TI-26's sibling budget shape: a floor per
/// export however hard another export hammers).
#[test]
fn an_export_out_of_lock_owners_leaves_the_other_export_its_locks() {
    check(|| {
        let pair = Pair::start("lock-cap")?;
        let mut a = pair.client(0, "lock-a")?;
        let mut b = pair.client(1, "lock-b")?;
        let a_file = a.open(3, 0, b"lock-a-open", How::Create(b"f"))?;
        let mut granted = 0_u64;
        let refused = loop {
            let status = lock_new_owner(&mut a, &a_file, &format!("o{granted}"), granted)?;
            if status != nfs::OK {
                break status;
            }
            granted += 1;
            if granted > 5000 {
                return Err("tenant A was never refused".to_string());
            }
        };
        if refused != nfs::DELAY {
            return Err(format!(
                "A's lock-owner past the cap gave {refused}, not DELAY"
            ));
        }
        let b_file = b.open(3, 0, b"lock-b-open", How::Create(b"f"))?;
        let status = lock_new_owner(&mut b, &b_file, "mine", 0)?;
        if status != nfs::OK {
            return Err(format!("B's lock after A's exhaustion gave {status}"));
        }
        Ok(())
    });
}

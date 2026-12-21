//! Tenant isolation over the wire (verify/isolation-design.md M1-M4): one
//! process serves two exports on two loopback listeners. Each test is
//! tenant A trying to see or change what tenant B sees, as a client of B's
//! listener or by exhausting a per-export budget, and names the audit rows it
//! closes. Tenant B is the victim and must behave as if A did not exist.
use super::generators::model::{Probe, Turn};
use super::generators::{self as g};
use super::model::World;
use super::wire::{Client, Dec, Enc, Farm, How, StateId, nfs};
use super::{Res, check, settings};
use hegel::TestCase;
use std::sync::OnceLock;
use std::sync::{Mutex, MutexGuard, PoisonError};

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
    farm: Farm,
    _turn: MutexGuard<'static, ()>,
}

static ONE_PAIR: Mutex<()> = Mutex::new(());

impl Pair {
    fn start(test: &str) -> Res<Self> {
        let turn = ONE_PAIR.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(Self {
            farm: Farm::start(test, 2)?,
            _turn: turn,
        })
    }
}

impl std::ops::Deref for Pair {
    type Target = Farm;
    fn deref(&self) -> &Farm {
        &self.farm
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

// ----------------------------------------------------- generated histories

/// The two exports of the generated property, started once and never
/// stopped (the process exit ends them): a server per case would cost a
/// second a case. Their 128 MiB of the replay budget is held for the run, as
/// `Pair` holds it for a test.
fn duo() -> Res<&'static Farm> {
    static DUO: OnceLock<Res<Farm>> = OnceLock::new();
    DUO.get_or_init(|| Farm::start("duo", 2))
        .as_ref()
        .map_err(Clone::clone)
}

/// The operations a probe runs behind a PUTFH, and their arguments.
const HANDLE_PROBES: [(u32, &[u32]); 3] = [
    (nfs::ACCESS, &[0x3f]),
    (nfs::GETATTR, &[1, 1, 1 << 1]),
    (nfs::READ, &[0, 0, 0, 0, 0, 0, 16]),
];

const BIND_CONN_TO_SESSION: u32 = 41;

/// Tenant `from` presents what it was given to the other tenant's listener,
/// as a client of that tenant: every one of them is refused, as in
/// `tenant_a_handles_and_sessions_mean_nothing_on_tenant_b`.
fn probe(worlds: &mut [World; 2], from: usize, probe: Probe) -> Res<()> {
    let to = 1 - from;
    match probe {
        Probe::Handle { file, op } => {
            let fh = worlds.get(from).ok_or("tenant")?.handle(file);
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(&fh);
            let label = if let Some((code, args)) = HANDLE_PROBES.get(op) {
                ops.word(*code).words(args);
                *code
            } else {
                // OPEN by name through the other tenant's directory handle.
                let id = worlds.get_mut(to).ok_or("tenant")?.client(0)?.clientid;
                ops.words(&[nfs::OPEN, 0, 1, 0]).quad(id).opaque(b"x");
                ops.words(&[0, 0]).opaque(b"n0");
                nfs::OPEN
            };
            let victim = worlds.get_mut(to).ok_or("tenant")?.client(0)?;
            let got = Dec(&victim.run(&ops, 2)?.rest).op(nfs::PUTFH)?;
            if got != nfs::STALE {
                return Err(format!(
                    "operation {label} on tenant {from}'s handle gave {got} on {to}"
                ));
            }
        }
        Probe::Session { op } => {
            let id = worlds.get_mut(from).ok_or("tenant")?.client(0)?.session;
            let victim = worlds.get_mut(to).ok_or("tenant")?.client(0)?;
            let status = if op == 0 {
                // The id in SEQUENCE: no reply, and nothing cached.
                let own = victim.session;
                let next = victim.seq.first().copied().unwrap_or(0);
                victim.session = id;
                let reply = victim.call(0, (next, 0, 0, true), &Enc::default(), 0);
                victim.session = own;
                let reply = reply?;
                if !reply.rest.is_empty() {
                    return Err("a foreign session id returned results".to_string());
                }
                reply.sequence
            } else {
                let mut ops = Enc::default();
                if op == 1 {
                    ops.word(nfs::DESTROY_SESSION).fixed(&id);
                } else {
                    ops.word(BIND_CONN_TO_SESSION).fixed(&id).words(&[3, 0]);
                }
                let conn = victim.conns.first_mut().ok_or("connection")?;
                let code = if op == 1 {
                    nfs::DESTROY_SESSION
                } else {
                    BIND_CONN_TO_SESSION
                };
                Dec(&conn.compound(&ops, 1)?.results).op(code)?
            };
            if status != nfs::BADSESSION {
                return Err(format!("tenant {from}'s session id gave {status} on {to}"));
            }
        }
    }
    Ok(())
}

/// Tenant isolation (RFC 8881 §2.10.6.1 for sessions, §4.1 and §15.1.2.1 for
/// handles; design rows M1-M4 of verify/isolation-design.md): two tenants
/// with the same client identities, the same names and the same sequence of
/// operations each behave as the model of its own state says, whatever the
/// other does between their steps, and every id one tenant presents on the
/// other's listener is refused. A mismatch in tenant B after a step of tenant
/// A is the leak: B's directory, sizes, bytes, share modes and lock conflicts
/// are audited after every turn.
#[hegel::test(settings())]
fn tenants_never_see_each_other(tc: TestCase) {
    let history = tc.draw(g::model::tenant_history());
    check(|| {
        let duo = duo()?;
        let make = |t: usize| move |c: usize| duo.client(t, &format!("tenant-client-{c}"));
        let mut worlds = [World::new(make(0))?, World::new(make(1))?];
        for (i, turn) in history.iter().enumerate() {
            let at = |e: String| format!("turn {i} {turn:?}: {e}");
            match turn {
                Turn::Act { tenant, step } => {
                    worlds
                        .get_mut(*tenant)
                        .ok_or("tenant")?
                        .step(step)
                        .map_err(at)?;
                }
                Turn::Probe { from, probe: p } => probe(&mut worlds, *from, *p).map_err(at)?,
            }
            for world in &mut worlds {
                world
                    .audit()
                    .map_err(|e| format!("turn {i} {turn:?}: audit: {e}"))?;
            }
        }
        for world in &mut worlds {
            world.finish()?;
        }
        duo.alive()
    });
}

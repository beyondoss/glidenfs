//! RFC 2203 v1. A listener permits a set of 1 to 64 machine principals;
//! [`admission::admit`] decides when a context completes. Contexts belong to
//! that export, independently of TCP connections.
use crate::{
    nfs::Call,
    server::Export,
    xdr::{Input, Output, Status},
};
use glidenfs_kernels::admission::{self, Decision, Evidence, Flavor, Grant};
use libgssapi::{
    context::{CtxFlags, SecurityContext, ServerCtx},
    credential::{Cred, CredUsage},
    name::Name,
    oid::{GSS_MECH_KRB5, GSS_NT_KRB5_PRINCIPAL, OidSet},
};
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
const GSS: u32 = 6;
const INTEGRITY: u32 = 2;
const DATA: u32 = 0;
const INIT: u32 = 1;
const CONTINUE: u32 = 2;
const DESTROY: u32 = 3;
const WINDOW: u32 = u64::BITS;
const MAX_CONTEXTS: usize = 64;
const IDLE_CONTEXT: Duration = Duration::from_secs(180);
const MAX_TOKEN: usize = 65536;
type Handle = [u8; 16];

enum Failure {
    BadCred,
    Rejected,
    BadVerifier,
    Credential,
    Context,
    Weak,
    Silent,
}
impl From<Status> for Failure {
    fn from(_: Status) -> Self {
        Self::BadCred
    }
}
type Result<T> = std::result::Result<T, Failure>;

#[derive(Default)]
struct Window {
    high: u32,
    seen: u64,
}

impl Window {
    // The header MIC must have succeeded before moving the window.
    fn record(&mut self, seq: u32) -> Result<()> {
        if seq >= 0x8000_0000 {
            return Err(Failure::Context);
        }
        if seq > self.high {
            self.seen = self.seen.checked_shl(seq - self.high).unwrap_or(0);
            self.high = seq;
        }
        let bit = 1_u64.checked_shl(self.high - seq).ok_or(Failure::Silent)?;
        if self.seen & bit != 0 {
            return Err(Failure::Silent);
        }
        self.seen |= bit;
        Ok(())
    }
}

enum Phase {
    Negotiating,
    Active(Window),
    Closed,
}

struct Context {
    /// The transport peer that began this negotiation.
    source: Option<IpAddr>,
    gss: ServerCtx,
    phase: Phase,
    until: Instant,
    last_use: Instant,
    // RFC 8881 §18.36.3: callbacks use this context with their own sequence
    // numbers. One counter serves every back handle, so each handle's
    // numbers only increase.
    back_seq: u32,
}

/// The established context behind a callback. RFC 8881 §2.10.8.2: the
/// fore and back RPCSEC_GSS contexts share one GSS context. Every use
/// checks that the context is still active: revocation, DESTROY and
/// expiry end callbacks as they end the fore channel.
#[derive(Clone)]
pub(crate) struct Peer(Arc<Mutex<Context>>);

impl PartialEq for Peer {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for Peer {}
impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Peer")
    }
}

impl Peer {
    fn live<T>(&self, f: impl FnOnce(&mut Context) -> Option<T>) -> Option<T> {
        let mut ctx = self.0.lock().ok()?;
        if !matches!(ctx.phase, Phase::Active(_)) || Instant::now() >= ctx.until {
            return None;
        }
        f(&mut ctx)
    }

    pub(crate) fn is_live(&self) -> bool {
        self.live(|_| Some(())).is_some()
    }

    /// RFC 2203 §5: sequence numbers stop below 0x80000000.
    pub(crate) fn seq(&self) -> Option<u32> {
        self.live(|ctx| {
            let seq = ctx.back_seq;
            if seq >= 0x8000_0000 {
                return None;
            }
            ctx.back_seq += 1;
            Some(seq)
        })
    }

    pub(crate) fn mic(&self, message: &[u8]) -> Option<Vec<u8>> {
        self.live(|ctx| ctx.gss.get_mic(message).ok().map(|tag| tag.to_vec()))
    }

    pub(crate) fn verify(&self, message: &[u8], tag: &[u8]) -> bool {
        self.live(|ctx| ctx.gss.verify_mic(message, tag).ok())
            .is_some()
    }
}

pub(crate) struct Acceptor {
    pub(crate) grant: crate::server::control::Grant,
    service: Cred,
    target: Vec<u8>,
    admission: Grant,
    contexts: Mutex<HashMap<Handle, Arc<Mutex<Context>>>>,
}

fn principal(name: &str) -> io::Result<Name> {
    // The listener configuration accepts literal, fully qualified names.
    // Never let an escaped separator select a system default realm.
    if name.contains('\\')
        || name.chars().any(char::is_control)
        || !name
            .split_once('@')
            .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@'))
    {
        return Err(io::Error::other("expected an explicit Kerberos realm"));
    }
    Name::new(name.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL))
        .and_then(|n| n.canonicalize(Some(GSS_MECH_KRB5)))
        .map_err(io::Error::other)
}

/// Whether another context may start negotiating (before authentication).
/// A context whose lock is held is mid-step: it counts against the export,
/// not against any one source. Established contexts never count, so an INIT
/// cannot displace or starve them.
fn negotiation_room(table: &HashMap<Handle, Arc<Mutex<Context>>>, source: Option<IpAddr>) -> bool {
    let (mut export, mut mine) = (0, 0);
    for entry in table.values() {
        match entry.try_lock() {
            Ok(ctx) if matches!(ctx.phase, Phase::Negotiating) => {
                export += 1;
                mine += usize::from(ctx.source == source);
            }
            Err(_) => export += 1,
            Ok(_) => {}
        }
    }
    admission::may_negotiate(export, mine)
}

/// Close every entry, then empty the table, even when an entry is poisoned.
/// A poisoned context still reaches a callback `Peer`, so skipping it would
/// leave it `Active`. The first failure is returned after the sweep.
fn close_all<C>(
    table: &mut HashMap<Handle, Arc<Mutex<C>>>,
    close: impl Fn(&mut C),
) -> io::Result<()> {
    let mut first = None;
    for entry in table.values() {
        match entry.lock() {
            Ok(mut ctx) => close(&mut ctx),
            Err(_) => {
                first.get_or_insert_with(|| io::Error::other("context unavailable"));
            }
        }
    }
    table.clear();
    first.map_or(Ok(()), Err)
}

impl Acceptor {
    pub(crate) fn clear(&self) -> io::Result<()> {
        let mut table = self
            .contexts
            .lock()
            .map_err(|_| io::Error::other("context table unavailable"))?;
        // A callback holds its context beyond this table. Close it too.
        close_all(&mut table, |ctx| ctx.phase = Phase::Closed)
    }

    /// The live context a client's `gcbp_handle_from_server` names (RFC 8881 §18.33.3).
    pub(crate) fn peer(&self, handle: &[u8]) -> Option<Peer> {
        let peer = Peer(self.lookup(handle).ok()?);
        peer.is_live().then_some(peer)
    }
    /// `principals` is a comma-separated list of 1 to 64 explicit names.
    pub(crate) fn new(service: &str, principals: &str) -> io::Result<Self> {
        let principals = principals
            .split(',')
            .map(|p| {
                principal(p)?
                    .export()
                    .map(|n| n.to_vec())
                    .map_err(io::Error::other)
            })
            .collect::<io::Result<Vec<_>>>()?;
        if !(1..=64).contains(&principals.len()) {
            return Err(io::Error::other("expected 1 to 64 principals"));
        }
        let target = principal(service)?;
        let mechs = OidSet::singleton(GSS_MECH_KRB5).map_err(io::Error::other)?;
        let service = Cred::acquire(Some(&target), None, CredUsage::Accept, Some(&mechs))
            .map_err(io::Error::other)?;
        Ok(Self {
            grant: crate::server::control::Grant::default(),
            service,
            target: target.export().map_err(io::Error::other)?.to_vec(),
            admission: Grant::Krb5i { principals },
            contexts: Mutex::default(),
        })
    }
    fn lookup(&self, handle: &[u8]) -> Result<Arc<Mutex<Context>>> {
        let table = self.contexts.lock().map_err(|_| Failure::Context)?;
        table.get(handle).cloned().ok_or(Failure::Credential)
    }
    fn create(&self, source: Option<IpAddr>) -> Result<(Handle, Arc<Mutex<Context>>)> {
        let now = Instant::now();
        let mut table = self.contexts.lock().map_err(|_| Failure::Context)?;
        table.retain(|_, entry| {
            // Only recycle unused handles. A request can release the GSS
            // mutex while retaining an Arc through reply signing.
            Arc::strong_count(entry) > 1
                || entry.try_lock().is_ok_and(|ctx| {
                    !matches!(ctx.phase, Phase::Closed)
                        && now < ctx.until
                        && now.saturating_duration_since(ctx.last_use) < IDLE_CONTEXT
                })
        });
        let id = crate::session::random().map_err(|_| Failure::Context)?;
        if table.contains_key(&id) {
            return Err(Failure::Context);
        }
        if table.len() >= MAX_CONTEXTS || !negotiation_room(&table, source) {
            return Err(Failure::Rejected);
        }
        let ctx = Arc::new(Mutex::new(Context {
            source,
            gss: ServerCtx::new(Some(self.service.clone())),
            phase: Phase::Negotiating,
            until: now + Duration::from_secs(30),
            last_use: now,
            back_seq: 0,
        }));
        table.insert(id, Arc::clone(&ctx));
        Ok((id, ctx))
    }

    fn establish(
        &self,
        proc: u32,
        handle: &[u8],
        token: &[u8],
        source: Option<IpAddr>,
        out: &mut Output,
    ) -> Result<()> {
        let (id, context) = match proc {
            INIT if handle.is_empty() => self.create(source)?,
            CONTINUE => (
                handle.try_into().map_err(|_| Failure::BadCred)?,
                self.lookup(handle)?,
            ),
            _ => return Err(Failure::BadCred),
        };
        let mut ctx = context.lock().map_err(|_| Failure::Context)?;
        if !matches!(ctx.phase, Phase::Negotiating) || Instant::now() >= ctx.until {
            return Err(Failure::Credential);
        }
        // Fail closed even when a completed context fails a subsequent
        // identity check. Preserve the final mutual authentication token.
        ctx.phase = Phase::Closed;
        let reply = match ctx.gss.step(token, None) {
            Ok(token) => token,
            Err(error) => {
                // RFC 2203 §5.2.3.1. GSS negotiation failure is a result
                // of the NULL procedure, with a NULL verifier.
                out.words(&[0, 0, 0, 0, 0, error.major.bits(), error.minor, 0, 0]);
                return Ok(());
            }
        };
        let reply = reply.as_deref().unwrap_or_default();
        if reply.len() > MAX_TOKEN {
            return Err(Failure::Context);
        }
        let complete = ctx.gss.is_complete();
        if complete {
            let info = ctx.gss.info().map_err(|_| Failure::Context)?;
            if !info.open
                || info.local
                || info.mechanism != GSS_MECH_KRB5
                || !info
                    .flags
                    .contains(CtxFlags::GSS_C_INTEG_FLAG | CtxFlags::GSS_C_MUTUAL_FLAG)
                || info
                    .flags
                    .intersects(CtxFlags::GSS_C_ANON_FLAG | CtxFlags::GSS_C_DELEG_FLAG)
                || info.lifetime.is_zero()
                || *info.target_name.export().map_err(|_| Failure::BadCred)? != self.target
            {
                return Err(Failure::BadCred);
            }
            // A principal outside the grant is rejected exactly as an unknown
            // context is (RFC 2203 section 5.2.3.1): no oracle for the set.
            let source = info.source_name.export().map_err(|_| Failure::BadCred)?;
            let who = admission::admit(&self.admission, Evidence::Name(&source), Flavor::Gss);
            if !matches!(who, Decision::Admit(_)) {
                return Err(Failure::Rejected);
            }
            ctx.verifier(WINDOW, out)?;
            ctx.until = Instant::now() + info.lifetime.min(Duration::from_secs(3600));
            ctx.phase = Phase::Active(Window::default());
        } else {
            out.words(&[0, 0, 0, 0]);
            ctx.phase = Phase::Negotiating;
        }
        out.opaque(&id)?;
        out.words(&[u32::from(!complete), 0, WINDOW]);
        out.opaque(reply)?;
        Ok(())
    }

    pub(super) fn dispatch(
        &self,
        request: &[u8],
        out: &mut Output,
        export: &Export,
        call: &mut Call<'_>,
    ) -> bool {
        let result = self.authenticate(request, out, export, call);
        let reason = match result {
            Ok(()) => return true,
            Err(Failure::Silent) => return false,
            Err(Failure::BadCred) => 1,
            Err(Failure::Rejected) => 2,
            Err(Failure::BadVerifier) => 3,
            Err(Failure::Weak) => 5,
            Err(Failure::Credential) => 13,
            Err(Failure::Context) => 14,
        };
        out.0.truncate(12);
        out.words(&[1, 1, reason]);
        true
    }

    fn authenticate(
        &self,
        request: &[u8],
        out: &mut Output,
        export: &Export,
        call: &mut Call<'_>,
    ) -> Result<()> {
        let mut x = Input(request);
        x.take(8)?;
        if x.word()? != 2 {
            out.words(&[1, 0, 2, 2]);
            return Ok(());
        }
        let program = x.word()?;
        let version = x.word()?;
        let procedure = x.word()?;
        let flavor = x.word()?;
        let mut cred = Input(x.opaque(400)?);
        let header = request
            .get(..request.len() - x.0.len())
            .ok_or(Failure::BadCred)?;
        let verifier = x.word()?;
        let mic = x.opaque(400)?;
        if flavor == 0
            && procedure == 0
            && cred.0.is_empty()
            && verifier == 0
            && mic.is_empty()
            && x.0.is_empty()
        {
            out.words(&[0, 0, 0]);
            if program != 100003 {
                out.word(1)
            } else if version != 4 {
                out.words(&[2, 4, 4])
            } else {
                out.word(0)
            }
            return Ok(());
        }
        if flavor != GSS {
            return Err(Failure::Weak);
        }
        let rpc_version = cred.word()?;
        let control = cred.word()?;
        if rpc_version != 1 {
            return Err(if matches!(control, INIT | CONTINUE) {
                Failure::Rejected
            } else {
                Failure::BadCred
            });
        }
        let seq = cred.word()?;
        let service = cred.word()?;
        let handle = cred.opaque(16)?;
        cred.end()?;
        if matches!(control, INIT | CONTINUE) {
            if procedure != 0 || program != 100003 || version != 4 {
                return Err(Failure::BadCred);
            }
            if verifier != 0 || !mic.is_empty() {
                return Err(Failure::BadVerifier);
            }
            let token = x.opaque(MAX_TOKEN)?;
            x.end()?;
            return self
                .establish(control, handle, token, call.source, out)
                .map_err(|err| match err {
                    Failure::Credential | Failure::Context => Failure::Rejected,
                    other => other,
                });
        }
        if !matches!(control, DATA | DESTROY) || (control == DESTROY && procedure != 0) {
            return Err(Failure::BadCred);
        }
        if !matches!(service, 1..=3) {
            return Err(Failure::BadCred);
        }
        if service != INTEGRITY {
            return Err(Failure::Weak);
        }
        if verifier != GSS {
            return Err(Failure::BadVerifier);
        }
        let entry = self.lookup(handle)?;
        let mut ctx = entry.lock().map_err(|_| Failure::Context)?;
        if !matches!(ctx.phase, Phase::Active(_)) {
            return Err(Failure::Credential);
        }
        let now = Instant::now();
        if now.saturating_duration_since(ctx.last_use) >= IDLE_CONTEXT {
            ctx.phase = Phase::Closed;
            return Err(Failure::Credential);
        }
        if now >= ctx.until {
            ctx.phase = Phase::Closed;
            return Err(Failure::Context);
        }
        ctx.gss
            .verify_mic(header, mic)
            .map_err(|_| Failure::Credential)?;
        let Phase::Active(window) = &mut ctx.phase else {
            return Err(Failure::Credential);
        };
        window.record(seq)?;
        ctx.last_use = now;
        call.authenticated = true;
        call.trailer = ctx.verifier(seq, out)?;
        let status = out.0.len() - 4;
        if program != 100003 || version != 4 {
            out.0.truncate(status);
            if program != 100003 {
                out.word(1)
            } else {
                out.words(&[2, 4, 4])
            }
            return Ok(());
        }
        if control == DESTROY {
            x.end()?;
            ctx.phase = Phase::Closed;
            return Ok(());
        }
        let Ok(mut args) = ctx.arguments(x, seq) else {
            out.patch(status, 4)?;
            return Ok(());
        };
        // Avoid holding either GSS mutex during filesystem work.
        drop(ctx);
        out.words(&[0, seq]);
        let body = status + 8;
        let result = match procedure {
            0 => args.end(),
            1 => crate::nfs::compound(&mut args, out, export, call),
            _ => {
                out.0.truncate(status);
                out.word(3);
                return Ok(());
            }
        };
        if result.is_err() {
            out.0.truncate(status);
            out.word(4);
            return Ok(());
        }
        let bytes = out.0.get(body..).ok_or(Failure::Silent)?;
        let mut ctx = entry.lock().map_err(|_| Failure::Silent)?;
        let tag = ctx.gss.get_mic(bytes).map_err(|_| Failure::Silent)?;
        // MIT Kerberos uses a fixed MIC size for a given context.
        if tag.len().next_multiple_of(4) + 4 != call.trailer {
            return Err(Failure::Silent);
        }
        let length = u32::try_from(bytes.len()).map_err(|_| Failure::Silent)?;
        out.patch(body - 4, length)?;
        out.opaque(&tag)?;
        Ok(())
    }
}

impl Context {
    fn verifier(&mut self, value: u32, out: &mut Output) -> Result<usize> {
        let tag = self
            .gss
            .get_mic(&value.to_be_bytes())
            .map_err(|_| Failure::Context)?;
        if tag.len() > 400 {
            return Err(Failure::Context);
        }
        out.words(&[0, GSS]);
        out.opaque(&tag)?;
        out.word(0);
        Ok(4 + tag.len().next_multiple_of(4))
    }

    fn arguments<'a>(&mut self, mut x: Input<'a>, seq: u32) -> Result<Input<'a>> {
        let body = x.opaque(super::MAX_RECORD)?;
        let tag = x.opaque(MAX_TOKEN)?;
        x.end()?;
        self.gss
            .verify_mic(body, tag)
            .map_err(|_| Failure::Credential)?;
        let mut args = Input(body);
        if args.word()? != seq {
            return Err(Failure::Credential);
        }
        Ok(args)
    }
}

#[cfg(test)]
impl Acceptor {
    /// Run the handshake in process and register the result as an established context.
    pub(crate) fn adopt_for_test(
        &self,
        client: &mut libgssapi::context::ClientCtx,
    ) -> io::Result<Handle> {
        let mut server = ServerCtx::new(Some(self.service.clone()));
        let mut token: Option<Vec<u8>> = None;
        while let Some(out) = client
            .step(token.as_deref(), None)
            .map_err(io::Error::other)?
        {
            token = server
                .step(&out, None)
                .map_err(io::Error::other)?
                .map(|b| b.to_vec());
        }
        let (id, context) = self
            .create(None)
            .map_err(|_| io::Error::other("table full"))?;
        let mut ctx = context
            .lock()
            .map_err(|_| io::Error::other("context unavailable"))?;
        ctx.gss = server;
        ctx.until = Instant::now() + Duration::from_secs(3600);
        ctx.phase = Phase::Active(Window::default());
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn negotiating(source: Option<IpAddr>) -> Arc<Mutex<Context>> {
        let now = Instant::now();
        Arc::new(Mutex::new(Context {
            source,
            gss: ServerCtx::new(None),
            phase: Phase::Negotiating,
            until: now + Duration::from_secs(30),
            last_use: now,
            back_seq: 0,
        }))
    }

    fn established(source: Option<IpAddr>) -> Arc<Mutex<Context>> {
        let ctx = negotiating(source);
        if let Ok(mut c) = ctx.lock() {
            c.phase = Phase::Active(Window::default());
        }
        ctx
    }

    /// M4 / T2.2: one source stops at 4 negotiating contexts, the export at
    /// 16, and established contexts neither count nor are displaced.
    #[test]
    fn negotiation_is_capped_per_source_and_per_export_not_by_established() {
        let ip = |n: u8| Some(IpAddr::from([10, 0, 0, n]));
        let mut table: HashMap<Handle, Arc<Mutex<Context>>> = HashMap::new();
        let mut next = 0u8;
        let mut add = |table: &mut HashMap<Handle, Arc<Mutex<Context>>>, ctx| {
            next += 1;
            table.insert([next; 16], ctx);
        };
        for _ in 0..(MAX_CONTEXTS - 20) {
            add(&mut table, established(ip(200)));
        }
        for _ in 0..4 {
            assert!(negotiation_room(&table, ip(1)));
            add(&mut table, negotiating(ip(1)));
        }
        assert!(
            !negotiation_room(&table, ip(1)),
            "fifth INIT from one source"
        );
        assert!(
            negotiation_room(&table, ip(2)),
            "another source is unaffected"
        );
        assert!(negotiation_room(&table, None));
        for n in 2..=4 {
            for _ in 0..4 {
                add(&mut table, negotiating(ip(n)));
            }
        }
        assert!(!negotiation_room(&table, ip(5)), "export cap of 16");
    }

    #[test]
    fn only_explicit_realms_are_accepted() {
        assert!(principal("alice").is_err());
        assert!(principal(r"alice\@REALM").is_err());
        assert!(principal("alice@ONE@TWO").is_err());
        assert!(principal("alice@GLIDENFS.TEST").is_ok());
    }

    #[test]
    fn rpc_window_accepts_each_unseen_serial_in_range_once() {
        let mut w = Window::default();
        for seq in [0, 1, 4, 2, 3, 100, 37, 51, 0x7fff_ffff] {
            assert!(w.record(seq).is_ok());
            assert!(matches!(w.record(seq), Err(Failure::Silent)));
            if seq == 100 {
                assert!(matches!(w.record(36), Err(Failure::Silent)));
            }
        }
        assert!(matches!(w.record(0x8000_0000), Err(Failure::Context)));
    }

    #[test]
    fn clear_closes_every_context_even_past_a_poisoned_one() {
        let poisoned = Arc::new(Mutex::new(false));
        let p = poisoned.clone();
        let _ = std::thread::spawn(move || {
            let _g = p.lock();
            panic!("poison");
        })
        .join();
        let healthy: Vec<_> = (0..8).map(|_| Arc::new(Mutex::new(false))).collect();
        let mut table: HashMap<Handle, Arc<Mutex<bool>>> = HashMap::new();
        table.insert([0; 16], poisoned);
        for (i, h) in healthy.iter().enumerate() {
            table.insert([i as u8 + 1; 16], h.clone());
        }
        assert!(close_all(&mut table, |c| *c = true).is_err());
        assert!(table.is_empty());
        assert!(healthy.iter().all(|h| *h.lock().unwrap()));
    }
}

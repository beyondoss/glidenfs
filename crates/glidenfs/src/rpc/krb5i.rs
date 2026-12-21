//! RFC 2203 v1. A listener permits a set of 1 to 64 machine principals;
//! [`admission::admit`] decides when a context completes. Contexts belong to
//! that export, independently of TCP connections.
//! All three Kerberos services are implemented: krb5 (authentication, RFC
//! 2203 §5.3.2.1), krb5i (integrity, §5.3.2.2) and krb5p (privacy, §5.3.2.3).
//! Which of them an export accepts is the grant's `Services`, judged per call by
//! `admission::judge` (glidenfs_kernels::admission).
use super::{AUTH_BODY_MAX, GARBAGE_ARGS, NFS_PROGRAM, NFS_VERSION, PROC_UNAVAIL};
use crate::{
    nfs::Call,
    server::{Counted, Export, Slot},
    xdr::{Input, Output, Status},
};
use glidenfs_kernels::admission::{self, Decision, Evidence, Flavor, Grant, Principal};
use glidenfs_kernels::admission::{INTEGRITY, NONE, PRIVACY, Services, Verdict};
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
    sync::{Arc, Mutex, TryLockError},
    time::{Duration, Instant},
};
const GSS: u32 = 6;
const DATA: u32 = 0;
const INIT: u32 = 1;
const CONTINUE: u32 = 2;
const DESTROY: u32 = 3;
const WINDOW: u32 = u64::BITS;
const MAX_CONTEXTS: usize = admission::CONTEXTS_PER_EXPORT;
const IDLE_CONTEXT: Duration = Duration::from_secs(180);
const MAX_TOKEN: usize = 65536;
type Handle = [u8; 16];

/// Test seam: change a token the mechanism produced before the code that
/// guards its shape sees it. The real mechanism never produces a token that
/// trips these guards, so a test cannot reach them any other way.
#[cfg(test)]
mod seam {
    use std::cell::Cell;

    #[derive(Clone, Copy, PartialEq)]
    pub(super) enum Token {
        /// The privacy wrap of a reply's results.
        Wrap,
        /// The MIC that verifies a reply.
        Verifier,
    }

    thread_local! {
        static ARMED: Cell<Option<(Token, fn(&mut Vec<u8>))>> = const { Cell::new(None) };
    }

    /// Change the next `which` token this thread's server produces, then disarm.
    pub(super) fn arm(which: Token, change: fn(&mut Vec<u8>)) {
        ARMED.with(|armed| armed.set(Some((which, change))));
    }

    pub(super) fn apply(which: Token, token: &[u8]) -> Vec<u8> {
        let mut token = token.to_vec();
        if let Some((armed, change)) = ARMED.with(Cell::get) {
            if armed == which {
                ARMED.with(|armed| armed.set(None));
                change(&mut token);
            }
        }
        token
    }
}

enum Failure {
    BadCred,
    /// The request did not decode. It answers like `BadCred` and keeps the
    /// decoder's status, so a count names the cause.
    Malformed(Status),
    Rejected,
    BadVerifier,
    Credential,
    Context,
    Weak,
    Silent,
}
impl From<Status> for Failure {
    fn from(status: Status) -> Self {
        Self::Malformed(status)
    }
}

impl Failure {
    /// The `auth_stat` the peer is answered with (RFC 5531 §9, RFC 2203 §5.3.3.3).
    /// `Silent` sends no reply.
    fn reason(&self) -> Option<u32> {
        match self {
            Self::Silent => None,
            Self::BadCred | Self::Malformed(_) => Some(1),
            Self::Rejected => Some(2),
            Self::BadVerifier => Some(3),
            Self::Weak => Some(5),
            Self::Credential => Some(13),
            Self::Context => Some(14),
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(status) => write!(f, "malformed ({status:?})"),
            Self::BadCred => f.write_str("bad credential"),
            Self::Rejected => f.write_str("rejected"),
            Self::BadVerifier => f.write_str("bad verifier"),
            Self::Weak => f.write_str("weak"),
            Self::Credential => f.write_str("credential problem"),
            Self::Context => f.write_str("context problem"),
            Self::Silent => f.write_str("silent"),
        }
    }
}
type Result<T> = std::result::Result<T, Failure>;

/// A server-side fault, not a peer's mistake: report the source error and
/// fail the call with `failure`.
fn fault<E: std::fmt::Display>(what: &'static str, failure: Failure) -> impl FnOnce(E) -> Failure {
    move |error| {
        crate::server::report(format_args!("krb5i {what}: {error}"));
        failure
    }
}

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
    /// Who completed the negotiation, issued by the admission kernel.
    principal: Option<Arc<Principal>>,
    gss: ServerCtx,
    phase: Phase,
    until: Instant,
    last_use: Instant,
    // RFC 8881 §18.36.3: callbacks use this context with their own sequence
    // numbers. One counter serves every back handle, so each handle's
    // numbers only increase.
    back_seq: u32,
    // GSS_C_CONF_FLAG was established: privacy is possible.
    conf: bool,
    /// The place this context holds in its principal's cap while established.
    /// Released when the context closes, however it closes.
    established: Option<Slot<Vec<u8>>>,
}

impl Context {
    fn close(&mut self) {
        self.phase = Phase::Closed;
        self.established = None;
    }
}

/// The established context behind a callback. RFC 8881 §2.10.8.2: the
/// fore and back RPCSEC_GSS contexts share one GSS context. Every use
/// checks that the context is still active: revocation, DESTROY and
/// expiry end callbacks as they end the fore channel.
#[derive(Clone)]
pub(crate) struct Peer(Arc<Mutex<Context>>);

// Nothing in a server build compares or prints a Peer: only the tests that
// assert on a session's callback security do, so the impls exist for them.
#[cfg(test)]
impl PartialEq for Peer {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
#[cfg(test)]
impl Eq for Peer {}
#[cfg(test)]
impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Peer")
    }
}

impl Peer {
    fn live<T>(&self, f: impl FnOnce(&mut Context) -> Option<T>) -> Option<T> {
        let mut ctx = crate::session::lock(&self.0).ok()?;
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
    /// Established contexts per principal, capped by the admission kernel.
    established: Counted<Vec<u8>>,
    /// Calls refused for their credential, verifier or context, whoever sent
    /// them: the count an operator watches for a guessing or replaying peer.
    credential_failures: crate::server::Counter,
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
            Err(TryLockError::WouldBlock) => export += 1,
            // A poisoned context still counts, so the table fails closed.
            Err(TryLockError::Poisoned(e)) => {
                crate::session::poisoned(&e);
                export += 1;
            }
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
        match crate::session::lock_io(entry) {
            Ok(mut ctx) => close(&mut ctx),
            Err(e) => {
                first.get_or_insert(e);
            }
        }
    }
    table.clear();
    first.map_or(Ok(()), Err)
}

impl Acceptor {
    pub(crate) fn clear(&self) -> io::Result<()> {
        let mut table = crate::session::lock_io(&self.contexts)?;
        // A callback holds its context beyond this table. Close it too.
        close_all(&mut table, Context::close)
    }

    /// The live context a client's `gcbp_handle_from_server` names (RFC 8881 §18.33.3).
    pub(crate) fn peer(&self, handle: &[u8]) -> Option<Peer> {
        let peer = Peer(self.lookup(handle).ok()?);
        peer.is_live().then_some(peer)
    }
    /// The services this export accepts.
    pub(crate) fn services(&self) -> Option<Services> {
        admission::offered(&self.admission)
    }

    /// Replace the default (integrity and privacy). At least one service.
    pub(crate) fn accept(mut self, services: Services) -> io::Result<Self> {
        if !(services.none || services.integrity || services.privacy) {
            return Err(io::Error::other("no RPCSEC_GSS service accepted"));
        }
        let Grant::Krb5i { principals, .. } = self.admission else {
            return Err(io::Error::other("not a Kerberos grant"));
        };
        self.admission = Grant::Krb5i {
            principals,
            services,
        };
        Ok(self)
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
            admission: Grant::Krb5i {
                principals,
                services: Services::standard(),
            },
            contexts: Mutex::default(),
            established: Counted::new(admission::may_establish),
            credential_failures: crate::server::Counter::default(),
        })
    }
    /// Whether a call by `who` under `service` gets WRONGSEC on filehandle
    /// operations. A caller the grant does not admit is rejected like an
    /// unknown context.
    fn wrongsec(&self, who: Option<&Principal>, service: u32) -> Result<bool> {
        let Some(Principal::Gss(name)) = who else {
            return Err(Failure::Rejected);
        };
        match admission::judge(&self.admission, Evidence::Name(name), Flavor::Gss, service) {
            Verdict::Allow => Ok(false),
            Verdict::Wrongsec => Ok(true),
            Verdict::Deny => Err(Failure::Rejected),
        }
    }
    fn lookup(&self, handle: &[u8]) -> Result<Arc<Mutex<Context>>> {
        let table = crate::session::lock(&self.contexts).or(Err(Failure::Context))?;
        table.get(handle).cloned().ok_or(Failure::Credential)
    }
    fn create(&self, source: Option<IpAddr>) -> Result<(Handle, Arc<Mutex<Context>>)> {
        self.create_at(source, Instant::now())
    }
    /// `create` at the instant `now`: the contexts that are no longer usable
    /// then are recycled first.
    fn create_at(
        &self,
        source: Option<IpAddr>,
        now: Instant,
    ) -> Result<(Handle, Arc<Mutex<Context>>)> {
        let mut table = crate::session::lock(&self.contexts).or(Err(Failure::Context))?;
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
        let id = crate::session::random().map_err(fault("entropy", Failure::Context))?;
        if table.contains_key(&id) {
            return Err(Failure::Context);
        }
        if table.len() >= MAX_CONTEXTS || !negotiation_room(&table, source) {
            return Err(Failure::Rejected);
        }
        let ctx = Arc::new(Mutex::new(Context {
            source,
            principal: None,
            gss: ServerCtx::new(Some(self.service.clone())),
            phase: Phase::Negotiating,
            until: now + Duration::from_secs(30),
            last_use: now,
            back_seq: 0,
            conf: false,
            established: None,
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
                handle.try_into().or(Err(Failure::BadCred))?,
                self.lookup(handle)?,
            ),
            _ => return Err(Failure::BadCred),
        };
        let mut ctx = crate::session::lock(&context).or(Err(Failure::Context))?;
        // A negotiation belongs to the address that began it. Anyone else's
        // CONTINUE is an unknown handle and leaves the context untouched.
        if ctx.source != source
            || !matches!(ctx.phase, Phase::Negotiating)
            || Instant::now() >= ctx.until
        {
            return Err(Failure::Credential);
        }
        // Fail closed even when a completed context fails a subsequent
        // identity check. Preserve the final mutual authentication token.
        ctx.close();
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
            self.complete(&mut ctx, out)?;
        } else {
            out.words(&[0, 0, 0, 0]);
            ctx.phase = Phase::Negotiating;
        }
        out.opaque(&id)?;
        out.words(&[u32::from(!complete), 0, WINDOW]);
        out.opaque(reply)?;
        Ok(())
    }

    /// The last step of a negotiation: the established context must meet the
    /// grant's requirements and its principal must be in the grant.
    fn complete(&self, ctx: &mut Context, out: &mut Output) -> Result<()> {
        let info = ctx
            .gss
            .info()
            .map_err(fault("context info", Failure::Context))?;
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
            || *info
                .target_name
                .export()
                .map_err(fault("target name", Failure::BadCred))?
                != self.target
        {
            return Err(Failure::BadCred);
        }
        // A principal outside the grant is rejected exactly as an unknown
        // context is (RFC 2203 section 5.2.3.1): no oracle for the set.
        let source = info
            .source_name
            .export()
            .map_err(fault("source name", Failure::BadCred))?;
        let who = admission::admit(&self.admission, Evidence::Name(&source), Flavor::Gss);
        let Decision::Admit(who) = who else {
            return Err(Failure::Rejected);
        };
        ctx.principal = Some(Arc::new(who));
        ctx.conf = info.flags.contains(CtxFlags::GSS_C_CONF_FLAG);
        ctx.verifier(WINDOW, out)?;
        ctx.until = Instant::now() + info.lifetime.min(Duration::from_secs(3600));
        // One principal cannot hold every context of the export. The
        // place is the last thing taken: nothing after it can fail.
        ctx.established = Some(
            self.established
                .acquire(&source.to_vec())
                .ok_or(Failure::Rejected)?,
        );
        ctx.phase = Phase::Active(Window::default());
        Ok(())
    }

    pub(super) fn dispatch(
        &self,
        request: &[u8],
        out: &mut Output,
        export: &Export,
        call: &mut Call<'_>,
    ) -> bool {
        let Err(failure) = self.authenticate(request, out, export, call) else {
            return true;
        };
        let Some(reason) = failure.reason() else {
            return false;
        };
        // The peer caused this, so it is counted, not logged per event.
        self.credential_failures
            .bump("credential_failures", &failure);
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
        let head = CallHeader::parse(request, x)?;
        if head.is_null_call() {
            head.answer_null(out);
            return Ok(());
        }
        if head.flavor != GSS {
            return Err(Failure::Weak);
        }
        let cred = Credential::parse(Input(head.cred))?;
        if matches!(cred.control, INIT | CONTINUE) {
            return self.negotiate(&head, &cred, call, out);
        }
        if !matches!(cred.control, DATA | DESTROY)
            || (cred.control == DESTROY && head.procedure != 0)
            || !matches!(cred.service, NONE | INTEGRITY | PRIVACY)
        {
            return Err(Failure::BadCred);
        }
        if head.verifier != GSS {
            return Err(Failure::BadVerifier);
        }
        self.serve(&head, &cred, export, call, out)
    }

    /// RFC 2203 §5.2.2: INIT and CONTINUE carry a NULL call whose verifier
    /// is empty and whose argument is the GSS token.
    fn negotiate(
        &self,
        head: &CallHeader<'_>,
        cred: &Credential<'_>,
        call: &Call<'_>,
        out: &mut Output,
    ) -> Result<()> {
        if head.procedure != 0 || head.program != NFS_PROGRAM || head.version != NFS_VERSION {
            return Err(Failure::BadCred);
        }
        if head.verifier != 0 || !head.mic.is_empty() {
            return Err(Failure::BadVerifier);
        }
        let mut body = Input(head.body);
        let token = body.opaque(MAX_TOKEN)?;
        body.end()?;
        self.establish(cred.control, cred.handle, token, call.source, out)
            .map_err(|err| match err {
                Failure::Credential | Failure::Context => Failure::Rejected,
                other => other,
            })
    }

    /// A DATA or DESTROY call on an established context.
    fn serve(
        &self,
        head: &CallHeader<'_>,
        cred: &Credential<'_>,
        export: &Export,
        call: &mut Call<'_>,
        out: &mut Output,
    ) -> Result<()> {
        let (seq, service) = (cred.seq, cred.service);
        let entry = self.lookup(cred.handle)?;
        let mut ctx = crate::session::lock(&entry).or(Err(Failure::Context))?;
        let now = Instant::now();
        ctx.check_usable(now)?;
        ctx.accept_call(head, seq, service)?;
        // One kernel decision for who may call and under which service.
        let wrongsec = self.wrongsec(ctx.principal.as_deref(), service)?;
        ctx.last_use = now;
        call.authenticated = true;
        call.admit(ctx.principal.clone());
        // RFC 8881 §2.6.3.1: a refused service is not an RPC error. The call
        // runs and each put-filehandle operation answers WRONGSEC.
        call.wrongsec = wrongsec;
        let verifier_size = ctx.verifier(seq, out)?;
        call.trailer = if service == INTEGRITY {
            verifier_size
        } else {
            0
        };
        let status = out.0.len() - 4;
        if head.program != NFS_PROGRAM || head.version != NFS_VERSION {
            out.0.truncate(status);
            if head.program != NFS_PROGRAM {
                out.word(1)
            } else {
                out.words(&[2, 4, 4])
            }
            return Ok(());
        }
        if cred.control == DESTROY {
            Input(head.body).end()?;
            ctx.close();
            return Ok(());
        }
        let Ok(arguments) = ctx.arguments(Input(head.body), seq, service) else {
            out.patch(status, GARBAGE_ARGS)?;
            return Ok(());
        };
        // The reply token has the request token's overhead.
        call.trailer = arguments.trailer.unwrap_or(call.trailer);
        // Avoid holding either GSS mutex during filesystem work.
        drop(ctx);
        if service != NONE {
            out.words(&[0, seq]);
        }
        let body = status + if service == NONE { 4 } else { 8 };
        if !run_procedure(head.procedure, arguments.input(), out, export, call, status) {
            return Ok(());
        }
        if service == NONE {
            return Ok(());
        }
        let mut ctx = crate::session::lock(&entry).or(Err(Failure::Silent))?;
        ctx.protect_results(service, out, body, call.trailer)
    }
}

/// Run the NFS procedure. False when the reply was already replaced by a
/// PROC_UNAVAIL or GARBAGE_ARGS status.
fn run_procedure(
    procedure: u32,
    mut args: Input<'_>,
    out: &mut Output,
    export: &Export,
    call: &mut Call<'_>,
    status: usize,
) -> bool {
    let result = match procedure {
        0 => args.end(),
        1 => crate::nfs::compound(&mut args, out, export, call),
        _ => {
            out.0.truncate(status);
            out.word(PROC_UNAVAIL);
            return false;
        }
    };
    if result.is_err() {
        out.0.truncate(status);
        out.word(GARBAGE_ARGS);
        return false;
    }
    true
}

/// RFC 5531 §9: the call header, with the cred, verifier and body split out.
struct CallHeader<'a> {
    program: u32,
    version: u32,
    procedure: u32,
    flavor: u32,
    cred: &'a [u8],
    /// Every byte the header MIC covers: the call up to the verifier.
    signed: &'a [u8],
    verifier: u32,
    mic: &'a [u8],
    body: &'a [u8],
}

impl<'a> CallHeader<'a> {
    /// `x` sits after the RPC version word.
    fn parse(request: &'a [u8], mut x: Input<'a>) -> Result<Self> {
        let program = x.word()?;
        let version = x.word()?;
        let procedure = x.word()?;
        let flavor = x.word()?;
        let cred = x.opaque(AUTH_BODY_MAX)?;
        let signed = request
            .get(..request.len() - x.0.len())
            .ok_or(Failure::BadCred)?;
        let verifier = x.word()?;
        let mic = x.opaque(AUTH_BODY_MAX)?;
        Ok(Self {
            program,
            version,
            procedure,
            flavor,
            cred,
            signed,
            verifier,
            mic,
            body: x.0,
        })
    }

    /// RFC 5531 §7.2.1: the unauthenticated NULL probe.
    fn is_null_call(&self) -> bool {
        self.flavor == 0
            && self.procedure == 0
            && self.cred.is_empty()
            && self.verifier == 0
            && self.mic.is_empty()
            && self.body.is_empty()
    }

    fn answer_null(&self, out: &mut Output) {
        out.words(&[0, 0, 0]);
        if self.program != NFS_PROGRAM {
            out.word(1)
        } else if self.version != NFS_VERSION {
            out.words(&[2, 4, 4])
        } else {
            out.word(0)
        }
    }
}

/// RFC 2203 §5: rpc_gss_cred_vers_1_t.
struct Credential<'a> {
    control: u32,
    seq: u32,
    service: u32,
    handle: &'a [u8],
}

impl<'a> Credential<'a> {
    fn parse(mut cred: Input<'a>) -> Result<Self> {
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
        let handle = cred.opaque(size_of::<Handle>())?;
        cred.end()?;
        Ok(Self {
            control,
            seq,
            service,
            handle,
        })
    }
}

/// The decoded arguments of one call.
struct Arguments<'a> {
    plain: Plain<'a>,
    /// Privacy only: the bytes the reply token adds to the plain results.
    trailer: Option<usize>,
}

enum Plain<'a> {
    Wire(&'a [u8]),
    Unwrapped(Vec<u8>),
}

impl Arguments<'_> {
    fn input(&self) -> Input<'_> {
        match &self.plain {
            Plain::Wire(bytes) => Input(bytes),
            Plain::Unwrapped(bytes) => Input(bytes),
        }
    }
}

/// RFC 4121 §4.2.2: byte 2 of a wrap token carries the Sealed flag. A token
/// in any other format cannot be shown to be encrypted, so privacy refuses it.
fn sealed(token: &[u8]) -> bool {
    matches!(token, [5, 4, flags, ..] if flags & 2 != 0)
}

impl Context {
    /// The context is active and neither idle nor expired; an idle or expired
    /// one closes.
    fn check_usable(&mut self, now: Instant) -> Result<()> {
        if !matches!(self.phase, Phase::Active(_)) {
            return Err(Failure::Credential);
        }
        if now.saturating_duration_since(self.last_use) >= IDLE_CONTEXT {
            self.close();
            return Err(Failure::Credential);
        }
        if now >= self.until {
            self.close();
            return Err(Failure::Context);
        }
        Ok(())
    }

    /// RFC 2203 §5.3.3.1: the header MIC verifies, the sequence number is
    /// inside the window and unseen, and privacy only on a confidential
    /// context.
    fn accept_call(&mut self, head: &CallHeader<'_>, seq: u32, service: u32) -> Result<()> {
        self.gss
            .verify_mic(head.signed, head.mic)
            .or(Err(Failure::Credential))?;
        let Phase::Active(window) = &mut self.phase else {
            return Err(Failure::Credential);
        };
        window.record(seq)?;
        if service == PRIVACY && !self.conf {
            return Err(Failure::Weak);
        }
        Ok(())
    }

    fn arguments<'a>(&mut self, x: Input<'a>, seq: u32, service: u32) -> Result<Arguments<'a>> {
        Ok(match service {
            // RFC 2203 §5.3.2.1: the arguments and results are not protected.
            NONE => Arguments {
                plain: Plain::Wire(x.0),
                trailer: None,
            },
            INTEGRITY => Arguments {
                plain: Plain::Wire(self.integrity_arguments(x, seq)?.0),
                trailer: None,
            },
            _ => {
                let (bytes, overhead) = self.private_arguments(x, seq)?;
                Arguments {
                    plain: Plain::Unwrapped(bytes),
                    trailer: Some(overhead),
                }
            }
        })
    }

    /// RFC 2203 §5.3.2.2 and §5.3.2.3: sign or seal the results that start at
    /// `body` in `out`. A reply that cannot be protected is dropped.
    fn protect_results(
        &mut self,
        service: u32,
        out: &mut Output,
        body: usize,
        trailer: usize,
    ) -> Result<()> {
        let bytes = out.0.get(body..).ok_or(Failure::Silent)?;
        if service == PRIVACY {
            // RFC 2203 §5.3.3.4.3: databody_priv is the wrapped seq_num and
            // results. Only a sealed token is privacy.
            let wrapped = self
                .gss
                .wrap(true, bytes)
                .map_err(fault("wrap", Failure::Silent))?;
            #[cfg(test)]
            let wrapped = seam::apply(seam::Token::Wrap, &wrapped);
            if !sealed(&wrapped) || wrapped.len().next_multiple_of(4) - bytes.len() != trailer {
                return Err(Failure::Silent);
            }
            out.0.truncate(body - 4);
            out.opaque(&wrapped)?;
            return Ok(());
        }
        let tag = self
            .gss
            .get_mic(bytes)
            .map_err(fault("get_mic", Failure::Silent))?;
        // MIT Kerberos uses a fixed MIC size for a given context.
        if tag.len().next_multiple_of(4) + 4 != trailer {
            return Err(Failure::Silent);
        }
        let length = u32::try_from(bytes.len()).map_err(fault("result length", Failure::Silent))?;
        out.patch(body - 4, length)?;
        out.opaque(&tag)?;
        Ok(())
    }

    fn verifier(&mut self, value: u32, out: &mut Output) -> Result<usize> {
        let tag = self
            .gss
            .get_mic(&value.to_be_bytes())
            .map_err(fault("verifier", Failure::Context))?;
        #[cfg(test)]
        let tag = seam::apply(seam::Token::Verifier, &tag);
        if tag.len() > 400 {
            return Err(Failure::Context);
        }
        out.words(&[0, GSS]);
        out.opaque(&tag)?;
        out.word(0);
        Ok(4 + tag.len().next_multiple_of(4))
    }

    fn integrity_arguments<'a>(&mut self, mut x: Input<'a>, seq: u32) -> Result<Input<'a>> {
        let body = x.opaque(super::MAX_RECORD)?;
        let tag = x.opaque(MAX_TOKEN)?;
        x.end()?;
        self.gss
            .verify_mic(body, tag)
            .or(Err(Failure::Credential))?;
        let mut args = Input(body);
        if args.word()? != seq {
            return Err(Failure::Credential);
        }
        Ok(args)
    }

    /// RFC 2203 §5.3.2.3. Returns the arguments and the bytes the reply token
    /// adds to the plain results, rounded to the XDR unit.
    fn private_arguments(&mut self, mut x: Input<'_>, seq: u32) -> Result<(Vec<u8>, usize)> {
        let wrapped = x.opaque(super::MAX_RECORD)?;
        x.end()?;
        if !sealed(wrapped) {
            return Err(Failure::Credential);
        }
        let plain = self.gss.unwrap(wrapped).or(Err(Failure::Credential))?;
        let overhead = wrapped
            .len()
            .checked_sub(plain.len())
            .ok_or(Failure::Credential)?;
        let (head, args) = plain.split_at_checked(4).ok_or(Failure::Credential)?;
        if head != seq.to_be_bytes() {
            return Err(Failure::Credential);
        }
        Ok((args.to_vec(), overhead.next_multiple_of(4)))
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
        let mut ctx = crate::session::lock_io(&context)?;
        ctx.gss = server;
        // The same requirements and admission the handshake's last step
        // applies: the flags, the target, the lifetime and a granted principal.
        self.complete(&mut ctx, &mut Output::default())
            .map_err(|_| io::Error::other("context refused by the grant"))?;
        Ok(id)
    }
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]
mod tests {
    use super::*;

    fn negotiating(source: Option<IpAddr>) -> Arc<Mutex<Context>> {
        let now = Instant::now();
        Arc::new(Mutex::new(Context {
            source,
            principal: None,
            gss: ServerCtx::new(None),
            phase: Phase::Negotiating,
            until: now + Duration::from_secs(30),
            last_use: now,
            back_seq: 0,
            conf: false,
            established: None,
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
    // Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
    #[test]
    fn negotiation_is_capped_per_source_and_per_export_not_by_established() -> io::Result<()> {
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

        // A context whose lock is held is mid-step: it counts against the
        // export and against no source, so sixteen close the export to all.
        {
            let mut table: HashMap<Handle, Arc<Mutex<Context>>> = HashMap::new();
            let contexts: Vec<_> = (0..16u8)
                .map(|n| negotiating(Some(IpAddr::from([10, 0, 1, n]))))
                .collect();
            let mut held = Vec::new();
            for (n, ctx) in (0u8..).zip(&contexts) {
                assert!(negotiation_room(&table, None), "{n} mid-step contexts");
                table.insert([n; 16], Arc::clone(ctx));
                held.extend(ctx.lock());
            }
            assert!(!negotiation_room(&table, None), "the export cap of 16");
        }

        // A new context recycles dead handles nobody holds, and keeps a
        // closed one a request still owns (the Arc a request retains through
        // reply signing) and a live negotiation.
        let acceptor = Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")?;
        let make = || match acceptor.create(None) {
            Ok(created) => Ok(created),
            Err(_) => Err(io::Error::other("create")),
        };
        let (unused, context) = make()?;
        crate::session::lock_io(&context)?.close();
        drop(context);
        let (owned, owned_context) = make()?;
        crate::session::lock_io(&owned_context)?.close();
        let (live, _) = make()?;
        let (fresh, _) = make()?;
        let table = crate::session::lock_io(&acceptor.contexts)?;
        assert!(
            !table.contains_key(&unused),
            "an unused closed context was kept"
        );
        assert!(
            table.contains_key(&owned),
            "a closed context in use was recycled"
        );
        assert!(table.contains_key(&live) && table.contains_key(&fresh));
        drop(table);

        // The table never holds more than MAX_CONTEXTS: established contexts
        // do not count toward negotiation room, but they fill the table, so
        // a context is refused at the cap whoever holds the places.
        let full = Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")?;
        {
            let mut table = crate::session::lock_io(&full.contexts)?;
            for n in 0..MAX_CONTEXTS - 1 {
                table.insert([n as u8 + 1; 16], established(None));
            }
        }
        assert!(full.create(None).is_ok(), "the last place");
        assert!(
            matches!(full.create(None), Err(Failure::Rejected)),
            "past the cap"
        );
        Ok(())
    }

    /// Attack: a peer that did not begin a negotiation presents the handle
    /// in a CONTINUE (it learned or guessed it). Guarantee (ARCHITECTURE.md
    /// "Who can access a volume?"): a negotiation belongs to the address
    /// that began it. Anyone else's CONTINUE is rejected like an unknown
    /// handle and does not end the owner's negotiation. (A krb5 handshake
    /// completes in one INIT, so only a unit test can hold a context open.)
    // Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
    #[test]
    fn a_continue_from_another_source_is_an_unknown_handle() -> io::Result<()> {
        let acceptor = Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")?;
        let owner = Some(IpAddr::from([10, 0, 0, 1]));
        let other = Some(IpAddr::from([10, 0, 0, 2]));
        let (id, context) = acceptor
            .create(owner)
            .map_err(|_| io::Error::other("create"))?;
        let mut out = Output::default();
        let result = acceptor.establish(CONTINUE, &id, b"token", other, &mut out);
        assert!(matches!(result, Err(Failure::Credential)));
        assert!(out.0.is_empty(), "the foreign peer got a GSS reply");
        let ctx = crate::session::lock_io(&context)?;
        assert!(
            matches!(ctx.phase, Phase::Negotiating),
            "the foreign CONTINUE ended the owner's negotiation"
        );
        Ok(())
    }

    #[test]
    fn only_explicit_realms_are_accepted() {
        assert!(principal("alice").is_err());
        assert!(principal(r"alice\@REALM").is_err());
        assert!(principal("alice@ONE@TWO").is_err());
        assert!(principal("alice@").is_err());
        assert!(principal("@GLIDENFS.TEST").is_err());
        assert!(principal("alice@GLIDENFS.TEST").is_ok());
    }

    // The client half is written from RFC 2203 §5.3 against libgssapi. It
    // shares no encoder with the server.
    use crate::session::Bindings;
    use libgssapi::{
        context::{ClientCtx, SecurityContext},
        name::Name,
        oid::{GSS_MECH_KRB5, GSS_NT_KRB5_PRINCIPAL},
    };

    const SERVICE_NAME: &str = "nfs/localhost@GLIDENFS.TEST";

    struct Peer2 {
        acceptor: Acceptor,
        client: ClientCtx,
        handle: Handle,
        export: Export,
    }

    fn peer() -> io::Result<Peer2> {
        let acceptor = Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")?;
        let target = Name::new(SERVICE_NAME.as_bytes(), Some(GSS_NT_KRB5_PRINCIPAL))
            .map_err(io::Error::other)?;
        let mut client = ClientCtx::new(
            None,
            target,
            CtxFlags::GSS_C_INTEG_FLAG | CtxFlags::GSS_C_MUTUAL_FLAG | CtxFlags::GSS_C_CONF_FLAG,
            Some(GSS_MECH_KRB5),
        );
        let handle = acceptor.adopt_for_test(&mut client)?;
        let export = Export {
            sessions: crate::session::Sessions::new()?,
            volume: crate::volume::Volume::new(std::path::Path::new("."))?,
        };
        Ok(Peer2 {
            acceptor,
            client,
            handle,
            export,
        })
    }

    fn put(out: &mut Vec<u8>, words: &[u32]) {
        for w in words {
            out.extend_from_slice(&w.to_be_bytes());
        }
    }
    fn put_opaque(out: &mut Vec<u8>, bytes: &[u8]) {
        put(out, &[bytes.len() as u32]);
        out.extend_from_slice(bytes);
        out.extend(std::iter::repeat_n(0, bytes.len().wrapping_neg() & 3));
    }

    /// The record of one RPCSEC_GSS DATA call.
    fn data_call(
        p: &mut Peer2,
        seq: u32,
        service: u32,
        proc: u32,
        args: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut request = Vec::new();
        put(&mut request, &[7, 0, 2, 100003, 4, proc, GSS]);
        let mut cred = Vec::new();
        put(&mut cred, &[1, DATA, seq, service]);
        put_opaque(&mut cred, &p.handle);
        put_opaque(&mut request, &cred);
        let mic = p.client.get_mic(&request).map_err(io::Error::other)?;
        put(&mut request, &[GSS]);
        put_opaque(&mut request, &mic);
        let mut body = seq.to_be_bytes().to_vec();
        body.extend_from_slice(args);
        match service {
            1 => request.extend_from_slice(args),
            2 => {
                put_opaque(&mut request, &body);
                let tag = p.client.get_mic(&body).map_err(io::Error::other)?;
                put_opaque(&mut request, &tag);
            }
            _ => {
                let wrapped = p.client.wrap(true, &body).map_err(io::Error::other)?;
                put_opaque(&mut request, &wrapped);
            }
        }
        Ok(request)
    }

    /// One RPCSEC_GSS DATA call. Returns the decoded results (after the
    /// service's own protection is removed and checked) or the raw reply.
    fn call(p: &mut Peer2, seq: u32, service: u32, proc: u32, args: &[u8]) -> io::Result<Vec<u8>> {
        let request = data_call(p, seq, service, proc, args)?;
        let mut out = Output::default();
        out.words(&[0, 7, 1]);
        let mut bindings = Bindings::default();
        let mut call = Call::new(request.len(), &mut bindings);
        assert!(
            p.acceptor
                .dispatch(&request, &mut out, &p.export, &mut call)
        );
        let mut x = Input(&out.0);
        x.take(12).map_err(|_| io::Error::other("short"))?;
        let bad = |_| io::Error::other("decode");
        if x.word().map_err(bad)? != 0 {
            return Err(io::Error::other(format!(
                "not accepted: {:?}",
                &out.0[12..]
            )));
        }
        assert_eq!(x.word().map_err(bad)?, GSS);
        let verifier = x.opaque(400).map_err(bad)?;
        p.client
            .verify_mic(&seq.to_be_bytes(), verifier)
            .map_err(io::Error::other)?;
        let stat = x.word().map_err(bad)?;
        if stat != 0 {
            return Err(io::Error::other(format!("accept_stat {stat}")));
        }
        Ok(match service {
            1 => x.0.to_vec(),
            2 => {
                let data = x.opaque(1 << 20).map_err(bad)?;
                let tag = x.opaque(400).map_err(bad)?;
                x.end().map_err(bad)?;
                p.client.verify_mic(data, tag).map_err(io::Error::other)?;
                assert_eq!(data.get(..4), Some(&seq.to_be_bytes()[..]));
                data[4..].to_vec()
            }
            _ => {
                let wrapped = x.opaque(1 << 20).map_err(bad)?;
                x.end().map_err(bad)?;
                let plain = p.client.unwrap(wrapped).map_err(io::Error::other)?;
                assert_eq!(plain.get(..4), Some(&seq.to_be_bytes()[..]));
                // RFC 4121 §4.2.2: the Sealed flag shows the data was encrypted.
                assert_eq!(wrapped.get(..2), Some(&[5, 4][..]));
                assert_ne!(wrapped.get(2).map(|f| f & 2), Some(0));
                plain[4..].to_vec()
            }
        })
    }

    // RFC 2203 §5.3.2: the three services. NULL and an empty COMPOUND (tag,
    // minorversion 1, no operations) under each, with replies protected as the
    // call's service says (§5.3.3.4).
    // Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
    #[test]
    fn krb5_krb5i_and_krb5p_calls_are_answered_under_their_own_service() -> io::Result<()> {
        let mut p = peer()?;
        let mut empty = Vec::new();
        put(&mut empty, &[0, 1, 0]);
        let mut expected = Vec::new();
        put(&mut expected, &[0, 0, 0]);
        for (i, service) in [1, 2, 3, 3, 2, 1].into_iter().enumerate() {
            let seq = 2 * i as u32;
            assert_eq!(
                call(&mut p, seq, service, 0, &[])?,
                b"",
                "NULL, service {service}"
            );
            let seq = seq + 1;
            assert_eq!(
                call(&mut p, seq, service, 1, &empty)?,
                expected,
                "COMPOUND, service {service}"
            );
        }
        refusals_follow_rfc_5531(&mut p)?;
        dead_contexts_are_refused()
    }

    /// RFC 2203 §5.3.3.3: a call on a context that is closed or idle finds no
    /// context (RPCSEC_GSS_CREDPROBLEM, 13); one past its lifetime is
    /// RPCSEC_GSS_CTXPROBLEM (14). The auth_stat follows MSG_DENIED and
    /// AUTH_ERROR (RFC 5531 §9).
    fn dead_contexts_are_refused() -> io::Result<()> {
        contexts_are_recycled_at_the_instant_they_end()?;
        let idle = IDLE_CONTEXT + Duration::from_secs(1);
        type Age = fn(&mut Context, Duration);
        let cases: [(Age, u32); 3] = [
            (|c, _| c.phase = Phase::Closed, 13),
            (|c, idle| c.last_use = Instant::now() - idle, 13),
            (|c, _| c.until = Instant::now() - Duration::from_secs(1), 14),
        ];
        for (n, (age, reason)) in cases.into_iter().enumerate() {
            let mut p = peer()?;
            let context = crate::session::lock_io(&p.acceptor.contexts)?
                .get(&p.handle)
                .cloned()
                .ok_or_else(|| io::Error::other("no context"))?;
            age(&mut *crate::session::lock_io(&context)?, idle);
            let mut cred = Vec::new();
            put(&mut cred, &[1, DATA, 5, INTEGRITY]);
            put_opaque(&mut cred, &p.handle);
            let fields = Fields {
                program: NFS_PROGRAM,
                version: NFS_VERSION,
                procedure: 0,
                flavor: GSS,
                cred: &cred,
                verifier: GSS,
                mic: &[],
                body: &[],
                signed: true,
            };
            assert_eq!(answer(&mut p, &fields)?, vec![1, 1, reason], "case {n}");
        }
        Ok(())
    }

    /// The reply words after the RPC header (record mark, xid, REPLY) of a
    /// call with the given header fields. `mic` signs the call up to its
    /// verifier when `signed`.
    fn answer(p: &mut Peer2, f: &Fields<'_>) -> io::Result<Vec<u32>> {
        let mut request = Vec::new();
        put(
            &mut request,
            &[7, 0, 2, f.program, f.version, f.procedure, f.flavor],
        );
        put_opaque(&mut request, f.cred);
        let mic = if f.signed {
            let signature = p.client.get_mic(&request).map_err(io::Error::other)?;
            signature.to_vec()
        } else {
            f.mic.to_vec()
        };
        put(&mut request, &[f.verifier]);
        put_opaque(&mut request, &mic);
        request.extend_from_slice(f.body);
        let mut out = Output::default();
        out.words(&[0, 7, 1]);
        let mut bindings = Bindings::default();
        let mut call = Call::new(request.len(), &mut bindings);
        if !p
            .acceptor
            .dispatch(&request, &mut out, &p.export, &mut call)
        {
            return Ok(vec![u32::MAX]);
        }
        let mut x = Input(&out.0);
        x.take(12).map_err(|_| io::Error::other("short"))?;
        let mut words = Vec::new();
        while let Ok(word) = x.word() {
            words.push(word);
        }
        Ok(words)
    }

    struct Fields<'a> {
        program: u32,
        version: u32,
        procedure: u32,
        flavor: u32,
        cred: &'a [u8],
        verifier: u32,
        mic: &'a [u8],
        body: &'a [u8],
        signed: bool,
    }

    /// RFC 5531 §7.2.1 and §9 for what a Kerberos-only export answers before
    /// authentication; RFC 2203 §5.2.2 and §5.3.3 for malformed RPCSEC_GSS
    /// calls. The reply is MSG_DENIED(1), AUTH_ERROR(1), the auth_stat:
    /// AUTH_BADCRED 1, AUTH_BADVERF 3, AUTH_TOOWEAK 5 (RFC 5531 §9).
    fn refusals_follow_rfc_5531(p: &mut Peer2) -> io::Result<()> {
        const OTHER_PROGRAM: u32 = 100_004;
        let none = Fields {
            program: NFS_PROGRAM,
            version: NFS_VERSION,
            procedure: 0,
            flavor: 0,
            cred: &[],
            verifier: 0,
            mic: &[],
            body: &[],
            signed: false,
        };
        // The NULL probe: accepted (0, empty verifier), then the accept_stat.
        let probes = [
            (Fields { ..none }, vec![0, 0, 0, 0]),
            (
                Fields {
                    program: OTHER_PROGRAM,
                    ..none
                },
                vec![0, 0, 0, 1],
            ),
            (Fields { version: 3, ..none }, vec![0, 0, 0, 2, 4, 4]),
        ];
        for (fields, expected) in probes {
            assert_eq!(answer(p, &fields)?, expected, "NULL probe");
        }
        // One field off from the NULL probe is not a probe: AUTH_TOOWEAK.
        let tweak = [
            Fields {
                procedure: 1,
                ..none
            },
            Fields {
                cred: &[1, 2, 3, 4],
                ..none
            },
            Fields {
                verifier: 1,
                ..none
            },
            Fields {
                mic: &[1, 2, 3, 4],
                ..none
            },
            Fields {
                body: &[0, 0, 0, 0],
                ..none
            },
        ];
        for fields in tweak {
            assert_eq!(answer(p, &fields)?, vec![1, 1, 5]);
        }
        // RPCSEC_GSS credential: version 1, control, seq, service, handle.
        let cred = |control: u32, service: u32, seq: u32| {
            let mut cred = Vec::new();
            put(&mut cred, &[1, control, seq, service]);
            put_opaque(&mut cred, &p.handle);
            cred
        };
        let gss = Fields {
            flavor: GSS,
            verifier: GSS,
            signed: true,
            ..none
        };
        // BADCRED: an unknown control, DESTROY as a procedure other than NULL,
        // an unknown service; BADVERF: a data verifier that is not RPCSEC_GSS.
        let (unknown, destroy, service) =
            (cred(5, 1, 100), cred(DESTROY, 1, 100), cred(DATA, 4, 100));
        let (data, init) = (cred(DATA, 1, 100), cred(INIT, 1, 100));
        let later = cred(DATA, 1, 101);
        let bad = [
            (
                Fields {
                    cred: &unknown,
                    ..gss
                },
                1,
            ),
            (
                Fields {
                    cred: &destroy,
                    procedure: 1,
                    ..gss
                },
                1,
            ),
            (
                Fields {
                    cred: &service,
                    ..gss
                },
                1,
            ),
            (
                Fields {
                    cred: &data,
                    verifier: 0,
                    signed: false,
                    ..gss
                },
                3,
            ),
            // INIT is a NULL call to the NFS program with an empty verifier.
            (
                Fields {
                    cred: &init,
                    procedure: 1,
                    ..gss
                },
                1,
            ),
            (
                Fields {
                    cred: &init,
                    program: OTHER_PROGRAM,
                    ..gss
                },
                1,
            ),
            (
                Fields {
                    cred: &init,
                    version: 3,
                    ..gss
                },
                1,
            ),
            (
                Fields {
                    cred: &init,
                    verifier: GSS,
                    signed: false,
                    ..none
                },
                3,
            ),
            (
                Fields {
                    cred: &init,
                    mic: &[1, 2, 3, 4],
                    ..none
                },
                3,
            ),
        ];
        // Each of these is a peer's credential failure and is counted, whether
        // or not a release build's log is read (fail loud).
        let (counted, refused) = (p.acceptor.credential_failures.get(), bad.len() as u64);
        for (n, (fields, reason)) in bad.into_iter().enumerate() {
            let fields = Fields {
                flavor: GSS,
                ..fields
            };
            assert_eq!(
                answer(p, &fields)?,
                vec![1, 1, reason],
                "malformed call {n}"
            );
        }
        assert_eq!(
            p.acceptor.credential_failures.get() - counted,
            refused,
            "every refused credential is counted"
        );
        // An authenticated call to another program or version is answered
        // under the context (RFC 2203 §5.3.3): accepted with the GSS verifier,
        // then PROG_UNAVAIL, or PROG_MISMATCH with the supported range.
        for (fields, tail) in [
            (
                Fields {
                    cred: &data,
                    program: OTHER_PROGRAM,
                    ..gss
                },
                vec![1],
            ),
            (
                Fields {
                    cred: &later,
                    version: 3,
                    ..gss
                },
                vec![2, 4, 4],
            ),
        ] {
            let words = answer(p, &fields)?;
            // accepted, verifier flavor, verifier length, its words, accept_stat.
            let mic = words.get(2).map_or(0, |n| (*n as usize).div_ceil(4));
            assert_eq!(words.get(..2), Some(&[0, GSS][..]));
            assert_eq!(words.get(3 + mic..), Some(&tail[..]));
        }
        Ok(())
    }

    // Result bodies of every padded size round-trip under privacy, so the
    // reply token's overhead is exactly what the size accounting reserved.
    // Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
    #[test]
    fn reply_sizes_match_the_reserved_trailer_for_every_tag_length() -> io::Result<()> {
        privacy_replies_of_the_wrong_shape_are_not_sent()?;
        verifiers_are_sent_up_to_400_bytes()?;
        let mut p = peer()?;
        for (i, len) in (0..=41_usize).enumerate() {
            let tag = vec![b't'; len];
            let mut args = Vec::new();
            put_opaque(&mut args, &tag);
            put(&mut args, &[1, 0]);
            let mut expected = Vec::new();
            put(&mut expected, &[0]);
            put_opaque(&mut expected, &tag);
            put(&mut expected, &[0]);
            for (k, service) in [1, 2, 3].into_iter().enumerate() {
                let seq = (3 * i + k) as u32;
                assert_eq!(call(&mut p, seq, service, 1, &args)?, expected, "tag {len}");
            }
        }
        Ok(())
    }

    // RFC 2203 §5.3.2.3 and RFC 4121 §4.2.2: privacy data must be encrypted.
    // A wrap token that only signs, and a token that is not a wrap token, are
    // not privacy and are refused with GARBAGE_ARGS (§5.3.3.4.3).
    // Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
    #[test]
    fn privacy_arguments_that_are_not_encrypted_are_refused() -> io::Result<()> {
        let mut p = peer()?;
        let mut args = Vec::new();
        put(&mut args, &[0, 1, 0]);
        for (seq, confidential) in [(1_u32, false), (2, true)] {
            let mut request = Vec::new();
            put(&mut request, &[7, 0, 2, 100003, 4, 1, GSS]);
            let mut cred = Vec::new();
            put(&mut cred, &[1, DATA, seq, PRIVACY]);
            put_opaque(&mut cred, &p.handle);
            put_opaque(&mut request, &cred);
            let mic = p.client.get_mic(&request).map_err(io::Error::other)?;
            put(&mut request, &[GSS]);
            put_opaque(&mut request, &mic);
            let mut body = seq.to_be_bytes().to_vec();
            body.extend_from_slice(&args);
            let wrapped = p
                .client
                .wrap(confidential, &body)
                .map_err(io::Error::other)?;
            put_opaque(&mut request, &wrapped);
            let mut out = Output::default();
            out.words(&[0, 7, 1]);
            let mut bindings = Bindings::default();
            let mut call = Call::new(request.len(), &mut bindings);
            assert!(
                p.acceptor
                    .dispatch(&request, &mut out, &p.export, &mut call)
            );
            // GARBAGE_ARGS ends the reply; a protected result does not.
            let garbage = out.0.last_chunk::<4>().map(|w| u32::from_be_bytes(*w)) == Some(4);
            assert_eq!(garbage, !confidential, "sealed {confidential}");
        }
        Ok(())
    }

    // A context that was not established with confidentiality cannot carry
    // privacy: AUTH_TOOWEAK (RFC 2203 §5.3.3.3), while integrity still works.
    // Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
    #[test]
    fn privacy_needs_a_confidential_context() -> io::Result<()> {
        let mut p = peer()?;
        {
            let table = p
                .acceptor
                .contexts
                .lock()
                .map_err(|_| io::Error::other("lock"))?;
            let entry = table
                .get(&p.handle)
                .ok_or_else(|| io::Error::other("handle"))?;
            entry.lock().map_err(|_| io::Error::other("lock"))?.conf = false;
        }
        assert_eq!(call(&mut p, 1, 2, 0, &[])?, b"");
        let error = call(&mut p, 2, 3, 0, &[]).err().map(|e| e.to_string());
        assert!(error.is_some_and(|e| e.ends_with("0, 0, 0, 5]")));
        Ok(())
    }

    #[test]
    fn service_names_parse_and_the_default_excludes_authentication_only() {
        let default = Services::standard();
        assert!(!default.accepts(NONE) && default.accepts(INTEGRITY) && default.accepts(PRIVACY));
        let all = Services {
            none: true,
            integrity: true,
            privacy: true,
        };
        assert!(
            Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")
                .and_then(|a| a.accept(all))
                .is_ok_and(|a| a.services().is_some_and(|s| s.accepts(NONE)))
        );
        let none = Services {
            none: false,
            integrity: false,
            privacy: false,
        };
        assert!(
            Acceptor::new(SERVICE_NAME, "alice@GLIDENFS.TEST")
                .and_then(|a| a.accept(none))
                .is_err()
        );
    }

    #[test]
    fn rpc_window_accepts_each_unseen_serial_in_range_once() {
        let mut w = Window::default();
        for seq in [0, 1, 4, 2, 3, 100, 37, 51, 0x7fff_ffff] {
            assert!(w.record(seq).is_ok());
            assert!(matches!(w.record(seq), Err(Failure::Silent)));
            // RFC 2203 §5.3.3.1: a serial seen before the window moved on is
            // still refused after it moved.
            if seq == 4 {
                assert!(matches!(w.record(1), Err(Failure::Silent)));
                assert!(matches!(w.record(0), Err(Failure::Silent)));
            }
            if seq == 100 {
                assert!(matches!(w.record(36), Err(Failure::Silent)));
            }
        }
        assert!(matches!(w.record(0x8000_0000), Err(Failure::Context)));
    }

    // Kept: drives the RPCSEC_GSS record layer in process with a real GSS client (records in, records out); the realm-backed TCP tests cover only the paths a Linux client reaches.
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

    /// Serve `request` and say whether a reply was sent, with the reply.
    fn serve(p: &mut Peer2, request: &[u8]) -> (bool, Output) {
        let mut out = Output::default();
        out.words(&[0, 7, 1]);
        let mut bindings = Bindings::default();
        let mut call = Call::new(request.len(), &mut bindings);
        let replied = p.acceptor.dispatch(request, &mut out, &p.export, &mut call);
        (replied, out)
    }

    // RFC 2203 §5.3.3.4.3: "databody_priv" is the wrapped sequence number and
    // results, and (RFC 4121 §4.2.2) only a token with the Sealed flag is
    // privacy. A reply that cannot be protected exactly as the size
    // accounting reserved (§5.3.2.3 overhead from the call's own token) is not
    // sent: never in clear, never over the record limit. The mechanism never
    // produces such a token, so the seam changes the one it produced.
    fn privacy_replies_of_the_wrong_shape_are_not_sent() -> io::Result<()> {
        type Change = fn(&mut Vec<u8>);
        let cases: [(&str, Change); 3] = [
            ("unsealed", |t| t[2] &= !2),
            ("four bytes too long", |t| t.extend_from_slice(&[0; 4])),
            ("four bytes too short", |t| t.truncate(t.len() - 4)),
        ];
        let mut p = peer()?;
        let request = data_call(&mut p, 0, PRIVACY, 0, &[])?;
        assert!(serve(&mut p, &request).0, "untouched token is sent");
        for (seq, (name, change)) in (1..).zip(cases) {
            let request = data_call(&mut p, seq, PRIVACY, 0, &[])?;
            seam::arm(seam::Token::Wrap, change);
            assert!(!serve(&mut p, &request).0, "{name}");
        }
        Ok(())
    }

    // RFC 5531 §8.2: an opaque_auth body is at most 400 bytes, so a reply
    // verifier of 400 bytes is the largest that can be sent and one of 401
    // is refused (RPCSEC_GSS_CTXPROBLEM, 14). The mechanism's own MIC is 28
    // bytes, so the seam resizes the one it produced.
    fn verifiers_are_sent_up_to_400_bytes() -> io::Result<()> {
        type Change = fn(&mut Vec<u8>);
        let cases: [(u32, Change, u32); 2] =
            [(0, |t| t.resize(400, 0), 0), (1, |t| t.resize(401, 0), 14)];
        for (seq, change, reason) in cases {
            let mut p = peer()?;
            let request = data_call(&mut p, seq, NONE, 0, &[])?;
            seam::arm(seam::Token::Verifier, change);
            let (replied, out) = serve(&mut p, &request);
            assert!(replied);
            let mut x = Input(&out.0);
            x.take(12).map_err(|_| io::Error::other("short"))?;
            let words: Vec<u32> = std::iter::from_fn(|| x.word().ok()).collect();
            if reason == 0 {
                assert_eq!(words.first(), Some(&0), "accepted");
            } else {
                assert_eq!(words, vec![1, 1, reason], "denied");
            }
        }
        Ok(())
    }

    // A context is usable while `now < until` and idle for less than
    // IDLE_CONTEXT (`check_usable` closes it at `now >= until` and at an idle
    // time `>= IDLE_CONTEXT`); creating a context recycles exactly the ones
    // that are no longer usable, so a context is recycled at the instant it
    // stops being usable, not one instant later. Instants cannot be made to
    // meet over the wire, so `create_at` takes the instant.
    fn contexts_are_recycled_at_the_instant_they_end() -> io::Result<()> {
        let base = Instant::now();
        let epsilon = Duration::from_nanos(1);
        type Age = fn(&mut Context, Instant);
        let cases: [(&str, Age, Instant); 2] = [
            (
                "lifetime",
                |c, at| (c.until, c.last_use) = (at, at),
                base + Duration::from_secs(5),
            ),
            (
                "idle",
                |c, at| (c.until, c.last_use) = (at + IDLE_CONTEXT * 2, at),
                base + IDLE_CONTEXT,
            ),
        ];
        for (name, age, end) in cases {
            for (now, kept) in [(end - epsilon, true), (end, false)] {
                let p = peer()?;
                let handle = p.handle;
                {
                    let table = crate::session::lock_io(&p.acceptor.contexts)?;
                    let context = table
                        .get(&handle)
                        .ok_or_else(|| io::Error::other("no context"))?;
                    let start = if name == "idle" { base } else { end };
                    age(&mut *crate::session::lock_io(context)?, start);
                }
                p.acceptor
                    .create_at(None, now)
                    .map_err(|_| io::Error::other("create"))?;
                let present = crate::session::lock_io(&p.acceptor.contexts)?.contains_key(&handle);
                assert_eq!(
                    present,
                    kept,
                    "{name}, {} ns before the end",
                    (end - now).as_nanos()
                );
            }
        }
        Ok(())
    }
}

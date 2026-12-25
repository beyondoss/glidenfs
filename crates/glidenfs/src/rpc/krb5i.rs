//! RFC 2203 v1. A listener permits a set of 1 to 64 machine principals;
//! [`admission::admit`] decides when a context completes. Contexts belong to
//! that export, independently of TCP connections.
//! A call is authenticated on its connection's reader, in arrival order; it
//! then runs where any call runs, and its reply is protected by the thread
//! that posts it.
//! All three Kerberos services are implemented: krb5 (authentication, RFC
//! 2203 §5.3.2.1), krb5i (integrity, §5.3.2.2) and krb5p (privacy, §5.3.2.3).
//! Which of them an export accepts is the grant's `Services`, judged per call by
//! `admission::judge` (glidenfs_kernels::admission).
mod context;
use super::{AUTH_BODY_MAX, Checked, NFS_PROGRAM, NFS_VERSION, ReplyFrame, Verified};
use crate::{
    admission::{Counted, Slot},
    nfs::Call,
    xdr::{Input, Output, Status},
};
pub(crate) use context::Peer;
use context::{Arguments, Context, Phase, State, Window};
use glidenfs_kernels::admission::{self, Decision, Evidence, Flavor, Grant, Principal};
use glidenfs_kernels::admission::{INTEGRITY, NONE, PRIVACY, Services, Verdict};
use libgssapi::{
    context::{CtxFlags, CtxInfo, SecurityContext, ServerCtx},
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
pub(crate) mod seam {
    use libgssapi::context::CtxInfo;
    use std::cell::Cell;

    #[derive(Clone, Copy, PartialEq)]
    pub(crate) enum Token {
        /// The privacy wrap of a reply's results.
        Wrap,
        /// The MIC that verifies a reply.
        Verifier,
        /// The token a context negotiation answers with.
        Negotiation,
    }

    thread_local! {
        static INFO: Cell<Option<fn(&mut CtxInfo)>> = const { Cell::new(None) };
    }

    /// Change what the mechanism reports about the next context this thread's
    /// server completes, then disarm. The mechanism reports an open, remotely
    /// initiated krb5 context for every one it accepts, so a test cannot reach
    /// the refusals of any other kind any other way.
    pub(crate) fn arm_info(change: fn(&mut CtxInfo)) {
        INFO.with(|armed| armed.set(Some(change)));
    }

    pub(super) fn alter(mut info: CtxInfo) -> CtxInfo {
        if let Some(change) = INFO.with(Cell::take) {
            change(&mut info);
        }
        info
    }

    /// A token to change, and the change.
    type Armed = (Token, fn(&mut Vec<u8>));

    thread_local! {
        static ARMED: Cell<Option<Armed>> = const { Cell::new(None) };
    }

    /// Change the next `which` token this thread's server produces, then disarm.
    pub(crate) fn arm(which: Token, change: fn(&mut Vec<u8>)) {
        ARMED.with(|armed| armed.set(Some((which, change))));
    }

    pub(super) fn apply(which: Token, token: &[u8]) -> Vec<u8> {
        let mut token = token.to_vec();
        if let Some((armed, change)) = ARMED.with(Cell::get)
            && armed == which
        {
            ARMED.with(|armed| armed.set(None));
            change(&mut token);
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
impl From<glidenfs_wire::xdr::Malformed> for Failure {
    fn from(error: glidenfs_wire::xdr::Malformed) -> Self {
        Self::Malformed(error.into())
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
        crate::report::report(format_args!("krb5i {what}: {error}"));
        failure
    }
}

pub(crate) struct Acceptor {
    pub(crate) grant: crate::grant::Grant,
    service: Cred,
    target: Vec<u8>,
    admission: Grant,
    contexts: Mutex<HashMap<Handle, Arc<Context>>>,
    /// Established contexts per principal, capped by the admission kernel.
    established: Counted<Vec<u8>>,
    /// Calls refused for their credential, verifier or context, whoever sent
    /// them: the count an operator watches for a guessing or replaying peer.
    credential_failures: crate::report::Counter,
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

/// The exported names of a grant: a comma-separated list of 1 to 64 explicit
/// principals.
pub(crate) fn names(principals: &str) -> io::Result<Vec<Vec<u8>>> {
    let names = principals
        .split(',')
        .map(|p| {
            principal(p)?
                .export()
                .map(|n| n.to_vec())
                .map_err(io::Error::other)
        })
        .collect::<io::Result<Vec<_>>>()?;
    if !(1..=64).contains(&names.len()) {
        return Err(io::Error::other("expected 1 to 64 principals"));
    }
    Ok(names)
}

/// Whether another context may start negotiating (before authentication).
/// A context whose state is locked may be mid-step: it counts against the
/// export, not against any one source. Established contexts never count, so
/// an INIT cannot displace or starve them.
fn negotiation_room(table: &HashMap<Handle, Arc<Context>>, source: Option<IpAddr>) -> bool {
    let (mut export, mut mine) = (0, 0);
    for entry in table.values() {
        match entry.state.try_lock() {
            Ok(state) if matches!(state.phase, Phase::Negotiating) => {
                export += 1;
                mine += usize::from(state.source == source);
            }
            Err(TryLockError::WouldBlock) => export += 1,
            // A poisoned context still counts, so the table fails closed.
            Err(TryLockError::Poisoned(e)) => {
                crate::sync::poisoned(&e);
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
fn close_all<C, S>(
    table: &mut HashMap<Handle, Arc<C>>,
    state: impl Fn(&C) -> &Mutex<S>,
    close: impl Fn(&mut S),
) -> io::Result<()> {
    let mut first = None;
    for entry in table.values() {
        match crate::sync::lock_io(state(entry)) {
            Ok(mut state) => close(&mut state),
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
        let mut table = crate::sync::lock_io(&self.contexts)?;
        // A callback holds its context beyond this table. Close it too.
        close_all(&mut table, |context| &context.state, State::close)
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
        let principals = names(principals)?;
        let target = principal(service)?;
        let mechs = OidSet::singleton(GSS_MECH_KRB5).map_err(io::Error::other)?;
        let service = Cred::acquire(Some(&target), None, CredUsage::Accept, Some(&mechs))
            .map_err(io::Error::other)?;
        Ok(Self {
            grant: crate::grant::Grant::default(),
            service,
            target: target.export().map_err(io::Error::other)?.to_vec(),
            admission: Grant::Krb5i {
                principals,
                services: Services::standard(),
            },
            contexts: Mutex::default(),
            established: Counted::new("principal_contexts_refused", admission::may_establish),
            credential_failures: crate::report::Counter::default(),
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
    fn lookup(&self, handle: &[u8]) -> Result<Arc<Context>> {
        // discard: the poisoned lock is reported by sync::lock; a context fault is counted by dispatch
        let table = crate::sync::lock(&self.contexts).or(Err(Failure::Context))?;
        table.get(handle).cloned().ok_or(Failure::Credential)
    }
    fn create(&self, source: Option<IpAddr>) -> Result<(Handle, Arc<Context>)> {
        self.create_at(source, Instant::now())
    }
    /// `create` at the instant `now`: the contexts that are no longer usable
    /// then are recycled first.
    fn create_at(&self, source: Option<IpAddr>, now: Instant) -> Result<(Handle, Arc<Context>)> {
        // discard: the poisoned lock is reported by sync::lock; a context fault is counted by dispatch
        let mut table = crate::sync::lock(&self.contexts).or(Err(Failure::Context))?;
        table.retain(|_, entry| match entry.state.try_lock() {
            // Expired: it goes, whoever else holds it, and gives its
            // principal's place back. A callback finds it closed (`Peer`).
            Ok(mut state) if now >= state.until => {
                state.close();
                false
            }
            // Closed or idle: only unused handles. A running request holds
            // one until its reply is protected.
            Ok(state) => {
                Arc::strong_count(entry) > 1
                    || !matches!(state.phase, Phase::Closed)
                        && now.saturating_duration_since(state.last_use) < IDLE_CONTEXT
            }
            // Mid-step, or poisoned and still held.
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Poisoned(_)) => Arc::strong_count(entry) > 1,
        });
        let id = crate::random::random().map_err(fault("entropy", Failure::Context))?;
        if table.contains_key(&id) {
            return Err(Failure::Context);
        }
        if table.len() >= MAX_CONTEXTS || !negotiation_room(&table, source) {
            return Err(Failure::Rejected);
        }
        let ctx = Arc::new(Context {
            state: Mutex::new(State {
                source,
                principal: None,
                phase: Phase::Negotiating,
                until: now + Duration::from_secs(30),
                last_use: now,
                back_seq: 0,
                conf: false,
                established: None,
            }),
            gss: Mutex::new(ServerCtx::new(Some(self.service.clone()))),
        });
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
                // discard: a refused credential is counted by Acceptor::dispatch, which names the Failure
                handle.try_into().or(Err(Failure::BadCred))?,
                self.lookup(handle)?,
            ),
            _ => return Err(Failure::BadCred),
        };
        // Held over the whole step: `negotiation_room` reads a locked state
        // as a negotiation under way.
        let mut state = context.state()?;
        // A negotiation belongs to the address that began it. Anyone else's
        // CONTINUE is an unknown handle and leaves the context untouched.
        if state.source != source
            || !matches!(state.phase, Phase::Negotiating)
            || Instant::now() >= state.until
        {
            return Err(Failure::Credential);
        }
        // Fail closed even when a completed context fails a subsequent
        // identity check. Preserve the final token (empty without mutual
        // authentication).
        state.close();
        let mut gss = context.gss()?;
        let reply = match crate::identity::as_server(|| gss.step(token, None)) {
            Ok(token) => token,
            Err(error) => {
                // RFC 2203 §5.2.3.1. GSS negotiation failure is a result
                // of the NULL procedure, with a NULL verifier.
                out.words(&[0, 0, 0, 0, 0, error.major.bits(), error.minor, 0, 0]);
                return Ok(());
            }
        };
        let reply = reply.as_deref().unwrap_or_default();
        #[cfg(test)]
        let reply = &seam::apply(seam::Token::Negotiation, reply)[..];
        if reply.len() > MAX_TOKEN {
            return Err(Failure::Context);
        }
        let complete = gss.is_complete();
        let info = complete.then(|| gss.info());
        drop(gss);
        if let Some(info) = info {
            let info = info.map_err(fault("context info", Failure::Context))?;
            self.complete(&context, &mut state, info, out)?;
        } else {
            out.words(&[0, 0, 0, 0]);
            state.phase = Phase::Negotiating;
        }
        out.opaque(&id)?;
        out.words(&[u32::from(!complete), 0, WINDOW]);
        out.opaque(reply)?;
        Ok(())
    }

    /// The last step of a negotiation: the established context must meet the
    /// grant's requirements and its principal must be in the grant.
    ///
    /// Mutual authentication is not required. It is the initiator's
    /// protection, RFC 2203 does not ask for it and a stock rpc.gssd does not
    /// either; the verifier over the window and over every reply still
    /// authenticates the server to it.
    fn complete(
        &self,
        context: &Context,
        state: &mut State,
        info: CtxInfo,
        out: &mut Output,
    ) -> Result<()> {
        #[cfg(test)]
        let info = seam::alter(info);
        if !info.open
            || info.local
            || info.mechanism != GSS_MECH_KRB5
            || !info.flags.contains(CtxFlags::GSS_C_INTEG_FLAG)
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
        state.principal = Some(Arc::new(who));
        state.conf = info.flags.contains(CtxFlags::GSS_C_CONF_FLAG);
        context.verifier(WINDOW, out)?;
        // accept_stat SUCCESS: the response follows.
        out.word(0);
        state.until = Instant::now() + info.lifetime.min(Duration::from_secs(3600));
        // One principal cannot hold every context of the export. The
        // place is the last thing taken: nothing after it can fail.
        state.established = Some(
            self.established
                .acquire(&source.to_vec())
                .ok_or(Failure::Rejected)?,
        );
        state.phase = Phase::Active(Window::default());
        Ok(())
    }

    /// Authenticate the call in `record` (RFC 2203 §5.3.3.1), leaving only
    /// its arguments at the end of it, or answer it.
    pub(super) fn authenticate_record(
        &self,
        record: &mut Vec<u8>,
        out: &mut ReplyFrame,
        call: &mut Call<'_>,
    ) -> Checked {
        let failure = match self.authenticate(record, out, call) {
            Ok(checked) => return checked,
            Err(failure) => failure,
        };
        let Some(reason) = failure.reason() else {
            return Checked::Silent;
        };
        // The peer caused this, so it is counted, not logged per event.
        self.credential_failures
            .bump("credential_failures", &failure);
        out.0.truncate(12);
        out.words(&[1, 1, reason]);
        Checked::Answered
    }

    fn authenticate(
        &self,
        record: &mut Vec<u8>,
        out: &mut ReplyFrame,
        call: &mut Call<'_>,
    ) -> Result<Checked> {
        let mut x = Input(record);
        x.take(8)?;
        if x.word()? != 2 {
            out.words(&[1, 0, 2, 2]);
            return Ok(Checked::Answered);
        }
        let head = CallHeader::parse(record, x)?;
        if head.is_null_call() {
            head.answer_null(out);
            return Ok(Checked::Answered);
        }
        if head.flavor != GSS {
            return Err(Failure::Weak);
        }
        let cred = Credential::parse(Input(head.cred))?;
        if matches!(cred.control, INIT | CONTINUE) {
            self.negotiate(&head, &cred, call, out)?;
            return Ok(Checked::Answered);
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
        let (program, version, procedure) = (head.program, head.version, head.procedure);
        let Some((context, verifier, arguments)) = self.data_call(&head, &cred, call, out)? else {
            return Ok(Checked::Answered);
        };
        // The credential borrows the record, which is rewritten next.
        let (service, seq) = (cred.service, cred.seq);
        let (args, trailer) = match arguments {
            Arguments::Within(args) => {
                record.truncate(args.end);
                let trailer = if service == INTEGRITY { verifier } else { 0 };
                (args.start, trailer)
            }
            Arguments::Unwrapped { plain, trailer } => {
                record.clear();
                record.extend_from_slice(&plain);
                // The arguments follow seq_num.
                (4, trailer)
            }
        };
        call.trailer = trailer;
        Ok(Checked::Run(Verified {
            program,
            version,
            procedure,
            args,
            seal: Some(Seal {
                context,
                service,
                seq,
                body: 0,
                trailer,
            }),
        }))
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

    /// A DATA or DESTROY call on an established context: its verifier is
    /// written and its arguments decoded. `None`: it is answered.
    fn data_call(
        &self,
        head: &CallHeader<'_>,
        cred: &Credential<'_>,
        call: &mut Call<'_>,
        out: &mut ReplyFrame,
    ) -> Result<Option<(Arc<Context>, usize, Arguments)>> {
        let (seq, service) = (cred.seq, cred.service);
        let context = self.lookup(cred.handle)?;
        let principal = context.accept_call(head, seq, service)?;
        // One kernel decision for who may call and under which service.
        let wrongsec = self.wrongsec(principal.as_deref(), service)?;
        call.authenticated = true;
        call.admit(principal);
        // RFC 8881 §2.6.3.1: a refused service is not an RPC error. The call
        // runs and each put-filehandle operation answers WRONGSEC.
        call.wrongsec = wrongsec;
        let verifier = context.verifier(seq, out)?;
        out.accepted_at(out.0.len());
        // Another program or version is answered before anything is decoded.
        if head.program != NFS_PROGRAM || head.version != NFS_VERSION {
            let none = head.record.len()..head.record.len();
            return Ok(Some((context, verifier, Arguments::Within(none))));
        }
        if cred.control == DESTROY {
            Input(head.body).end()?;
            context.state()?.close();
            out.word(0);
            return Ok(None);
        }
        match context.arguments(
            head.record,
            head.record.len() - head.body.len(),
            seq,
            service,
        ) {
            Ok(arguments) => Ok(Some((context, verifier, arguments))),
            Err(failure) => {
                // The peer caused this: counted like any refused credential.
                self.credential_failures
                    .bump("credential_failures", &failure);
                out.garbage_args();
                Ok(None)
            }
        }
    }
}

/// RFC 2203 §5.3.2: what the Kerberos services add to one call's reply,
/// applied to the finished results just before the send, on whichever thread
/// sends it.
pub(crate) struct Seal {
    context: Arc<Context>,
    service: u32,
    seq: u32,
    /// Where the protected results start, and the bytes protection adds.
    body: usize,
    trailer: usize,
}

impl Seal {
    /// The results start here: under integrity and privacy they follow their
    /// length and the sequence number (§5.3.3.4.2, §5.3.3.4.3).
    pub(super) fn begin(&mut self, out: &mut Output) {
        if self.service != NONE {
            out.words(&[0, self.seq]);
            self.body = out.0.len() - 4;
        }
    }

    pub(super) fn protects_results(&self) -> bool {
        self.service != NONE
    }

    /// `false`: a reply that cannot be protected exactly as negotiated is
    /// dropped. `sync::lock` and `protect_results` have reported why.
    ///
    /// A context destroyed or expired while the call ran denies it instead
    /// (§5.3.3.3): the client makes a new one and retries, and the slot
    /// answers the retry.
    pub(super) fn apply(self, out: &mut Output) -> bool {
        let Ok(mut state) = self.context.state() else {
            return false;
        };
        let ended = state.ended(Instant::now());
        drop(state);
        if let Some(failure) = ended {
            let Some(reason) = failure.reason() else {
                return false;
            };
            // Record mark, xid, REPLY; then MSG_DENIED, AUTH_ERROR.
            out.0.truncate(12);
            out.words(&[1, 1, reason]);
            return true;
        }
        self.service == NONE
            || self
                .context
                .protect_results(self.service, out, self.body, self.trailer)
                .is_ok()
    }
}

struct CallHeader<'a> {
    /// The whole call record.
    record: &'a [u8],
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
            record: request,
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

#[cfg(test)]
impl Acceptor {
    /// The first RPCSEC_GSS INIT of a negotiation carrying `token`, as the
    /// dispatcher hands it to the server; the failure it would answer with.
    pub(crate) fn negotiate_for_test(&self, token: &[u8]) -> io::Result<()> {
        self.establish(INIT, &[], token, None, &mut Output::default())
            .map_err(|failure| io::Error::other(failure.to_string()))
    }

    /// One record as the reader serves it, the COMPOUND run in place.
    pub(super) fn dispatch(
        &self,
        request: &[u8],
        out: &mut ReplyFrame,
        export: &crate::export::Export,
        call: &mut Call<'_>,
    ) -> bool {
        let mut record = request.to_vec();
        match self.authenticate_record(&mut record, out, call) {
            Checked::Answered => true,
            Checked::Silent => false,
            Checked::Run(verified) => {
                super::procedure(&record, verified, out, export, call);
                true
            }
        }
    }

    /// The context `handle` names reaches the end of its lifetime now.
    pub(crate) fn expire_for_test(&self, handle: &[u8]) -> io::Result<()> {
        let context = self
            .lookup(handle)
            .map_err(|f| io::Error::other(f.to_string()))?;
        crate::sync::lock_io(&context.state)?.until = Instant::now();
        Ok(())
    }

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
            .map_err(|f| io::Error::other(format!("no context table place: {f}")))?;
        let info = server.info().map_err(io::Error::other)?;
        *crate::sync::lock_io(&context.gss)? = server;
        // The same requirements and admission the handshake's last step
        // applies: the flags, the target, the lifetime and a granted principal.
        let mut state = crate::sync::lock_io(&context.state)?;
        self.complete(&context, &mut state, info, &mut Output::default())
            .map_err(|f| io::Error::other(format!("context refused by the grant: {f}")))?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests;

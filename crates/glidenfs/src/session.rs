//! The session operations and what one connection holds of them (RFC 8881
//! §§2.10, 18.33-37, 18.50). `Core` decides; this decodes what State cannot
//! see, asks it, and encodes the answer.
pub(crate) mod callback;
#[cfg(test)]
pub(crate) use callback::credentials as callback_client;
#[cfg(all(test, feature = "krb5i"))]
pub(crate) use callback::gss as callback_gss;
mod args;
use crate::status::{
    BAD_SESSION, INVAL, NO_SPACE, NOENT, NOTSUPP, SERVERFAULT, TOOSMALL, WRONG_CRED,
};
use crate::{
    budget::Budget,
    core::{Running, Server},
    export::Export,
    limits::{MAX_REQUEST, PROTECTED_REQUEST},
    random::random,
    xdr::{BAD_XDR, Input, Output, Result},
};
pub(crate) use args::{
    AUTH_SYS_MAX_GIDS, CreateSessionArgs, ExchangeArgs, Sequence, SysCred, caller,
};
pub(crate) use callback::Offer;
use glidenfs_kernels::{admission::Principal, session_replay as replay};
use glidenfs_state::{Channel, ClientId, Conn, Done, Op, Res};
pub(crate) use glidenfs_state::{MAX_OPS, SessionId};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

const UPDATE: u32 = 0x4000_0000;
const CONFIRMED: u32 = 0x8000_0000;
const NON_PNFS: u32 = 0x0001_0000;
/// The EXCHANGE_ID flag bits a client may set besides UPDATE (RFC 8881 §18.35.3:
/// SUPP_MOVED_REFER, SUPP_MOVED_MIGR, BIND_PRINC_STATEID, USE_*_PNFS_*).
const EXCHANGE_FLAGS: u32 = 0x0007_0103;
/// SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED (RFC 8881 §18.46.3).
pub(crate) const EXPIRED_SOME_STATE_REVOKED: u32 = 0x10;
/// SEQ4_STATUS_RESTART_RECLAIM_NEEDED (§18.46.3).
pub(crate) const RESTART_RECLAIM_NEEDED: u32 = 0x100;
const _: () = assert!(CONFIRMED & NON_PNFS == 0 && UPDATE & EXCHANGE_FLAGS == 0);
/// CREATE_SESSION4_FLAG_CONN_BACK_CHAN (§18.36.1).
const CONN_BACK_CHAN: u32 = 2;
/// Sessions a connection remembers its fore channel for. The oldest is
/// forgotten first; only the BIND_CONN_TO_SESSION direction reads it.
const BOUND_SESSIONS: usize = 64;

/// The principal the unit tests act as unless a test says otherwise.
#[cfg(test)]
pub(crate) fn test_principal() -> Principal {
    Principal::Peer(0)
}

/// What one connection is associated with.
#[cfg_attr(not(test), derive(Default))]
pub(crate) struct Bindings {
    /// The connection's name to State; 0 until first asked.
    conn: u64,
    fore: Vec<SessionId>,
    pub(crate) back: callback::Links,
    /// The caller of the RPC being served, issued by the admission kernel.
    /// Set per RPC: a GSS connection can carry several principals.
    pub(crate) principal: Option<Arc<Principal>>,
    /// How the ownership program calls this connection back.
    pub(crate) pusher: Option<Arc<dyn crate::owner::Pusher>>,
    /// The owner that said HELLO on it.
    pub(crate) owner: Option<glidenfs_kernels::ownership::OwnerId>,
    /// An ownership call has arrived: one thread reads it from then on.
    pub(crate) owner_calls: bool,
}

/// Unit tests act as one principal unless they say otherwise.
#[cfg(test)]
impl Default for Bindings {
    fn default() -> Self {
        Self {
            conn: 0,
            fore: Vec::new(),
            back: callback::Links::default(),
            principal: Some(Arc::new(test_principal())),
            pusher: None,
            owner: None,
            owner_calls: false,
        }
    }
}

impl Bindings {
    pub(crate) fn conn(&mut self) -> Conn {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        if self.conn == 0 {
            self.conn = NEXT.fetch_add(1, Ordering::Relaxed);
        }
        Conn(self.conn)
    }

    /// The connection's name, if it ever had one.
    pub(crate) fn named(&self) -> Option<Conn> {
        (self.conn != 0).then_some(Conn(self.conn))
    }

    pub(crate) fn attach(&mut self, session: SessionId) {
        if !self.fore.contains(&session) {
            if self.fore.len() == BOUND_SESSIONS {
                self.fore.remove(0);
            }
            self.fore.push(session);
        }
    }

    fn detach(&mut self, session: SessionId) {
        self.fore.retain(|s| *s != session);
    }

    /// RFC 8881 §18.34.3: the directions `requested` grants over what the
    /// connection already carries. An existing association cannot change
    /// direction.
    fn direction(&self, session: SessionId, requested: u32) -> Result<u32> {
        let current =
            u32::from(self.fore.contains(&session)) | (u32::from(self.back.contains(session)) << 1);
        match (current, requested) {
            (0, 1 | 3) => Ok(1),
            (0, 2) => Ok(2),
            (0, 7) => Ok(3),
            (1, 1 | 3) | (2, 2 | 7) | (3, 3 | 7) => Ok(current),
            _ => Err(INVAL),
        }
    }
}

/// The plans of a session operation are record writes, which `Core` runs.
fn no_disk(_: glidenfs_state::Work<Server>) -> Done<Server> {
    Done::Err
}

fn operate(export: &Export, running: &Running, op: Op<Server>) -> Result<Res<Server>> {
    export.core.run(running, op, None, &mut no_disk)
}

/// EXCHANGE_ID (RFC 8881 §18.35).
pub(crate) fn exchange_id(
    export: &Export,
    running: &Running,
    args: &ExchangeArgs<'_>,
    out: &mut Output,
    budget: Budget,
) -> Result<()> {
    let flags = args.flags;
    if flags & !(UPDATE | EXCHANGE_FLAGS) != 0 || !args.valid_impl {
        return Err(INVAL);
    }
    let offered = args.protection.machine();
    args.protection.validate(export.protected())?;
    // clientid, sequence, flags, the state protection (SP4_NONE, or
    // SP4_MACH_CRED with two bitmaps of at most two words), owner, scope,
    // no impl ID.
    budget.check(
        8 + 12
            + if offered.is_some() { MACHINE_RESULT } else { 0 }
            + 8
            + 2 * (4 + export.owner.len().next_multiple_of(4))
            + 4,
    )?;
    let op = Op::ExchangeId {
        owner: export.core.owner(args.owner)?,
        verifier: args.verifier,
        update: flags & UPDATE != 0,
        machine: offered,
        fresh: ClientId(u64::from_be_bytes(random()?)),
    };
    let Res::Client {
        client,
        serial,
        confirmed,
        machine,
    } = operate(export, running, op)?
    else {
        return Err(SERVERFAULT);
    };
    out.quad(client.0);
    let confirmed = if confirmed { CONFIRMED } else { 0 };
    out.words(&[serial, confirmed | NON_PNFS]);
    match machine {
        None => out.word(0),
        Some(enforce) => {
            // SP4_MACH_CRED, spo_must_enforce, and an empty spo_must_allow:
            // no operation is allowed with the machine credential beyond
            // the ones its owner may already do (§18.35.3 "MAY be different").
            // Both halves fit: the mask is split at 32 bits.
            let low = u32::try_from(enforce & 0xffff_ffff).unwrap_or_default();
            let high = u32::try_from(enforce >> 32).unwrap_or_default();
            out.words(&[1, 2, low, high, 0]);
        }
    }
    out.quad(0);
    out.opaque(&export.owner)?;
    out.opaque(&export.owner)?;
    out.word(0);
    Ok(())
}

/// The callback a CREATE_SESSION offers, or why it is refused, as State
/// caches it (§18.36.4).
fn offered(
    export: &Export,
    args: &CreateSessionArgs,
) -> Result<std::result::Result<Arc<callback::Callback>, glidenfs_state::Status>> {
    use glidenfs_state::Status as S;
    let offer = args.offer.as_ref().map_err(|e| *e)?;
    let callback = offer.resolve(export).and_then(|callback| {
        check_offer(args.flags, &args.fore, &args.back)?;
        Ok(Arc::new(callback))
    });
    Ok(callback.map_err(|status| match status {
        NOENT => S::NoEnt,
        INVAL => S::Inval,
        TOOSMALL => S::TooSmall,
        crate::status::DELAY => S::Delay,
        _ => S::ServerFault,
    }))
}

/// The fore channel granted for `offer` (see [`PROTECTED_REQUEST`]).
fn fore_for(export: &Export, offer: Channel) -> Channel {
    if export.protected() {
        capped(offer, PROTECTED_REQUEST)
    } else {
        offer
    }
}

/// CREATE_SESSION (RFC 8881 §18.36).
pub(crate) fn create_session(
    export: &Export,
    running: &Running,
    args: &CreateSessionArgs,
    out: &mut Output,
    budget: Budget,
    bindings: &mut Bindings,
) -> Result<()> {
    // Session ID, sequence, flags and two seven-word channel descriptors.
    budget.check(16 + 8 + 2 * 28)?;
    let callback = offered(export, args)?;
    // Never claim a callback on an integrity-only export when the client
    // offered no RPCSEC_GSS context it may use (§2.10.8.2).
    let usable = callback.as_ref().is_ok_and(|c| c.usable());
    let backchannel = args.flags & CONN_BACK_CHAN != 0 && (!export.protected() || usable);
    let op = Op::CreateSession {
        client: args.client,
        serial: args.seq,
        fore: fore_for(export, args.fore),
        back: args.back,
        backchannel,
        callback,
        fresh: SessionId(u128::from_be_bytes(random()?)),
    };
    let Res::Session {
        session,
        fore,
        back,
        backchannel,
    } = operate(export, running, op).inspect_err(|status| {
        if *status == NO_SPACE {
            export.core.backchannels.space_refused();
        }
    })?
    else {
        return Err(SERVERFAULT);
    };
    // A cached success can outlive the session it names.
    export
        .core
        .open_backchannel(session, fore.slots.saturating_sub(1));
    if export.core.backchannels.get(session).is_some() {
        if backchannel {
            bindings.back.attach(&export.core.backchannels, session)?;
        }
        bindings.attach(session);
    }
    out.0.extend_from_slice(&session.0.to_be_bytes());
    //= rfc8881.txt#section-18.36.3
    //# If the server does not or cannot
    //# provide a persistent reply cache, the server MUST NOT set
    //# CREATE_SESSION4_FLAG_PERSIST in the field csr_flags.
    let flags = replay::grant_flags(if backchannel { CONN_BACK_CHAN } else { 0 });
    out.words(&[args.seq, flags]);
    write_channel(fore, out);
    write_channel(back, out);
    Ok(())
}

/// DESTROY_SESSION (RFC 8881 §18.37). `last`: nothing follows it in its
/// COMPOUND.
pub(crate) fn destroy_session(
    export: &Export,
    running: &Running,
    session: SessionId,
    last: bool,
    budget: Budget,
    bindings: &mut Bindings,
) -> Result<()> {
    budget.check(0)?;
    operate(export, running, Op::DestroySession { session, last })?;
    bindings.detach(session);
    Ok(())
}

/// DESTROY_CLIENTID (RFC 8881 §18.50).
pub(crate) fn destroy_client(
    export: &Export,
    running: &Running,
    client: ClientId,
    budget: Budget,
) -> Result<()> {
    budget.check(0)?;
    operate(export, running, Op::DestroyClientId { client }).map(drop)
}

/// BIND_CONN_TO_SESSION, alone in its COMPOUND (RFC 8881 §18.34).
pub(crate) fn bind_conn(
    export: &Export,
    running: &Running,
    session: SessionId,
    requested: u32,
    out: &mut Output,
    bindings: &mut Bindings,
) -> Result<()> {
    if export.core.backchannels.get(session).is_none() {
        return Err(BAD_SESSION);
    }
    let granted = bindings.direction(session, requested)?;
    let backchannel = granted & 2 != 0;
    let op = Op::BindConn {
        session,
        backchannel,
    };
    // RFC 8881 §18.35.3: where BIND_CONN_TO_SESSION is enforced, a session of
    // another principal is reported as unknown, so it is not told apart from
    // one that is.
    operate(export, running, op).map_err(|status| {
        if status == WRONG_CRED {
            BAD_SESSION
        } else {
            status
        }
    })?;
    if backchannel {
        bindings.back.attach(&export.core.backchannels, session)?;
    }
    if granted & 1 != 0 {
        bindings.attach(session);
    }
    out.0.extend_from_slice(&session.0.to_be_bytes());
    out.words(&[granted, 0]);
    Ok(())
}

/// BACKCHANNEL_CTL, on the request's own session (RFC 8881 §18.33).
pub(crate) fn backchannel_ctl(
    export: &Export,
    running: &Running,
    offer: &Result<Offer>,
    budget: Budget,
) -> Result<()> {
    let callback = Arc::new(offer.as_ref().map_err(|e| *e)?.resolve(export)?);
    budget.check(0)?;
    let session = running.sequence().ok_or(SERVERFAULT)?.session;
    let op = Op::BackchannelCtl {
        callback: Arc::clone(&callback),
    };
    operate(export, running, op)?;
    export.core.backchannels.reconfigure(session, callback);
    Ok(())
}

/// `channel` with its request and reply sizes at most `largest`.
fn capped(channel: Channel, largest: u32) -> Channel {
    Channel {
        request: channel.request.min(largest),
        response: channel.response.min(largest),
        cached: channel.cached.min(largest),
        ..channel
    }
}

/// The channel attributes CREATE_SESSION4args carries, capped to what this
/// server offers (§18.36.3).
fn read_channel(x: &mut Input<'_>) -> Result<Channel> {
    x.word()?;
    let request = x.word()?.min(MAX_REQUEST);
    let response = x.word()?.min(MAX_REQUEST);
    //= rfc8881.txt#section-18.36.3
    //# ca_maxresponsesize_cached:
    //# Like ca_maxresponsesize, but the maximum size of a reply that
    //# will be stored in the reply cache (Section 2.10.6.1). For each
    //# channel, the server MAY decrease this value, but MUST NOT
    //# increase it.
    let cached = x.word()?.min(2128).min(response);
    let ops = x.word()?;
    let slots = x.word()?;
    if x.boolean()? {
        x.word()?;
    }
    Ok(Channel {
        request,
        response,
        cached,
        ops,
        slots,
    })
}

fn write_channel(c: Channel, out: &mut Output) {
    out.words(&[0, c.request, c.response, c.cached, c.ops, c.slots, 0]);
}

/// An offer no session can run on is refused before it can take part in
/// CREATE_SESSION replay (RFC 8881 §18.36.3).
fn check_offer(flags: u32, fore: &Channel, back: &Channel) -> Result<()> {
    if flags & !7 != 0 {
        return Err(INVAL);
    }
    // Even a solo CB_SEQUENCE with AUTH_NONE needs 40 + 16 + 40
    // request bytes and 24 + 12 + 40 reply bytes (RPC, compound, op).
    // Check here so an unusable offer participates in CREATE_SESSION replay.
    if fore.request < 256
        || fore.response < 256
        || fore.slots == 0
        || fore.ops == 0
        || back.request < 96
        || back.response < 76
        || back.ops == 0
    {
        return Err(TOOSMALL);
    }
    Ok(())
}
/// The bytes SP4_MACH_CRED adds to an EXCHANGE_ID result over SP4_NONE:
/// spa_how's successor words, a two-word spo_must_enforce and an empty
/// spo_must_allow (RFC 8881 §18.35.2).
const MACHINE_RESULT: usize = 4 * (1 + 2 + 1);
// RFC 8881 §18.35. Decode the complete union before deciding whether the
// offer is usable. Counted lists borrow the RPC record and allocate nothing.
#[derive(Clone, Copy)]
enum StateProtection {
    None,
    /// `must_enforce`, as a bitmap of operation numbers below 64.
    Machine {
        must_enforce: u64,
    },
    Ssv {
        hashes: u32,
        ciphers: u32,
        window: u32,
    },
}

impl StateProtection {
    fn read(x: &mut Input<'_>) -> Result<Self> {
        let how = match x.word()? {
            0 => return Ok(Self::None),
            mode @ (1 | 2) => mode,
            _ => return Err(BAD_XDR),
        };
        let mut must_enforce = 0;
        for list in 0..2 {
            // spo_must_enforce and spo_must_allow are unbounded bitmap4s. An
            // operation at or above 64 is none this server enforces.
            // discard: TryFromIntError carries no information; the size is the caller's
            let words = usize::try_from(x.word()?).map_err(|_| BAD_XDR)?;
            let bitmap = x.take(words.checked_mul(4).ok_or(BAD_XDR)?)?;
            if list == 0 {
                let mut words = Input(bitmap);
                for n in 0..bitmap.len().min(8) / 4 {
                    must_enforce |= u64::from(words.word()?) << (32 * n);
                }
            }
        }
        if how == 1 {
            return Ok(Self::Machine { must_enforce });
        }
        let mut algorithms = || -> Result<u32> {
            let count = x.word()?;
            for _ in 0..count {
                x.opaque(usize::MAX)?;
            }
            Ok(count)
        };
        let hashes = algorithms()?;
        let ciphers = algorithms()?;
        let window = x.word()?;
        x.word()?; // ssp_num_gss_handles may be zero
        Ok(Self::Ssv {
            hashes,
            ciphers,
            window,
        })
    }

    fn validate(self, integrity: bool) -> Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Ssv { hashes: 0, .. }
            | Self::Ssv { ciphers: 0, .. }
            | Self::Ssv { window: 0, .. } => Err(INVAL),
            _ if !integrity => Err(INVAL),
            // RFC 8881 §18.35.3: the machine credential is the principal and
            // mechanism of this EXCHANGE_ID, which the export's RPCSEC_GSS
            // integrity service has authenticated.
            Self::Machine { .. } => Ok(()),
            // SSV needs the SET_SSV mechanism. Do not silently downgrade it.
            Self::Ssv { .. } => Err(NOTSUPP),
        }
    }

    /// The `spo_must_enforce` this server returns, when the offer is
    /// SP4_MACH_CRED (§18.35.3).
    fn machine(&self) -> Option<u64> {
        match self {
            Self::Machine { must_enforce } => {
                Some(glidenfs_kernels::principal::machine_enforced(*must_enforce))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod lifecycle;
#[cfg(test)]
mod tests;

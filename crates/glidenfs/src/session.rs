//! Client and session state belongs to one export. RFC 8881 sections 2.10 and 18.
mod callback;
#[cfg(test)]
pub(crate) use callback::credentials as callback_client;
#[cfg(all(test, feature = "krb5i"))]
pub(crate) use callback::gss as callback_gss;
mod lease;
mod pending;
mod space;
use crate::status::{
    BAD_SESSION, BADSLOT, CLID_INUSE, CLIENTID_BUSY, CONN_NOT_BOUND_TO_SESSION, DELAY, FALSE_RETRY,
    INVAL, MISORDERED, NOENT, NOT_ONLY_OP, NOT_SAME, NOTSUPP, PERM, SERVERFAULT, STALE_CLIENT,
    TOOSMALL, WRONG_CRED,
};
use crate::{
    nfs::{Budget, error_size},
    volume::Volume,
    xdr::{BAD_XDR, Input, Output, Result, Status, refusable},
};
pub(crate) use callback::Offer;
use callback::{Backchannel, Callback};
use glidenfs_kernels::{
    admission::{Principal, same_principal},
    principal::{self as binding, Exchange, Held},
    session_replay::{self as replay, Phase, Retry, Verdict},
};
#[cfg(feature = "fixture")]
pub use lease::set_fixture_lease_seconds;
pub(crate) use lease::{LEASE_SECONDS, Pin, lease};
pub(crate) use space::Partition;
use std::time::Instant;
use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, Ordering},
    },
};

pub(crate) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut id = [0; N];
    getrandom::fill(&mut id).map_err(|_| io::Error::other("no system entropy"))?;
    Ok(id)
}
/// Lock policy, one for the whole crate: a poisoned mutex means a holder
/// panicked with its invariants half-updated, so nothing may continue on that
/// state. Report it on stderr and fail the request with SERVERFAULT (RFC 8881
/// §15.1.1.4). Never recover with `into_inner`. Code that cannot return a
/// status (a `Drop`) calls this and returns, leaving the poisoned state alone:
/// every later `lock` of it fails the same way.
pub(crate) fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    m.lock().map_err(|e| {
        poisoned(&e);
        SERVERFAULT
    })
}
/// `lock` for code that answers with an `io::Error`, not a status.
pub(crate) fn lock_io<T>(m: &Mutex<T>) -> io::Result<MutexGuard<'_, T>> {
    m.lock().map_err(|e| {
        poisoned(&e);
        io::Error::other("a lock holder panicked")
    })
}
pub(crate) fn poisoned<G>(e: &std::sync::PoisonError<G>) {
    crate::server::report(format_args!("poisoned lock, failing closed: {e}"));
}
/// The operation count an aborted request records. Only a lone SEQUENCE is
/// replayable without a cached reply (RFC 8881 §2.10.6.1.1), so any count other
/// than 1 leaves the slot unreplayable, which `replay::aborted` names.
const ABORTED_OPS: u32 = 2;
const UPDATE: u32 = 0x4000_0000;
const CONFIRMED: u32 = 0x8000_0000;
const CB_PATH_DOWN: u32 = 1;
const NON_PNFS: u32 = 0x0001_0000;
/// SEQ4_STATUS_CB_PATH_DOWN_SESSION and SEQ4_STATUS_BACKCHANNEL_FAULT (RFC
/// 8881 §18.46.3), the other two bits of `Backchannel::status`.
const CB_PATH_DOWN_SESSION: u32 = 0x200;
const BACKCHANNEL_FAULT: u32 = 0x400;
/// The EXCHANGE_ID flag bits a client may set besides UPDATE (RFC 8881 §18.35.3:
/// SUPP_MOVED_REFER, SUPP_MOVED_MIGR, BIND_PRINC_STATEID, USE_*_PNFS_*).
const EXCHANGE_FLAGS: u32 = 0x0007_0103;
// Each word below is built with `|` from flag bits that never overlap, so `|`,
// `^` and `+` give one value: the status word of a SEQUENCE reply (the three
// callback bits, reclaim needed, state revoked), the EXCHANGE_ID reply flags
// (confirmed, non-pNFS) and the EXCHANGE_ID flags a request may carry.
const _: () = {
    let callback = CB_PATH_DOWN | CB_PATH_DOWN_SESSION | BACKCHANNEL_FAULT;
    assert!(callback & RESTART_RECLAIM_NEEDED == 0);
    assert!(callback & EXPIRED_SOME_STATE_REVOKED == 0);
    assert!(RESTART_RECLAIM_NEEDED & EXPIRED_SOME_STATE_REVOKED == 0);
    assert!(CONFIRMED & NON_PNFS == 0);
    assert!(UPDATE & EXCHANGE_FLAGS == 0);
};

#[derive(Debug, PartialEq, Eq, Hash, Copy, Clone)]
pub(crate) struct ClientId(pub u64);
pub(crate) type SessionId = [u8; 16];

/// The principal the unit tests act as unless a test says otherwise.
#[cfg(test)]
pub(crate) fn test_principal() -> Principal {
    Principal::Peer(0)
}

struct Client {
    /// Who established this record (RFC 8881 §18.35.4 item 3). Under
    /// SP4_MACH_CRED this principal and the one GSS mechanism the server
    /// speaks are the machine credential (§18.35.3).
    principal: Principal,
    /// `Some(operations)` when the client chose SP4_MACH_CRED: the
    /// `spo_must_enforce` the server returned, as a bitmap of operation
    /// numbers. `None` is SP4_NONE.
    machine: Option<u64>,
    last_renewal: Arc<Mutex<Instant>>,
    owner: Vec<u8>,
    verifier: u64,
    confirmed: bool,
    serial: u32,
    last: Result<Created>,
    paths: Arc<std::sync::atomic::AtomicUsize>,
}
// RFC 8881 §18.36.4. A one-slot reply cache per client survives the
// destruction of the very session it created. Never retain the session here.
struct Created {
    flags: u32,
    id: SessionId,
    fore: Channel,
    back: Channel,
}
#[derive(Default)]
struct Registry {
    space: space::Space,
    next_expiry: Option<Instant>,
    overdue: Vec<ClientId>,
    clients: HashMap<ClientId, Client>,
    sessions: HashMap<SessionId, Arc<Session>>,
}
pub(crate) struct Sessions {
    #[cfg(feature = "krb5i")]
    pub(crate) integrity: Option<crate::rpc::krb5i::Acceptor>,
    owner: [u8; 18],
    table: Mutex<Registry>,
}

// Each transport owns these associations. Weak references cannot keep
// slots or leases alive or identify a later allocation at this address.
#[cfg_attr(not(test), derive(Default))]
pub(crate) struct Bindings {
    fore: Vec<Weak<Session>>,
    pub(crate) back: callback::Links,
    /// The caller of the RPC being served, issued by the admission kernel.
    /// Set per RPC: a GSS connection can carry several principals.
    pub(crate) principal: Option<Arc<Principal>>,
}

/// Unit tests act as one principal unless they say otherwise.
#[cfg(test)]
impl Default for Bindings {
    fn default() -> Self {
        Self {
            fore: Vec::new(),
            back: callback::Links::default(),
            principal: Some(Arc::new(test_principal())),
        }
    }
}
impl Bindings {
    // RFC 8881 §18.34.3. An existing association cannot change direction.
    pub(crate) fn bind(&mut self, session: &Arc<Session>, requested: u32) -> Result<u32> {
        let current =
            u32::from(self.contains(session)) | (u32::from(self.back.contains(session)) << 1);
        match (current, requested) {
            (0, 1 | 3) => {
                self.attach(session);
                Ok(1)
            }
            (0, 2 | 7) => {
                self.back.attach(session)?;
                if requested == 7 {
                    self.attach(session);
                    Ok(3)
                } else {
                    Ok(2)
                }
            }
            (1, 1 | 3) | (2, 2 | 7) | (3, 3 | 7) => Ok(current),
            _ => Err(INVAL),
        }
    }

    fn contains(&self, session: &Arc<Session>) -> bool {
        self.fore
            .iter()
            .rev()
            .any(|s| s.as_ptr() == Arc::as_ptr(session))
    }

    pub(crate) fn attach(&mut self, session: &Arc<Session>) {
        if !self.contains(session) {
            // Compact on insertion to bound retention under churn.
            self.fore.retain(|s| s.strong_count() != 0);
            self.fore.push(Arc::downgrade(session));
        }
    }
}

pub(crate) struct Session {
    pub client: ClientId,
    callback: Arc<Backchannel>,
    fore: Channel,
    slots: Box<[Mutex<Slot>]>,
    // Field order keeps the charge live until the buffers are gone.
    charge: space::Charge,
}
/// The most operations one COMPOUND may carry on any session (the grant is
/// capped here at CREATE_SESSION, RFC 8881 §18.36.3).
pub(crate) const MAX_OPS: u32 = 16;

#[derive(Default, Clone, Copy)]
struct Channel {
    request: u32,
    response: u32,
    cached: u32,
    ops: u32,
    slots: u32,
}
impl Channel {
    fn read(x: &mut Input<'_>) -> Result<Self> {
        x.word()?;
        let request = x.word()?.min(69632);
        let response = x.word()?.min(69632);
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
        Ok(Self {
            request,
            response,
            cached,
            ops,
            slots,
        })
    }
    fn encode(self, out: &mut Output) {
        out.words(&[
            0,
            self.request,
            self.response,
            self.cached,
            self.ops,
            self.slots,
            0,
        ]);
    }
}
impl Registry {
    // The fixture uses one export identity. For each owner a confirmed
    // incarnation may coexist with a pending successor (§18.35.4 case 5).
    fn by_owner(&self, owner: &[u8], confirmed: bool) -> Option<ClientId> {
        self.clients
            .iter()
            .find_map(|(&id, c)| (c.confirmed == confirmed && c.owner == owner).then_some(id))
    }

    /// Whether a record has state a collision must not destroy: a live
    /// session, an in-flight call, or opens and locks (RFC 8881 §18.35.4
    /// case 3). Expired leases were removed by `expire` before this runs.
    fn in_use(&self, id: ClientId, volume: Option<&Volume>) -> Result<bool> {
        let Some(c) = self.clients.get(&id) else {
            return Ok(false);
        };
        // An in-flight call keeps the lease alive. Otherwise an expired
        // lease never protects state (§18.35.4 case 3), even before the
        // periodic scan has removed it.
        let lease = lease::lease();
        if !c.pinned() && *lock(&c.last_renewal)? + lease <= Instant::now() {
            return Ok(false);
        }
        Ok(c.pinned()
            || self.sessions.values().any(|s| s.client == id)
            || volume.map_or(Ok(false), |v| v.has_state(id))?)
    }

    /// Delete a confirmed record that has no live state, with its leftovers.
    fn retire(&mut self, volume: &Volume, id: ClientId) -> Result<()> {
        volume.withdraw(|c| c == id)?;
        // Invalidate first, as `expire` does.
        self.sessions.retain(|_, s| s.client != id);
        if self.clients.remove(&id).is_some_and(|c| c.confirmed) {
            volume.release_clients(|c| c == id)?;
        }
        Ok(())
    }

    /// RFC 8881 §18.35.4. `glidenfs_kernels::principal::exchange` picks the
    /// scenario from what the caller's principal and the record say.
    fn exchange(
        &mut self,
        owner: &[u8],
        verifier: u64,
        update: bool,
        who: &Principal,
        volume: Option<&Volume>,
    ) -> Result<ClientId> {
        if let Some(volume) = volume {
            self.expire(volume, Instant::now())?;
        }
        let confirmed = self.by_owner(owner, true);
        let held = match confirmed {
            None => None,
            Some(id) => {
                let c = self.clients.get(&id).ok_or(STALE_CLIENT)?;
                let same = same_principal(&c.principal, who);
                Some(Held {
                    same_principal: same,
                    same_verifier: c.verifier == verifier,
                    live: !same && self.in_use(id, volume)?,
                })
            }
        };
        match (binding::exchange(held, update), confirmed) {
            (Exchange::NoEnt, _) => return Err(NOENT),
            (Exchange::NotSame, _) => return Err(NOT_SAME),
            (Exchange::Perm, _) => return Err(PERM),
            (Exchange::InUse, _) => return Err(CLID_INUSE),
            (Exchange::Update, Some(id)) => return Ok(id),
            (Exchange::Reuse, Some(id)) => {
                if let Some(old) = self.by_owner(owner, false) {
                    self.clients.remove(&old);
                }
                return Ok(id);
            }
            (Exchange::Replace, Some(id)) => {
                self.retire(volume.ok_or(SERVERFAULT)?, id)?;
            }
            _ => {}
        }
        let pending = self.by_owner(owner, false);
        let id = ClientId(u64::from_be_bytes(random()?));
        if self.clients.contains_key(&id) {
            return Err(DELAY);
        }
        if let Some(old) = pending {
            self.clients.remove(&old);
        } else {
            self.make_room()?;
        }
        let now = Instant::now();
        self.deadline(now);
        self.clients.insert(
            id,
            Client {
                principal: who.clone(),
                machine: None,
                last_renewal: Arc::new(Mutex::new(now)),
                owner: owner.to_vec(),
                verifier,
                confirmed: false,
                serial: 0,
                last: Err(MISORDERED),
                paths: Arc::default(),
            },
        );
        Ok(id)
    }

    fn create(
        &mut self,
        client: ClientId,
        flags: u32,
        mut fore: Channel,
        back: Channel,
        callback: Callback,
        volume: &Volume,
    ) -> Result<Created> {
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
        let c = self.clients.get(&client).ok_or(STALE_CLIENT)?;
        let old = self.by_owner(&c.owner, true).filter(|id| *id != client);
        let id = random()?;
        if self.sessions.contains_key(&id) {
            return Err(DELAY);
        }
        let paths = Arc::clone(&c.paths);
        let mut refund = 0;
        let mut live = self.sessions.len();
        if let Some(old) = old {
            // The table mutex blocks new find() calls. If an admitted RPC
            // still owns an old session, leave its state intact and delay
            // confirmation until a new CREATE_SESSION sequence can run.
            if self.clients.get(&old).is_some_and(Client::pinned) {
                return Err(DELAY);
            }
            for session in self.sessions.values().filter(|s| s.client == old) {
                if Arc::strong_count(session) != 1 {
                    return Err(DELAY);
                }
                refund += session.charge.bytes();
                live -= 1;
            }
        }
        // §18.36.3–4. Only the forechannel grant is adjustable. A failed
        // grant leaves the previous confirmed incarnation and cache intact.
        fore.ops = fore.ops.min(MAX_OPS);
        let bytes = self.space.plan(&mut fore, refund, live).inspect_err(|_| {
            // Preserve this CREATE_SESSION result for replay. A later
            // create can spend space actually returned by another session.
            if live < self.space.sessions {
                self.request_slots();
            }
        })?;
        if !c.confirmed {
            volume.confirm(client, &c.owner, c.verifier, old)?;
        }
        if let Some(old) = old {
            volume.release_clients(|id| id == old)?;
            self.sessions.retain(|_, s| s.client != old);
            self.clients.remove(&old);
        }
        let charge = self.space.charge(bytes)?;
        let session = Arc::new(Session {
            client,
            callback: Arc::new(Backchannel::new(callback, paths, id, back, fore.slots - 1)),
            fore,
            slots: (0..fore.slots).map(|_| Mutex::new(Slot::New)).collect(),
            charge,
        });
        self.sessions.insert(id, session);
        Ok(Created {
            id,
            fore,
            back,
            //= rfc8881.txt#section-18.36.3
            //# If the server does not or cannot
            //# provide a persistent reply cache, the server MUST NOT set
            //# CREATE_SESSION4_FLAG_PERSIST in the field csr_flags.
            flags: replay::grant_flags(flags),
        })
    }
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

/// NFS operation numbers of the session operations the machine credential
/// protects (RFC 8881 §18.37, §18.34).
const DESTROY_SESSION: u32 = 44;
pub(crate) const BIND_CONN_TO_SESSION: u32 = 41;

impl Registry {
    /// The kernel decision `glidenfs_kernels::principal::machine_permits`
    /// for the record of `client`; an unknown caller is never the machine.
    fn machine_permits(&self, client: ClientId, op: u32, who: Option<&Principal>) -> bool {
        let Some(record) = self.clients.get(&client) else {
            return true;
        };
        record.machine.is_none_or(|enforced| {
            let same = who.is_some_and(|who| same_principal(&record.principal, who));
            glidenfs_kernels::principal::machine_permits(enforced, op, same)
        })
    }
}

impl Sessions {
    /// The (clients, sessions) the registry holds: what a refused operation
    /// must leave unchanged.
    #[cfg(test)]
    pub(crate) fn census(&self) -> Result<(usize, usize)> {
        let table = lock(&self.table)?;
        Ok((table.clients.len(), table.sessions.len()))
    }

    pub(crate) fn set_owner(&mut self, owner: [u8; 18]) {
        self.owner = owner;
    }

    fn with_space(bytes: usize) -> io::Result<Self> {
        Ok(Self {
            owner: random()?,
            #[cfg(feature = "krb5i")]
            integrity: None,
            table: Mutex::new(Registry {
                space: space::Space::new(bytes),
                ..Registry::default()
            }),
        })
    }
    #[cfg(feature = "krb5i")]
    fn peer(&self, handle: &[u8]) -> Option<callback::Peer> {
        self.integrity.as_ref()?.peer(handle)
    }
    #[cfg(not(feature = "krb5i"))]
    fn peer(&self, _: &[u8]) -> Option<callback::Peer> {
        None
    }
    /// The RPCSEC_GSS services this export accepts, or `None` when it is not
    /// a Kerberos export.
    pub(crate) fn services(&self) -> Option<glidenfs_kernels::admission::Services> {
        #[cfg(feature = "krb5i")]
        return self.integrity.as_ref().and_then(|a| a.services());
        #[cfg(not(feature = "krb5i"))]
        None
    }
    pub(crate) fn protected(&self) -> bool {
        #[cfg(feature = "krb5i")]
        return self.integrity.is_some();
        #[cfg(not(feature = "krb5i"))]
        false
    }

    /// Unit tests act as [`test_principal`] and have no volume state.
    #[cfg(test)]
    pub(crate) fn exchange(
        &self,
        x: &mut Input<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let args = ExchangeArgs::decode(x)?;
        x.end()?;
        self.exchange_for(&args, out, budget, &test_principal(), None)
    }

    pub(crate) fn exchange_for(
        &self,
        args: &ExchangeArgs<'_>,
        out: &mut Output,
        budget: Budget,
        who: &Principal,
        volume: Option<&Volume>,
    ) -> Result<()> {
        let flags = args.flags;
        if flags & !(UPDATE | EXCHANGE_FLAGS) != 0 || !args.valid_impl {
            return Err(INVAL);
        }
        let machine = args.protection.machine();
        args.protection.validate(self.protected())?;
        // clientid, sequence, flags, the state protection (SP4_NONE, or
        // SP4_MACH_CRED with two bitmaps of at most two words), owner, scope,
        // no impl ID.
        budget.check(
            8 + 12
                + if machine.is_some() { MACHINE_RESULT } else { 0 }
                + 8
                + 2 * (4 + self.owner.len().next_multiple_of(4))
                + 4,
        )?;
        let mut table = lock(&self.table)?;
        let id = table.exchange(args.owner, args.verifier, flags & UPDATE != 0, who, volume)?;
        let client = table.clients.get_mut(&id).ok_or(STALE_CLIENT)?;
        // An update or a retry answers the confirmed record, which keeps the
        // protection its first EXCHANGE_ID chose; only a new record takes this one.
        if !client.confirmed {
            client.machine = machine;
        }
        let flags = if client.confirmed {
            CONFIRMED | NON_PNFS
        } else {
            NON_PNFS
        };
        out.quad(id.0);
        out.words(&[client.serial.wrapping_add(1), flags]);
        match client.machine {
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
        out.opaque(&self.owner)?;
        out.opaque(&self.owner)?;
        out.word(0);
        Ok(())
    }
    /// Unit tests act as [`test_principal`].
    #[cfg(test)]
    pub(crate) fn create(
        &self,
        x: &mut Input<'_>,
        out: &mut Output,
        volume: &Volume,
        budget: Budget,
        bindings: &mut Bindings,
    ) -> Result<()> {
        let args = CreateSessionArgs::decode(x)?;
        x.end()?;
        self.create_for(&args, out, volume, budget, bindings, &test_principal())
    }

    pub(crate) fn create_for(
        &self,
        args: &CreateSessionArgs,
        out: &mut Output,
        volume: &Volume,
        budget: Budget,
        bindings: &mut Bindings,
        who: &Principal,
    ) -> Result<()> {
        let CreateSessionArgs {
            client,
            seq,
            flags,
            fore,
            back,
            ..
        } = *args;
        let offer = args.offer.as_ref().map_err(|e| *e)?;
        // Session ID, sequence, flags and two seven-word channel descriptors.
        budget.check(16 + 8 + 2 * 28)?;
        let mut table = lock(&self.table)?;
        table.expire(volume, Instant::now())?;
        let record = table.clients.get(&client).ok_or(STALE_CLIENT)?;
        // §18.36.4 phase 3 "Unsuccessful Confirmation": a record held by
        // another principal is CLID_INUSE, with no change. Decided before the
        // sequence slot, so a foreign principal can neither confirm the
        // record nor read a cached reply that names a session.
        if !binding::create_session(same_principal(&record.principal, who)) {
            return Err(CLID_INUSE);
        }
        let prev = record.serial;
        if seq == prev.wrapping_add(1) {
            let result = offer.resolve(self).and_then(|callback| {
                // Never claim a callback on an integrity-only export when the
                // client offered no RPCSEC_GSS context it may use (§2.10.8.2).
                let flags = if self.protected() && !callback.usable() {
                    flags & !2
                } else {
                    flags
                };
                table.create(client, flags, fore, back, callback, volume)
            });
            let c = table.clients.get_mut(&client).ok_or(STALE_CLIENT)?;
            // RFC 8881 §15.1.1.3: DELAY is a transient refusal, and nothing
            // was created. Leave the slot so the same csa_sequenceid retries.
            if result.as_ref().is_err_and(|e| *e == DELAY) {
                return Err(DELAY);
            }
            c.serial = seq;
            if result.is_ok() && !c.confirmed {
                *lock(&c.last_renewal)? = Instant::now();
                c.confirmed = true;
            }
            c.last = result;
        } else if seq != prev {
            return Err(MISORDERED);
        }
        let session = table
            .clients
            .get(&client)
            .ok_or(STALE_CLIENT)?
            .last
            .as_ref()
            .map_err(|s| Status(s.0))?;
        // A cached CREATE_SESSION success can outlive the session itself.
        if let Some(live) = table.sessions.get(&session.id) {
            if session.flags & 2 != 0 {
                bindings.back.attach(live)?;
            }
            bindings.attach(live);
        }
        out.0.extend_from_slice(&session.id);
        out.words(&[seq, session.flags]);
        session.fore.encode(out);
        session.back.encode(out);
        Ok(())
    }
    /// Whether `who` may send operation `op` for `client` under the state
    /// protection its EXCHANGE_ID chose (RFC 8881 §18.35.3).
    pub(crate) fn machine_permits(
        &self,
        client: ClientId,
        op: u32,
        who: Option<&Principal>,
    ) -> Result<bool> {
        Ok(lock(&self.table)?.machine_permits(client, op, who))
    }
    pub(crate) fn find(&self, id: SessionId) -> Result<Arc<Session>> {
        lock(&self.table)?
            .sessions
            .get(&id)
            .cloned()
            .ok_or(BAD_SESSION)
    }
    pub(crate) fn destroy_session(
        &self,
        id: SessionId,
        current: Option<&Session>,
        last: bool,
        budget: Budget,
        bindings: &Bindings,
    ) -> Result<()> {
        budget.check(0)?;
        let mut table = lock(&self.table)?;
        let target = table.sessions.get(&id).ok_or(BAD_SESSION)?;
        // RFC 8881 §18.37.3: under SP4_MACH_CRED, "the RPCSEC_GSS principal
        // that created the session MUST be the one that destroys the session".
        if !table.machine_permits(
            target.client,
            DESTROY_SESSION,
            bindings.principal.as_deref(),
        ) {
            return Err(WRONG_CRED);
        }
        let same = current.is_some_and(|s| std::ptr::eq(s, target.as_ref()));
        if same && !last {
            return Err(NOT_ONLY_OP);
        }
        // RFC 8881 §18.37.3. The target can differ from SEQUENCE's session.
        if !bindings.contains(target) && !bindings.back.contains(target) {
            return Err(CONN_NOT_BOUND_TO_SESSION);
        }
        if Arc::strong_count(target) > 1 + usize::from(same) {
            return Err(DELAY);
        }
        table.sessions.remove(&id);
        Ok(())
    }
    /// RFC 8881 18.50.3 and 15.1.6.4: only the principal that established the
    /// client ID may destroy it; any other gets NFS4ERR_WRONG_CRED, whether
    /// or not the record is busy. `binding::destroy_client` decides.
    pub(crate) fn destroy_client_for(
        &self,
        id: ClientId,
        volume: &Volume,
        budget: Budget,
        who: &Principal,
    ) -> Result<()> {
        budget.check(0)?;
        let mut t = lock(&self.table)?;
        if let Some(record) = t.clients.get(&id)
            && !binding::destroy_client(same_principal(&record.principal, who))
        {
            return Err(WRONG_CRED);
        }
        if t.clients.get(&id).is_some_and(Client::pinned)
            || t.sessions.values().any(|s| s.client == id)
            || volume.has_state(id)?
        {
            return Err(CLIENTID_BUSY);
        }
        if t.clients.get(&id).is_some_and(|c| c.confirmed) {
            volume.withdraw(|candidate| candidate == id)?;
        }
        t.clients.remove(&id).ok_or(STALE_CLIENT)?;
        Ok(())
    }
}

/// EXCHANGE_ID4args (RFC 8881 §18.35.1), decoded whole.
pub(crate) struct ExchangeArgs<'a> {
    verifier: u64,
    owner: &'a [u8],
    flags: u32,
    protection: StateProtection,
    /// nii_date is an nfstime4, whose nseconds must stay below 10^9
    /// (RFC 8881 §3.3.1), and nii_domain and nii_name are utf8str_cis, so
    /// INVAL for non-UTF-8 outside filenames is allowed by §14.4.
    valid_impl: bool,
}

impl<'a> ExchangeArgs<'a> {
    pub(crate) fn decode(x: &mut Input<'a>) -> Result<Self> {
        let verifier = x.quad()?;
        let owner = x.opaque(1024)?;
        let flags = x.word()?;
        let protection = StateProtection::read(x)?;
        let valid_impl = if x.boolean()? {
            let domain = x.opaque(usize::MAX)?;
            let name = x.opaque(usize::MAX)?;
            x.quad()?;
            x.word()? < 1_000_000_000
                && std::str::from_utf8(domain).is_ok()
                && std::str::from_utf8(name).is_ok()
        } else {
            true
        };
        Ok(Self {
            verifier,
            owner,
            flags,
            protection,
            valid_impl,
        })
    }
}

/// CREATE_SESSION4args (RFC 8881 §18.36.1). The callback offer is decoded
/// whole, but a refusal in it is the operation's own answer, so it is kept
/// for [`Sessions::create_for`] to report.
pub(crate) struct CreateSessionArgs {
    client: ClientId,
    seq: u32,
    flags: u32,
    fore: Channel,
    back: Channel,
    offer: Result<Offer>,
}

impl CreateSessionArgs {
    /// The callback offer was refused: the COMPOUND ends at this operation.
    pub(crate) fn refused(&self) -> bool {
        self.offer.is_err()
    }
    pub(crate) fn decode(x: &mut Input<'_>) -> Result<Self> {
        let client = ClientId(x.quad()?);
        let seq = x.word()?;
        let flags = x.word()?;
        //= rfc8881.txt#section-2.10.6.4
        //# When the
        //# session is created (Section 18.36), for each channel (fore and back),
        //# the client and server negotiate the maximum-sized request they will
        //# send or process (ca_maxrequestsize), the maximum-sized reply they
        //# will return or process (ca_maxresponsesize), and the maximum-sized
        //# reply they will store in the reply cache (ca_maxresponsesize_cached).
        let fore = Channel::read(x)?;
        let back = Channel::read(x)?;
        let offer = refusable(Offer::read(x))?;
        Ok(Self {
            client,
            seq,
            flags,
            fore,
            back,
            offer,
        })
    }
}

/// The most supplementary groups an AUTH_SYS credential carries (RFC 5531 §8.2).
pub(crate) const AUTH_SYS_MAX_GIDS: usize = 16;

/// The user an AUTH_SYS RPC names: client-asserted, so it never selects a
/// principal, but a retry under another one is a false retry (RFC 8881
/// §2.10.6.1.3.1). The stamp and machine name are not the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SysCred {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) gids: [u32; AUTH_SYS_MAX_GIDS],
    pub(crate) count: usize,
}

/// Who sent a request: the admitted principal (GSS name or attested peer) and,
/// under AUTH_SYS, the user it named.
#[derive(Clone, Default)]
pub(crate) struct Caller {
    principal: Option<Arc<Principal>>,
    sys: Option<SysCred>,
}
impl Caller {
    pub(crate) fn new(principal: Option<Arc<Principal>>, sys: Option<SysCred>) -> Self {
        Self { principal, sys }
    }

    fn same(&self, other: &Self) -> bool {
        self.sys == other.sys
            && match (&self.principal, &other.principal) {
                (Some(a), Some(b)) => same_principal(a, b),
                (None, None) => true,
                _ => false,
            }
    }
}

#[derive(Clone)]
pub(crate) struct Sequence {
    /// Who sent this request. Set by the dispatcher, never decoded.
    pub(crate) caller: Caller,
    pub id: SessionId,
    serial: u32,
    slot: u32,
    highest: u32,
    cache: bool,
    next_error: usize,
    /// The client owes a reclaim: set by the dispatcher from `Volume::reclaim_needed`.
    pub(crate) reclaim_needed: bool,
    /// The client lost state to a conflict while its lease had lapsed: set by
    /// the dispatcher from `Volume::some_state_revoked`.
    pub(crate) revoked: bool,
}
impl Sequence {
    pub(crate) fn read(x: &mut Input<'_>) -> Result<Self> {
        Ok(Self {
            caller: Caller::default(),
            id: x.fixed()?,
            serial: x.word()?,
            slot: x.word()?,
            highest: x.word()?,
            cache: x.boolean()?,
            next_error: error_size(x),
            reclaim_needed: false,
            revoked: false,
        })
    }
}

struct Reply {
    status: u32,
    count: u32,
}
enum Slot {
    New,
    Retired,
    Running(u32),
    Done {
        serial: u32,
        // Exact request identity followed by the cached response suffix.
        bytes: Vec<u8>,
        request_len: usize,
        /// Who sent the request that recorded it (§2.10.6.1.3.1).
        caller: Caller,
        granted: u32,
        reply: Option<Reply>,
    },
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Run,
    Replay,
    Uncached,
}
impl Slot {
    // Reserve before admitting a new operation. On failure the previous
    // sequence and both parts of its replay record are still intact.
    fn prepare(&mut self, required: usize) -> Result<Vec<u8>> {
        let mut fresh = Vec::new();
        let bytes = match self {
            Self::New => &mut fresh,
            Self::Retired => return Err(BADSLOT),
            Self::Done { bytes, .. } => bytes,
            Self::Running(_) => return Err(MISORDERED),
        };
        if required > bytes.capacity() {
            bytes
                .try_reserve_exact(required - bytes.len())
                .map_err(|_| DELAY)?;
        }
        Ok(std::mem::take(bytes))
    }

    fn phase(&self) -> Phase {
        match self {
            Self::New => Phase::New,
            Self::Retired => Phase::Retired,
            Self::Running(serial) => Phase::Running { serial: *serial },
            Self::Done { serial, reply, .. } => Phase::Done {
                serial: *serial,
                replayable: reply.is_some(),
            },
        }
    }

    // RFC 8881 §2.10.6.1. The kernel decides; this compares the request bytes
    // only when it matters and maps its verdict to the wire error.
    //= rfc8881.txt#section-2.10.6.1.2
    //# Any time SEQUENCE or CB_SEQUENCE returns an error, the sequence ID of
    //# the slot MUST NOT change.
    fn decide(&self, serial: u32, request: &[u8], caller: &Caller) -> Result<Decision> {
        let phase = self.phase();
        let same = match self {
            Self::Done {
                bytes,
                request_len,
                caller: original,
                ..
            } if replay::needs_identity(phase, serial) => Retry {
                request: bytes.get(..*request_len) == Some(request),
                caller: original.same(caller),
            },
            _ => Retry {
                request: false,
                caller: false,
            },
        };
        //= rfc8881.txt#section-2.10.6.1.2
        //# The replier MUST NOT modify the reply
        //# cache entry for the slot whenever an error is returned from SEQUENCE
        //# or CB_SEQUENCE.
        match replay::decide(phase, serial, same) {
            Verdict::Run => Ok(Decision::Run),
            Verdict::Replay => Ok(Decision::Replay),
            Verdict::RetryUncached => Ok(Decision::Uncached),
            Verdict::Delay => Err(DELAY),
            Verdict::Misordered => Err(MISORDERED),
            Verdict::FalseRetry => Err(FALSE_RETRY),
            Verdict::Retired => Err(BADSLOT),
        }
    }
}
pub(crate) struct Reservation<'a> {
    slot: &'a Mutex<Slot>,
    seq: &'a Sequence,
    request: &'a [u8],
    buffer: Vec<u8>,
    granted: u32,
    finished: bool,
    pub limit: usize,
    pub too_big: Status,
}
impl Reservation<'_> {
    pub(crate) fn finish(mut self, status: u32, count: u32, tail: &[u8]) -> Result<()> {
        let request_len = self.request.len();
        debug_assert!(!self.seq.cache || tail.len() <= self.buffer.capacity() - request_len);
        let mut bytes = std::mem::take(&mut self.buffer);
        let replayable =
            replay::record_reply(&mut bytes, self.request, tail, self.seq.cache, count);
        *lock(self.slot)? = Slot::Done {
            serial: self.seq.serial,
            bytes,
            request_len,
            caller: self.seq.caller.clone(),
            granted: self.granted,
            //= rfc8881.txt#section-2.10.6.4
            //# Even if NFS4ERR_REP_TOO_BIG_TO_CACHE (or any other error for that
            //# matter) is returned on an operation other than the first operation
            //# (SEQUENCE or CB_SEQUENCE), then the reply MUST be cached if sa_cachethis
            //# or csa_cachethis is TRUE.
            reply: replayable.then_some(Reply { status, count }),
        };
        self.finished = true;
        Ok(())
    }
}
// An execution that ends without `finish` (an encoding error, a failed
// slot lock, an unwinding panic) still ran, so its sequence ID is spent.
// Record it as finished with no cached reply: a retry gets
// RETRY_UNCACHED_REP and the next ID runs, never DELAY or MISORDERED forever.
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut bytes = std::mem::take(&mut self.buffer);
        let stored = replay::record_reply(&mut bytes, self.request, &[], false, ABORTED_OPS);
        debug_assert!(!stored);
        let Ok(mut slot) = lock(self.slot) else {
            return;
        };
        *slot = Slot::Done {
            serial: self.seq.serial,
            bytes,
            request_len: self.request.len(),
            caller: self.seq.caller.clone(),
            granted: self.granted,
            reply: None,
        };
        debug_assert_eq!(slot.phase(), replay::aborted(self.seq.serial));
    }
}
/// SEQ4_STATUS_RESTART_RECLAIM_NEEDED (RFC 8881 18.46.3), decided by
/// `Volume::reclaim_needed` through the grace kernel.
const RESTART_RECLAIM_NEEDED: u32 = 0x100;
/// SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED (RFC 8881 18.46.3): set until the
/// client frees every stateid it lost.
const EXPIRED_SOME_STATE_REVOKED: u32 = 0x10;
pub(crate) enum Action<'a> {
    Execute(Reservation<'a>),
    Cached { status: u32, count: u32 },
    Uncached,
}
impl Session {
    pub(crate) fn begin<'a>(
        &'a self,
        seq: &'a Sequence,
        request: &'a [u8],
        count: u32,
        len: usize,
        trailer: usize,
        out: &mut Output,
    ) -> Result<Action<'a>> {
        //= rfc8881.txt#section-18.36.3
        //# If a requester sends a
        //# request that exceeds ca_maxrequestsize, the error
        //# NFS4ERR_REQ_TOO_BIG will be returned per the description in
        //# Section 2.10.6.4.
        let admission =
            replay::admit_request(count, len, request.len(), self.fore.ops, self.fore.request);
        // Use the explicit SEQUENCE alternative. We already have the
        // complete length and can reject before a REMOVE or WRITE takes effect.
        //= rfc8881.txt#section-2.10.6.4
        //# The replier SHOULD set NFS4ERR_REQ_TOO_BIG on
        //# the operation that exceeds ca_maxrequestsize.
        admission.map_err(Status)?;
        let slot = self.slots.get(seq.slot as usize).ok_or(BADSLOT)?;
        let mut state = lock(slot)?;
        //= rfc8881.txt#section-2.10.6.1.3
        //# Whether or not the requester requests the reply to be cached has no effect
        //# on the slot processing.
        let decision = state.decide(seq.serial, request, &seq.caller)?;
        let mut window = self.callback.window();
        #[cfg(test)]
        crate::nfs::seam::after_window_snapshot();
        if seq.slot > window.highest && decision == Decision::Run {
            // A new serial proves receipt of the old reply (§2.10.6.1).
            *state = Slot::Retired;
            return Err(BADSLOT);
        }
        out.0.extend_from_slice(&seq.id);
        // Recompute callback health even on a replay (§2.10.6.1.1).
        out.words(&[
            seq.serial,
            seq.slot,
            window.highest,
            window.target,
            self.callback.status()
                | if seq.reclaim_needed {
                    RESTART_RECLAIM_NEEDED
                } else {
                    0
                }
                | if seq.revoked {
                    EXPIRED_SOME_STATE_REVOKED
                } else {
                    0
                },
        ]);
        let (bound, overflow) =
            //= rfc8881.txt#section-18.36.3
            //# After the session is created, if a requester sends a request for which
            //# the size of the reply would exceed ca_maxresponsesize_cached, the
            //# replier will return NFS4ERR_REP_TOO_BIG_TO_CACHE, per the description in
            //# Section 2.10.6.4.
            glidenfs_kernels::reply::limit(self.fore.response, self.fore.cached, seq.cache);
        //= rfc8881.txt#section-18.36.3
        //# After the session is created, if a requester sends a request for which the
        //# size of the reply would exceed this value, the replier will return
        //# NFS4ERR_REP_TOO_BIG, per the description in Section 2.10.6.4.
        let too_big = Status(overflow);
        // Replay can arrive on a context with different RPC overhead.
        //= rfc8881.txt#section-18.36.3
        //# ca_maxresponsesize:
        //# The maximum size of a COMPOUND or CB_COMPOUND reply that the
        //# requester will accept from the replier including RPC headers
        //# (see the ca_maxrequestsize definition).
        let capacity = glidenfs_kernels::reply::capacity(bound, out.0.len(), trailer);
        //= rfc8881.txt#section-2.10.6.4
        //# A replier MAY return
        //# NFS4ERR_REP_TOO_BIG in the reply to SEQUENCE or CB_SEQUENCE, even if
        //# the response would still exceed ca_maxresponsesize.
        let (limit, room) = capacity.ok_or(Status(overflow))?;
        if count > 1 && room < seq.next_error {
            return Err(too_big);
        }
        match decision {
            Decision::Replay => match &*state {
                Slot::Done {
                    bytes,
                    request_len,
                    reply: Some(r),
                    ..
                } => {
                    let tail = bytes.get(*request_len..).ok_or(BAD_XDR)?;
                    if tail.len() > room {
                        return Err(too_big);
                    }
                    out.0.extend_from_slice(tail);
                    Ok(Action::Cached {
                        status: r.status,
                        count: r.count,
                    })
                }
                _ => Err(MISORDERED),
            },
            Decision::Uncached => Ok(Action::Uncached),
            Decision::Run => {
                let suffix = if seq.cache {
                    self.fore.cached as usize
                } else {
                    0
                };
                let buffer = state.prepare(request.len() + suffix)?;
                if window.pending()
                    && seq.highest <= window.target
                    && (count == 1 || self.callback.can_advance())
                {
                    let previous = match &*state {
                        Slot::Done { granted, .. } => Some(*granted),
                        _ => None,
                    };
                    window = self.advance_window(seq, count, previous);
                    out.patch(out.0.len() - 12, window.highest)?;
                    out.patch(out.0.len() - 8, window.target)?;
                }
                *state = Slot::Running(seq.serial);
                debug_assert_eq!(state.phase(), replay::started(seq.serial));
                Ok(Action::Execute(Reservation {
                    buffer,
                    granted: window.highest,
                    finished: false,
                    slot,
                    seq,
                    request,
                    limit,
                    too_big,
                }))
            }
        }
    }
}
#[cfg(test)]
impl Sessions {
    /// The replay buffer of `slot` after its request ran: (capacity,
    /// identity length). A test reads what the slot really holds.
    pub(crate) fn replay_buffer_for_test(
        &self,
        id: SessionId,
        slot: usize,
    ) -> Result<(usize, usize)> {
        let session = self.find(id)?;
        let state = lock(session.slots.get(slot).ok_or(BADSLOT)?)?;
        match &*state {
            Slot::Done {
                bytes, request_len, ..
            } => Ok((bytes.capacity(), *request_len)),
            _ => Err(MISORDERED),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{BAD_SESSION, DELAY, FALSE_RETRY, MISORDERED};
    impl Session {
        // Skip the first 2^32 - 2 requests. The test starts with a fresh
        // serial and never attempts to replay the synthetic predecessor.
        pub(crate) fn seed_before_wrap_for_test(&self) -> Result<()> {
            let mut slot = lock(self.slots.first().ok_or(BAD_SESSION)?)?;
            assert!(matches!(*slot, Slot::New));
            *slot = Slot::Done {
                serial: u32::MAX - 1,
                bytes: Vec::new(),
                request_len: 0,
                caller: Caller::default(),
                granted: 0,
                reply: None,
            };
            Ok(())
        }
    }

    #[test]
    fn check_sequence_transitions() {
        for serial in [1, 2, 42, u32::MAX] {
            let running = Slot::Running(serial);
            let done = Slot::Done {
                serial,
                bytes: vec![4],
                request_len: 1,
                caller: Caller::default(),
                granted: 0,
                reply: None,
            };
            assert_eq!(running.decide(serial, &[4], &Caller::default()), Err(DELAY));
            assert_eq!(
                done.decide(serial, &[4], &Caller::default()),
                Ok(Decision::Uncached)
            );
            assert_eq!(
                done.decide(serial, &[5], &Caller::default()),
                Err(FALSE_RETRY)
            );
            assert_eq!(
                done.decide(serial.wrapping_add(1), &[4], &Caller::default()),
                Ok(Decision::Run)
            );
            assert_eq!(
                done.decide(serial.wrapping_add(2), &[4], &Caller::default()),
                Err(MISORDERED)
            );
        }
        assert_eq!(
            Slot::New.decide(0, &[], &Caller::default()),
            Err(MISORDERED)
        );
    }
    #[test]
    fn check_slot_phase_matches_kernel() {
        assert_eq!(Slot::Running(7).phase(), replay::started(7));
        for (cache, count) in [(false, 1), (false, 2), (true, 1), (true, 2)] {
            let done = Slot::Done {
                serial: 7,
                bytes: Vec::new(),
                request_len: 0,
                caller: Caller::default(),
                granted: 0,
                reply: replay::replayable(cache, count).then_some(Reply { status: 0, count }),
            };
            assert_eq!(done.phase(), replay::finished(7, cache, count));
        }
    }
}

#[cfg(test)]
mod lifecycle;

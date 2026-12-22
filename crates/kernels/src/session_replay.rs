//! RPC fragment length, request admission and replay for one sequence slot.
//!
//! The caller holds the slot's lock from `decide` through the commit of the
//! new phase (§§2.10.6.1–2.10.6.2). The replay decision uses the recorded
//! sequence ID and whether a full reply is cached. The caller compares
//! request bytes only when `needs_identity` says they matter.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use crate::status::{REQ_TOO_BIG, TOO_MANY_OPS};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// RFC 5531 §11 and RFC 8881 §18.36.3. Reserve exactly the low 31 bits
/// of this record marker. The transport marker itself consumes no grant.
#[inline]
pub fn reserve_fragment(record: &mut Vec<u8>, marker: u32, limit: usize) -> (fits: bool)
    ensures
        fits <==> old(record)@.len() + (marker as int % 0x8000_0000) <= limit,
        !fits ==> final(record)@ == old(record)@,
        fits ==> final(record)@.len() == old(record)@.len() + (marker as int % 0x8000_0000),
        fits ==> final(record)@[..old(record)@.len()] == old(record)@,
{
    let start = record.len();
    let bytes = marker & 0x7fff_ffff;
    assert(bytes == marker % 0x8000_0000u32) by (bit_vector)
        requires bytes == marker & 0x7fff_ffffu32;
    let n = bytes as usize;
    if start > limit || n > limit - start {
        return false;
    }
    record.resize(start + n, 0);
    true
}

/// RFC 8881 §18.36.3. After validation and transport policy, grant
/// only the requested backchannel. The reply cache is volatile and
/// this transport does not support an RDMA transition.
#[inline]
pub fn grant_flags(offered: u32) -> (granted: u32)
    ensures
        granted == (offered & 2u32),
        (granted & 1u32) == 0,
        (granted & 4u32) == 0,
{
    let flags = offered & 2;
    assert((flags & 1u32) == 0 && (flags & 4u32) == 0) by (bit_vector)
        requires flags == (offered & 2u32);
    flags
}

/// Enforce negotiated request limits before consulting a slot (§§2.10.6.4, 18.36.3).
/// The caller supplies the unframed RPC length and the identity suffix length.
/// Check operation count first if both limits are exceeded.
#[inline]
pub fn admit_request(ops: u32, bytes: usize, identity: usize, max_ops: u32, max_bytes: u32)
    -> (result: Result<(), u32>)
    ensures
        result == Ok(()) <==> ops <= max_ops && bytes <= max_bytes && identity <= bytes,
        result == Err(TOO_MANY_OPS) <==> ops > max_ops,
        result == Err(REQ_TOO_BIG) <==> ops <= max_ops && (bytes > max_bytes || identity > bytes),
{
    if ops > max_ops {
        //= rfc8881.txt#section-18.36.3
        //# After the session
        //# is created, if a requester sends a COMPOUND or CB_COMPOUND with
        //# more operations than ca_maxoperations, the replier MUST return
        //# NFS4ERR_TOO_MANY_OPS.
        Err(TOO_MANY_OPS)
    } else if bytes > max_bytes as usize || identity > bytes {
        //= rfc8881.txt#section-2.10.6.4
        //# If a request exceeds ca_maxrequestsize, the reply will have the
        //# status NFS4ERR_REQ_TOO_BIG.
        Err(REQ_TOO_BIG)
    } else {
        Ok(())
    }
}

/// What one slot has recorded. The sequence ID is the last one accepted.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Phase {
    /// Never used. The recorded ID is zero, so the first request must carry one.
    New,
    /// The server dropped the slot. Every request is refused.
    Retired,
    /// The request with this ID is executing and its reply is not yet cached.
    Running {
        /// The sequence ID being executed.
        serial: u32,
    },
    /// The request with this ID finished and left a reply entry.
    Done {
        /// The sequence ID of the finished request.
        serial: u32,
        /// The whole reply is cached. Otherwise only SEQUENCE's result is.
        replayable: bool,
    },
}

/// What the server does with a request that names this slot.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Verdict {
    /// A new request: execute it once and record the ID.
    Run,
    /// A retry of a finished request: return its cached reply.
    Replay,
    /// A retry whose reply was not cached: NFS4ERR_RETRY_UNCACHED_REP.
    RetryUncached,
    /// A retry of a request still executing: NFS4ERR_DELAY.
    Delay,
    /// The ID is neither the recorded one nor the next: NFS4ERR_SEQ_MISORDERED.
    Misordered,
    /// The recorded ID with a different request: NFS4ERR_SEQ_FALSE_RETRY.
    FalseRetry,
    /// The slot is gone: NFS4ERR_BADSLOT.
    Retired,
}

/// The next sequence ID, wrapping from 0xFFFFFFFF to zero (§2.10.6.1).
pub open spec fn succ(serial: u32) -> u32 {
    ((serial as int + 1) % 0x1_0000_0000int) as u32
}

/// The ID the slot last accepted. A new slot counts as zero (§2.10.6.1: the
/// first use must carry one). A retired slot accepts nothing.
pub open spec fn last(slot: Phase) -> u32 {
    match slot {
        Phase::New => 0,
        Phase::Retired => 0,
        Phase::Running { serial } => serial,
        Phase::Done { serial, .. } => serial,
    }
}

/// A new request: one more than the recorded ID, and the previous request
/// finished. A request cannot start while another executes on the slot.
pub open spec fn is_new(slot: Phase, serial: u32) -> bool {
    (slot is New || slot is Done) && serial == succ(last(slot))
}

/// A retransmission of a request the slot has accepted and finished.
pub open spec fn is_retry(slot: Phase, serial: u32) -> bool {
    slot is Done && serial == last(slot)
}

/// Only a retry of a finished request needs the request bytes compared.
pub fn needs_identity(slot: Phase, serial: u32) -> (result: bool)
    ensures
        result == is_retry(slot, serial),
{
    match slot {
        Phase::Done { serial: n, .. } => n == serial,
        _ => false,
    }
}

/// One more than `serial`, wrapping at 2^32.
pub fn next(serial: u32) -> (result: u32)
    ensures
        result == succ(serial),
{
    if serial == u32::MAX { 0 } else { serial + 1 }
}

/// Who and what made the original request, compared with the retry's. Both
/// matter only when `needs_identity` is true.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Retry {
    /// The retry's operations and arguments equal the original's.
    pub request: bool,
    /// The retry's caller (RPC principal, and the AUTH_SYS user where that is
    /// the flavor) is the original's.
    pub caller: bool,
}

/// Decide what a request with sequence ID `serial` does to this slot.
/// `same` says whether the retry matches the request that recorded the ID. It
/// matters only when `needs_identity` is true.
pub fn decide(slot: Phase, serial: u32, same: Retry) -> (verdict: Verdict)
    ensures
        // §2.10.6.1: a new request has the next ID; the replier executes it.
        verdict is Run <==> is_new(slot, serial),
        // A retry whose original finished returns its cached reply (§2.10.6.1),
        // or NFS4ERR_RETRY_UNCACHED_REP when only SEQUENCE's result was kept
        // (§2.10.6.1.3).
        verdict is Replay <==> (is_retry(slot, serial) && same.request && same.caller
            && slot->Done_replayable),
        verdict is RetryUncached <==> (is_retry(slot, serial) && same.request && same.caller
            && !slot->Done_replayable),
        // §2.10.6.1.3.1: the ID is in the cache but the request differs, or
        // the retry's principal translates to a different user.
        verdict is FalseRetry <==> (is_retry(slot, serial) && !(same.request && same.caller)),
        // §2.10.6.2: a retry while the original executes gets NFS4ERR_DELAY.
        verdict is Delay <==> (slot is Running && serial == last(slot)),
        verdict is Retired <==> slot is Retired,
        // §2.10.6.1: any other ID is misordered, including the next ID while
        // the previous request still executes (§2.10.6.2) and a first
        // request that carries zero.
        verdict is Misordered <==> !(slot is Retired) && !is_new(slot, serial) && !is_retry(slot, serial)
            && !(slot is Running && serial == last(slot)),
{
    match slot {
        Phase::Retired => Verdict::Retired,
        Phase::Running { serial: n } => if n == serial {
            Verdict::Delay
        } else {
            Verdict::Misordered
        },
        #[cfg(feature = "mut_replay_executes_twice")]
        Phase::Done { serial: n, .. } if n == serial && same.request && same.caller => Verdict::Run,
        #[cfg(feature = "mut_replay_ignores_principal")]
        Phase::Done { serial: n, replayable } if n == serial && same.request => if replayable {
            Verdict::Replay
        } else {
            Verdict::RetryUncached
        },
        Phase::Done { serial: n, replayable } if n == serial => if !same.request || !same.caller {
            //= rfc8881.txt#section-2.10.6.1.3.1
            //# If the replier determines the users are
            //# different between the original request and a retry, then the replier
            //# MUST return NFS4ERR_SEQ_FALSE_RETRY.
            Verdict::FalseRetry
        } else if replayable {
            Verdict::Replay
        } else {
            Verdict::RetryUncached
        },
        Phase::New if serial == 1 => Verdict::Run,
        //= rfc8881.txt#section-2.10.6.1.3
        //# If the result of SEQUENCE or CB_SEQUENCE is NFS4_OK, then the slot's
        //# sequence ID MUST be incremented by one.
        Phase::Done { serial: n, .. } if next(n) == serial => Verdict::Run,
        _ => Verdict::Misordered,
    }
}

/// The slot after `decide` returned `Run` and the request began executing.
pub fn started(serial: u32) -> (slot: Phase)
    ensures
        slot == (Phase::Running { serial }),
{
    Phase::Running { serial }
}

/// Whether the whole reply is cached. A request that asked for caching is
/// (§2.10.6.1.3); a SEQUENCE alone always is (§2.10.6.1.1).
pub fn replayable(cache: bool, ops: u32) -> (result: bool)
    ensures
        result == (cache || ops == 1),
{
    cache || ops == 1
}

/// The slot's new contents. `bytes` holds the request identity on entry, which
/// is kept even for an uncached reply; a solo SEQUENCE is replayable without
/// a result suffix.
#[inline]
pub fn record_reply(bytes: &mut Vec<u8>, tail: &[u8], cache: bool, count: u32) -> (stored: bool)
    ensures
        stored == (cache || count == 1),
        cache ==> final(bytes)@ == old(bytes)@ + tail@,
        !cache ==> final(bytes)@ == old(bytes)@,
{
    if cache {
        //= rfc8881.txt#section-2.10.6.4
        //# If sa_cachethis or csa_cachethis is TRUE, then the replier MUST cache a
        //# reply except if an error is returned by the SEQUENCE or CB_SEQUENCE
        //# operation (see Section 2.10.6.1.2).
        bytes.extend_from_slice(tail);
    }
    replayable(cache, count)
}

/// The slot after the request finished. Whether the requester asked for
/// caching does not change the ID (§2.10.6.1.3).
pub fn finished(serial: u32, cache: bool, ops: u32) -> (slot: Phase)
    ensures
        slot == (Phase::Done { serial, replayable: cache || ops == 1 }),
{
    Phase::Done { serial, replayable: replayable(cache, ops) }
}

/// The slot after a request that started but never produced a reply. It ran,
/// so its ID is spent; nothing is cached, so a retry is not replayable.
pub fn aborted(serial: u32) -> (slot: Phase)
    ensures
        slot == (Phase::Done { serial, replayable: false }),
{
    Phase::Done { serial, replayable: false }
}

/// An aborted request is terminal: its ID never runs again, a retry sees a
/// finished request, and the next ID is new (§2.10.6.2, no stuck slot).
pub proof fn aborted_is_terminal(serial: u32)
    ensures
        !is_new(Phase::Done { serial, replayable: false }, serial),
        is_retry(Phase::Done { serial, replayable: false }, serial),
        is_new(Phase::Done { serial, replayable: false }, succ(serial)),
{
}

/// The request bytes a slot keeps to compare exactly.
///
/// §2.10.6.1.3: "Since the replier may only cache a small amount of the
/// information that would be required to determine whether this is a case of
/// a false retry", the replier may also answer a differing retry with the
/// cached reply. §2.10.6.1.3.1 makes only the differing user a MUST.
pub const IDENTITY_BYTES: usize = 1024;

/// What a slot keeps of a request: its length, its leading bytes and a digest
/// of the rest.
///
/// **Assumption, not proven.** The caller computes `rest` outside this crate:
/// a 128-bit keyed digest of the bytes from `IDENTITY_BYTES` on, under a key
/// drawn at random at each server start. Two requests that differ only there
/// are taken to have different digests; they collide with probability about
/// 2^-128, and a client does not know the key. Length and prefix are exact.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Identity {
    /// The whole request's length.
    pub len: usize,
    /// Its first `IDENTITY_BYTES` bytes, or all of it.
    pub prefix: Vec<u8>,
    /// The keyed digest of what follows them.
    pub rest: u128,
}

/// The bytes of `request` an identity keeps.
pub open spec fn kept(request: Seq<u8>) -> Seq<u8> {
    if request.len() <= IDENTITY_BYTES { request } else { request.take(IDENTITY_BYTES as int) }
}

/// The bytes of `request` only the digest speaks for.
pub open spec fn tail(request: Seq<u8>) -> Seq<u8> {
    if request.len() <= IDENTITY_BYTES {
        Seq::empty()
    } else {
        request.skip(IDENTITY_BYTES as int)
    }
}

/// The identity of `request`, given the digest of its tail. It never holds
/// more than `IDENTITY_BYTES`.
#[allow(clippy::indexing_slicing)] // Verus proves `i` in bounds.
pub fn identity(request: &[u8], rest: u128) -> (id: Identity)
    ensures
        id.len == request@.len(),
        id.prefix@ == kept(request@),
        id.prefix@.len() <= IDENTITY_BYTES,
        id.rest == rest,
{
    let end = if request.len() <= IDENTITY_BYTES { request.len() } else { IDENTITY_BYTES };
    #[cfg(feature = "mut_identity_length_only")]
    let end = 0;
    #[cfg(feature = "mut_identity_ignores_rest")]
    let rest = 0;
    let mut prefix: Vec<u8> = Vec::with_capacity(end);
    let mut i = 0;
    while i < end
        invariant
            i <= end <= request.len(),
            prefix@ == request@.take(i as int),
        decreases end - i,
    {
        prefix.push(request[i]);
        assert(request@.take(i + 1) =~= request@.take(i as int).push(request@[i as int]));
        i += 1;
    }
    assert(request@.take(request.len() as int) =~= request@);
    Identity { len: request.len(), prefix, rest }
}

/// What two identities being equal says about the requests. A true retry is
/// never refused; up to `IDENTITY_BYTES` any difference is seen; past them it
/// is seen if the digest tells the two tails apart (the assumption above).
pub proof fn identity_is_exact(a: Seq<u8>, b: Seq<u8>, digest: spec_fn(Seq<u8>) -> u128)
    ensures
        a == b ==> (a.len() == b.len() && kept(a) == kept(b) && digest(tail(a)) == digest(tail(b))),
        (a.len() <= IDENTITY_BYTES && a.len() == b.len() && kept(a) == kept(b)) ==> a == b,
        (a.len() == b.len() && kept(a) == kept(b) && digest(tail(a)) == digest(tail(b))
            && (digest(tail(a)) == digest(tail(b)) ==> tail(a) == tail(b))) ==> a == b,
{
    if a.len() > IDENTITY_BYTES && a.len() == b.len() && kept(a) == kept(b) && tail(a) == tail(b) {
        assert(a =~= kept(a) + tail(a));
        assert(b =~= kept(b) + tail(b));
    }
}

/// One execution per (slot, ID). After a request starts, or finishes, the
/// same ID is not a new request again.
pub proof fn executes_once(slot: Phase, serial: u32, cache: bool, ops: u32)
    requires
        is_new(slot, serial),
    ensures
        !is_new(Phase::Running { serial }, serial),
        !is_new(Phase::Done { serial, replayable: cache || ops == 1 }, serial),
{
}

/// Wraparound: after 0xFFFFFFFF the next request carries zero and nothing
/// else starts. Below the top the next ID is one more.
pub proof fn wraps(replayable: bool)
    ensures
        succ(0xFFFF_FFFFu32) == 0,
        is_new(Phase::Done { serial: 0xFFFF_FFFFu32, replayable }, 0),
        !is_new(Phase::Done { serial: 0xFFFF_FFFFu32, replayable }, 1),
        forall|s: u32| s < 0xFFFF_FFFFu32 ==> succ(s) == s + 1,
{
}

/// A first request carries one; zero is not a retry because nothing was cached.
pub proof fn first_use()
    ensures
        is_new(Phase::New, 1),
        !is_new(Phase::New, 0),
        !is_retry(Phase::New, 0),
{
}

} // verus!

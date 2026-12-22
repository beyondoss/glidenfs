//! NFSv4.1 reply admission for a supplied channel and operation (RFC 8881 §2.10.6.4).
use crate::opcode::OpCode;
use crate::status::{DENIED, REP_TOO_BIG, REP_TOO_BIG_TO_CACHE};
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Bound and overflow status. The cached-overflow MUST applies even
/// when the negotiated limits coincide (RFC 8881 §2.10.6.4).
#[inline]
pub fn limit(response: u32, cached: u32, cache_requested: bool) -> (result: (u32, u32))
    ensures
        result.0 <= response,
        cache_requested ==> result.0 <= cached,
        result.0 == response || (cache_requested && result.0 == cached),
        cache_requested && result.0 == cached ==> result.1 == REP_TOO_BIG_TO_CACHE,
        !cache_requested || result.0 != cached ==> result.1 == REP_TOO_BIG,
{
    if cache_requested && cached <= response {
        //= rfc8881.txt#section-2.10.6.4
        //# If the reply exceeds ca_maxresponsesize_cached (and sa_cachethis or
        //# csa_cachethis is TRUE), then the server MUST return
        //# NFS4ERR_REP_TOO_BIG_TO_CACHE.
        (cached, REP_TOO_BIG_TO_CACHE)
    } else {
        //= rfc8881.txt#section-2.10.6.4
        //# If a reply exceeds ca_maxresponsesize, the reply will have the status
        //# NFS4ERR_REP_TOO_BIG.
        (response, REP_TOO_BIG)
    }
}

/// Exclude the TCP record marker and reserve the pending RPC trailer.
/// Return the limit through the body and the bytes left after this prefix.
#[inline]
pub fn capacity(bound: u32, framed: usize, trailer: usize) -> (result: Option<(usize, usize)>)
    ensures
        result is Some <==> 4 <= framed && framed as int - 4 + trailer <= bound,
        result matches Some((limit, room)) ==> {
            &&& limit as int + trailer == bound
            &&& room as int + framed - 4 == limit
        },
{
    let maximum = bound as usize;
    if framed < 4 || trailer > maximum {
        return None;
    }
    let limit = maximum - trailer;
    let prefix = framed - 4;
    if prefix > limit { None } else { Some((limit, limit - prefix)) }
}

/// Bytes for opcode and status, plus SETATTR's empty attrsset bitmap. `None`
/// is an opcode that names no operation, or none at all.
#[inline]
pub fn error_size(opcode: Option<OpCode>) -> (size: usize)
    ensures
        opcode == Some(OpCode::Setattr) ==> size == 12,
        opcode != Some(OpCode::Setattr) ==> size == 8,
{
    if matches!(opcode, Some(OpCode::Setattr)) { 12 } else { 8 }
}

/// The payload and the next size error must fit even at machine integer limits.
#[inline]
pub fn fits(room: usize, bytes: usize, following: u32, next: Option<OpCode>) -> (ok: bool)
    ensures
        following == 0 ==> (ok <==> bytes <= room),
        following != 0 && next == Some(OpCode::Setattr) ==>
            (ok <==> bytes as int + 12 <= room as int),
        following != 0 && next != Some(OpCode::Setattr) ==>
            (ok <==> bytes as int + 8 <= room as int),
{
    bytes <= room && (following == 0 || error_size(next) <= room - bytes)
}

/// Finish one operation after its status word is patched. A failure
/// terminates the compound. Only SETATTR and denied LOCK/LOCKT replies
/// can retain an error body here. The caller supplies the payload start.
#[inline]
pub fn finish_operation(
    out: &mut Vec<u8>,
    payload: usize,
    opcode: OpCode,
    index: u32,
    error: Option<u32>,
) -> (stop: Option<(u32, u32)>)
    requires
        payload <= old(out).len(),
        index < u32::MAX,
    ensures
        stop is Some <==> error is Some,
        stop matches Some((status, done)) ==> error == Some(status) && done == index + 1,
        error is None ==> final(out)@ == old(out)@,
        error is Some && opcode == OpCode::Commit ==> final(out)@ == old(out)@[..payload],
        error is Some && opcode != OpCode::Setattr &&
            !((opcode == OpCode::Lock || opcode == OpCode::Lockt) && error == Some(DENIED))
            ==> final(out)@ == old(out)@[..payload],
        opcode == OpCode::Setattr ||
            ((opcode == OpCode::Lock || opcode == OpCode::Lockt) && error == Some(DENIED))
            ==> final(out)@ == old(out)@,
{
    match error {
        None => None,
        Some(status) => {
            let keeps_body = match opcode {
                OpCode::Setattr => true,
                OpCode::Lock | OpCode::Lockt => status == DENIED,
                _ => false,
            };
            if !keeps_body {
                out.truncate(payload);
            }
            Some((status, index + 1))
        },
    }
}

} // verus!

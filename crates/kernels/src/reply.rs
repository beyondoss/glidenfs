//! NFSv4.1 reply admission for a supplied channel and operation (RFC 8881 §2.10.6.4).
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
        cache_requested && result.0 == cached ==> result.1 == 10067,
        !cache_requested || result.0 != cached ==> result.1 == 10066,
{
    if cache_requested && cached <= response {
        (cached, 10067)
    } else {
        (response, 10066)
    }
}

/// Bytes for opcode and status, plus SETATTR's empty attrsset bitmap.
#[inline]
pub fn error_size(opcode: u32) -> (size: usize)
    ensures
        opcode == 34 ==> size == 12,
        opcode != 34 ==> size == 8,
{
    if opcode == 34 { 12 } else { 8 }
}

/// The payload and the next size error must fit even at machine integer limits.
#[inline]
pub fn fits(room: usize, bytes: usize, following: u32, opcode: u32) -> (ok: bool)
    ensures
        following == 0 ==> (ok <==> bytes <= room),
        following != 0 && opcode == 34 ==> (ok <==> bytes as int + 12 <= room as int),
        following != 0 && opcode != 34 ==> (ok <==> bytes as int + 8 <= room as int),
{
    bytes <= room && (following == 0 || error_size(opcode) <= room - bytes)
}

} // verus!

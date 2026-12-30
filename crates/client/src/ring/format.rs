//! The bytes of a segment. Everything starts on a page: the segment's header,
//! then entry after entry.
//!
//! ```text
//! segment: magic | version | owner                                 (one page)
//! entry:   magic | length | checksum | stamp | XDR of time and change
//!          zeros to the next page
//! ```
//!
//! The checksum covers the stamp, the length and the change. An entry that does
//! not check is torn, and the log ends before it.
use super::{Mount, Stamp};
use glidenfs_kernels::ownership::{Boot, GrantId, NodeId, OwnerId, Position};
use std::io;

/// Entries and headers start at multiples of this: writing whole pages never
/// reads one back.
pub(super) const PAGE: usize = 4096;
/// The layout's version. Another is refused.
const VERSION: u32 = 1;
const SEGMENT: [u8; 8] = *b"GNFSRING";
const ENTRY: [u8; 4] = *b"GNFE";
/// Magic, version, owner.
const SEGMENT_HEADER: usize = 8 + 4 + 16;
/// Magic, length of the change, checksum, then the stamp.
pub(super) const HEADER: usize = 4 + 4 + CHECKSUM + STAMP;
const CHECKSUM: usize = 16;
/// Eight numbers and a flag.
const STAMP: usize = 8 * 8 + 1;

pub(super) fn segment_header(owner: OwnerId) -> Vec<u8> {
    let mut page = [&SEGMENT[..], &VERSION.to_le_bytes(), &owner.0.to_le_bytes()].concat();
    page.resize(PAGE, 0);
    page
}

/// The owner a segment of this layout names, if `page` starts one.
pub(super) fn segment_owner(page: &[u8]) -> Option<OwnerId> {
    let found = page.get(..SEGMENT_HEADER)?;
    let (kind, owner) = found.split_at_checked(SEGMENT_HEADER - 16)?;
    let ours = segment_header(OwnerId(0));
    (Some(kind) == ours.get(..kind.len())).then(|| {
        owner
            .first_chunk()
            .map(|b| OwnerId(u128::from_le_bytes(*b)))
    })?
}

/// Refuse a segment of another layout or another owner. `Ok(false)`: the worker
/// died making it, and it holds nothing.
pub(super) fn check_segment(page: &[u8], owner: OwnerId) -> io::Result<bool> {
    let Some(found) = page.get(..SEGMENT_HEADER) else {
        return Ok(false);
    };
    if found.iter().all(|byte| *byte == 0) {
        return Ok(false);
    }
    if Some(found) == segment_header(owner).get(..SEGMENT_HEADER) {
        return Ok(true);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("a ring segment of another owner or layout; this is version {VERSION}"),
    ))
}

fn checksum(length: u32, stamp: &[u8], change: &[u8]) -> [u8; CHECKSUM] {
    let mut hash = blake3::Hasher::new();
    hash.update(&length.to_le_bytes())
        .update(stamp)
        .update(change);
    let mut out = [0; CHECKSUM];
    hash.finalize_xof().fill(&mut out);
    out
}

#[allow(clippy::disallowed_methods, reason = "eight bytes each")]
fn stamp_bytes(stamp: &Stamp) -> [u8; STAMP] {
    let numbers = [
        stamp.position.0,
        stamp.boot.0,
        stamp.mount.0,
        stamp.unique,
        stamp.result,
        stamp.grant.0,
        stamp.node.0,
        stamp.size_before,
    ];
    let mut out = [0; STAMP];
    for (to, number) in out.chunks_exact_mut(8).zip(numbers) {
        to.copy_from_slice(&number.to_le_bytes());
    }
    if let Some(flag) = out.last_mut() {
        *flag = u8::from(stamp.linked);
    }
    out
}

fn stamp_read(bytes: &[u8]) -> Option<Stamp> {
    let (numbers, flag) = bytes.split_at_checked(STAMP - 1)?;
    let mut numbers = numbers
        .chunks_exact(8)
        .filter_map(|n| n.try_into().ok().map(u64::from_le_bytes));
    let mut next = move || numbers.next();
    Some(Stamp {
        position: Position(next()?),
        boot: Boot(next()?),
        mount: Mount(next()?),
        unique: next()?,
        result: next()?,
        grant: GrantId(next()?),
        node: NodeId(next()?),
        size_before: next()?,
        linked: *flag.first()? != 0,
    })
}

/// Make an entry of `out`, which is [`HEADER`] bytes of room and then the
/// change: fill the room and pad to whole pages.
#[allow(clippy::disallowed_methods, reason = "cut to the length of the part")]
pub(super) fn seal(stamp: &Stamp, out: &mut Vec<u8>) -> io::Result<()> {
    let change = out.get(HEADER..).ok_or(io::ErrorKind::InvalidInput)?;
    let length = u32::try_from(change.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let stamp = stamp_bytes(stamp);
    let sum = checksum(length, &stamp, change);
    let mut rest = out.as_mut_slice();
    for part in [&ENTRY[..], &length.to_le_bytes(), &sum, &stamp] {
        let (to, after) = rest
            .split_at_mut_checked(part.len())
            .ok_or(io::ErrorKind::InvalidInput)?;
        to.copy_from_slice(part);
        rest = after;
    }
    out.resize(out.len().next_multiple_of(PAGE), 0);
    Ok(())
}

/// How long the entry that starts with `header` says it is, without its
/// padding, if it is one and no longer than `most`.
pub(super) fn length(header: &[u8], most: u64) -> Option<usize> {
    let (magic, rest) = header.split_first_chunk::<4>()?;
    let length = u32::from_le_bytes(*rest.first_chunk()?);
    let whole = HEADER.checked_add(usize::try_from(length).ok()?)?;
    (*magic == ENTRY && whole as u64 <= most).then_some(whole)
}

/// The stamp and change of a whole entry, or `None` if it is torn.
pub(super) fn read(whole: &[u8]) -> Option<(Stamp, &[u8])> {
    let (header, change) = whole.split_at_checked(HEADER)?;
    let length = u32::from_le_bytes(header.get(4..8)?.try_into().ok()?);
    let sum = header.get(8..8 + CHECKSUM)?;
    let stamp = header.get(8 + CHECKSUM..)?;
    let checks =
        usize::try_from(length).ok()? == change.len() && sum == checksum(length, stamp, change);
    checks
        .then(|| stamp_read(stamp))
        .flatten()
        .map(|s| (s, change))
}

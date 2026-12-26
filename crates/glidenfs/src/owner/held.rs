//! The partial NAMES the export holds after a restart. A log's names are kept
//! until its last page, and every owner of every sandbox sends its own, so how
//! many are kept at once is bounded here: [`NAMES_HELD`] in all, one for each
//! sandbox, each for a lease at most, or, from the last page on, until the
//! server has looked the names up. A first page past that is told to wait,
//! with nothing taken; a later page is never refused, so whoever is let in can
//! finish.
use super::replay::{NAME_BYTES, NameChange};
use glidenfs_wire::owner as wire;

/// The most partial NAMES held at once. A sandbox has one, so that it takes
/// this many of them together to make the others wait.
pub(crate) const NAMES_HELD: usize = 8;

/// What an entry holds beside its name, generously.
const ENTRY_BYTES: u64 = 256;

const _: () = assert!(size_of::<NameChange>() <= 128);
/// All that is held fits in a quarter of the least `memory.max` the server
/// takes (1 GiB, ARCHITECTURE.md "What the launcher must give").
const _: () = assert!(
    NAMES_HELD as u64 * (NAME_BYTES + wire::NAME_ENTRIES as u64 * ENTRY_BYTES) <= 256 << 20
);

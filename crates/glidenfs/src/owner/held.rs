//! What the export holds of the NAMES sent after a restart: a log's names
//! until its last page, and then what was made of them until the repeat is
//! over. Every owner of every sandbox sends its own, so how many are kept at
//! once is bounded here: [`NAMES_HELD`] in all, one for each sandbox, each for a
//! lease in which nothing of it is done, or, from the last page on, until the
//! server has looked the names up. A first page past that is told to wait, with
//! nothing taken; a later page is never refused, so whoever is let in can
//! finish.
use super::replay::{NAME_BYTES, NameChange};
use glidenfs_wire::owner as wire;

/// The most partial NAMES held at once. A sandbox has one, so that it takes
/// this many of them together to make the others wait.
pub(crate) const NAMES_HELD: usize = 8;

/// What an entry holds beside its name, generously.
const ENTRY_BYTES: u64 = 256;

/// What a repeat keeps of an entry: a create's kind and id (48 bytes, 40 for
/// what a rename or remove expects, 8 for an id that is gone) in tables that
/// are at worst a little over twice as large as what is in them.
const REPLAY_BYTES: u64 = 96;

const _: () = assert!(size_of::<NameChange>() <= 128);
/// All that is held fits in a quarter of the least `memory.max` the server
/// takes (1 GiB, ARCHITECTURE.md "What the launcher must give").
const _: () = assert!(
    NAMES_HELD as u64 * (NAME_BYTES + wire::NAME_ENTRIES as u64 * (ENTRY_BYTES + REPLAY_BYTES))
        <= 256 << 20
);

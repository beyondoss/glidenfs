//! A story. Removing any step leaves a valid plan: a step without a target is skipped by the world.

use serde::{Deserialize, Serialize};

pub const CLIENTS: u8 = 4;
/// Files all clients open by name.
pub const FILES: u8 = 3;
/// Eight-byte blocks written and read in each file.
pub const BLOCKS: u8 = 3;
/// Names of one client's own, which it alone makes, renames and unlinks.
pub const NAMES: u8 = 3;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Plan<W = What> {
    /// Seeds the schedule, the network's delays and everything the server draws.
    pub seed: u64,
    /// The server's lease and grace period.
    pub lease_s: u32,
    pub steps: Vec<Step<W>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Step<W = What> {
    /// Not before this long after the story began.
    pub at_ms: u32,
    pub what: W,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum What {
    Act { client: u8, act: Act },
    /// The server is killed, and started again `down_ms` later.
    Kill { down_ms: u32 },
    /// The server is told to stop, as for an update, and started again `down_ms` later with what the stop saved. While it starts, the disk
    /// cannot read the file `unreadable`.
    Stop { down_ms: u32, unreadable: Option<u8> },
    /// A copy of the volume is taken. Only while no server runs.
    Copy,
    /// The volume goes back to that copy. Only while no server runs.
    Restore,
    /// One client's link to the server is broken for `ms`, and then heals.
    Link { client: u8, state: LinkState, ms: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkState {
    Healthy,
    /// Connections are reset.
    Cut,
    /// Nothing passes either way, and nothing is lost.
    Silent,
    /// What the client sends arrives; nothing comes back. Healing resets the connections, so the replies are lost.
    LoseReplies,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pair {
    WriteClose,
    ReadClose,
    WriteWrite,
    WriteRead,
    WriteResize,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum Act {
    Open { file: u8 },
    /// An open that lets nobody else have the file open.
    OpenAlone { file: u8 },
    /// An open by filehandle, of a file it had open before.
    OpenHandle { file: u8 },
    /// Set the file's size, under no open: to more than anything written, so no write is cut off.
    Resize { file: u8 },
    Write { file: u8, block: u8 },
    Commit { file: u8 },
    Read { file: u8, block: u8 },
    Lock { file: u8, range: u8, exclusive: bool },
    Unlock { file: u8 },
    /// TEST_STATEID of the lock held: the client asks whether it still has it.
    Test { file: u8 },
    Close { file: u8 },
    /// GETATTR of the file's change value.
    Look { file: u8 },
    /// Take the file's name away, whoever has it open. The next open by name makes another file.
    Remove { file: u8 },
    /// Close everything, destroy the session and the client ID, each on a connection of its own, and join again.
    Leave,
    Make { name: u8 },
    Rename { name: u8, to: u8 },
    /// Two calls of one client at once, each in a slot of its own.
    Together { file: u8, block: u8, pair: Pair },
    /// A call, and then another user's with the same sequence id, which must not be answered with the first one's reply.
    Reuse { file: u8 },
    Unlink { name: u8 },
}

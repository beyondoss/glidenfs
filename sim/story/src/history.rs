//! What happened, as facts: what each client asked and what it was answered. No verdicts.

use serde::{Deserialize, Serialize};

/// A file as the server names it (its filehandle), numbered as first seen.
pub type Object = u32;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Op {
    Open { file: u8, by_handle: bool, alone: bool },
    /// `stable`: asked to be on disk before it is answered, so that no COMMIT follows.
    Write { object: Object, block: u8, tag: u64, stable: bool },
    Commit { object: Object },
    Read { object: Object, block: u8 },
    Lock { object: Object, range: u8, exclusive: bool },
    Unlock { object: Object },
    Test { object: Object },
    Close { object: Object },
    Resize { object: Object },
    /// What it saw is the change value.
    Look { object: Object },
    /// Denied: there was no such name.
    Remove { file: u8 },
    Leave,
    /// A sequence id used again by another user. Ok: it did not get the reply that was kept.
    Reuse { object: Object },
    Make { name: u8 },
    Rename { name: u8, to: u8 },
    Unlink { name: u8 },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Outcome {
    /// Done as asked.
    Ok,
    /// What a READ saw; 0 is a block never written.
    Value(u64),
    /// A conflicting lock or share is held.
    Denied,
    /// The server answered this status.
    Status(u32),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Event {
    /// The first: the server's lease.
    Began { lease_s: u32 },
    Asked { client: u8, id: u64, at_us: u64, op: Op },
    /// `resent`: sent more than once on the same slot and sequence id, in the same session.
    Answered { client: u8, id: u64, at_us: u64, outcome: Outcome, resent: bool },
    /// The OPEN `id` was of this file.
    Named { client: u8, id: u64, object: Object },
    /// What the call `id` was told of the shared directory's change value (change_info4), if told that nothing came between.
    Moved { client: u8, id: u64, before: u64, after: u64 },
    /// The client gave up: no answer came for this long after every fault had healed.
    Unanswered { client: u8, id: u64, at_us: u64, why: String },
    /// The client was told it no longer holds what it held of this file: its lease ran out, or a reclaim was refused.
    /// `status`: what the server answered.
    Lost { client: u8, object: Object, status: u32, at_us: u64 },
    /// The call was sent again as a new request, under a new open.
    Sent { client: u8, id: u64, at_us: u64 },
    Killed { at_us: u64 },
    Started { at_us: u64 },
    /// The server stopped when told to, and said whether it saved everything.
    Stopped { clean: bool, at_us: u64 },
    /// The disk cannot read one of the files, until `Readable`.
    Unreadable { at_us: u64 },
    Readable { at_us: u64 },
    /// A step of the plan found nothing to act on.
    Skipped { client: u8, act: String, at_us: u64 },
    /// A copy of the volume was taken, or the volume went back to it.
    Copied { at_us: u64 },
    Restored { at_us: u64 },
    Link { client: u8, state: String, at_us: u64 },
    /// The story ran to its end.
    End { at_us: u64 },
}

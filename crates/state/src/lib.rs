//! One export's protocol state and the single way to change it.
//!
//! The server runs a COMPOUND; `State` decides one operation at a time.
//! Every method takes data and returns what to run, close and drop. Nothing
//! here does I/O. `drive` is the loop around it.
//!
//! A request's path:
//! 1. `State::admit` (`session::sequence`): SEQUENCE runs it, replays it or
//!    refuses it.
//! 2. `State::operation`, for each operation that touches shared state: it has
//!    a result, asks for a plan (`State::finished` moves it on), or is parked
//!    in a queue (`reserve`). Between operations it holds nothing.
//! 3. `State::complete` records the reply in the slot, before it is sent.
//!
//! `session::lease` expires clients, `recovery` runs the grace period, and
//! `room` makes space in a full table. `bounded` limits every table.
// One process serves every volume, so a panic in shipped code ends all of
// their requests: arithmetic says what it does at its bounds, and nothing
// asserts.
#![cfg_attr(
    not(test),
    deny(clippy::arithmetic_side_effects, clippy::disallowed_macros)
)]
#![cfg_attr(test, allow(clippy::disallowed_methods))]
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod bounded;
mod carry;
mod drive;
mod files;
mod holding;
mod image;
#[cfg(test)]
mod model;
mod op;
mod owners;
mod plan;
#[cfg(feature = "probe_extern_std")]
pub mod probes;
mod recovery;
mod reply;
mod reserve;
mod room;
mod session;
mod state;
#[cfg(feature = "test-util")]
mod test_util;
mod types;

pub use glidenfs_kernels::STAGED_PREFIX;

pub use bounded::{Bounded, Full, Limit, Weigh};
pub use carry::Carried;
pub use drive::{Host, drive};
pub use files::View;
pub use image::{ClientImage, CreateImage, HeldImage, Image, Opened, Resumed, StateImage};
pub use op::{How, Locker, MAX_OPS, MAX_OWNER, Op, Sets, Share, Stable, StateId};
pub use plan::{
    At, Done, Entry, Moved, ObjectKind, Outcome, Plan, Table, Ticket, Turn, Undo, Work,
};
pub use recovery::{Found, Recovered, Recovery};
pub use reply::{Change, Flags, Res, Status};
pub use session::{Admission, Admitted, Arrival, Sequence, SessionView};
pub use state::{
    CACHED_REPLY_BYTES, Growth, Limits, RECORD_BYTES, RECORDS, SESSION_BYTES, SLOT_BYTES, SLOTS,
    State,
};
pub use types::{Caller, Channel, ClientId, Conn, Handle, Key, RequestId, SessionId, Types, User};

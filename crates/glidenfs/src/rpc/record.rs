//! Assembling one record (RFC 5531 §11) from however the stream delivers it.
//! The part read so far stays with its connection, so no thread waits for the
//! rest.
use crate::{
    buffers::Buffer,
    limits::{MAX_RECORD, SMALL_RECORD},
};
use glidenfs_kernels::session_replay::reserve_fragment;
use std::io;

/// The record mark's last-fragment bit (RFC 5531 §11).
pub(super) const LAST: u32 = 1 << 31;
/// Fragments one record may arrive in.
const MAX_FRAGMENTS: usize = 256;
pub(super) const BAD_RECORD: &str = "malformed RPC record";

/// What the assembler needs next.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// More of the stream.
    More,
    /// A large buffer, before the fragment its mark announced: enlarge the
    /// record and call [`Assembler::fit`].
    Large,
    /// The record is whole.
    Done,
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
enum State {
    /// Reading a fragment's mark, `have` bytes of it here.
    Mark { bytes: [u8; 4], have: usize },
    /// The mark is read and no room is made for its fragment yet.
    Announced { mark: u32 },
    /// Reading a fragment's body into the record from `at`.
    Body { at: usize, last: bool },
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub(super) struct Assembler {
    state: State,
    fragments: usize,
    /// The largest record this peer may send.
    max: usize,
}

impl Assembler {
    /// `unauthenticated`: a peer on its pre-authentication deadline is only
    /// being turned away; it never gets a large buffer.
    pub(super) fn new(unauthenticated: bool) -> Self {
        Self {
            state: State::Mark {
                bytes: [0; 4],
                have: 0,
            },
            fragments: 0,
            max: if unauthenticated {
                SMALL_RECORD
            } else {
                MAX_RECORD
            },
        }
    }

    /// Whether a record of `length` bytes was being read into a large buffer.
    pub(super) fn wants_large_buffer(&self, length: usize) -> bool {
        length > SMALL_RECORD
    }

    /// Where the next bytes of the stream go. Empty only when the record is
    /// whole or a large buffer is owed.
    pub(super) fn space<'a>(&'a mut self, record: &'a mut Buffer) -> &'a mut [u8] {
        match &mut self.state {
            State::Mark { bytes, have } => bytes.get_mut(*have..).unwrap_or_default(),
            State::Announced { .. } => &mut [],
            State::Body { at, .. } => record.0.get_mut(*at..).unwrap_or_default(),
        }
    }

    /// `n` bytes were put into [`Assembler::space`].
    pub(super) fn filled(&mut self, n: usize, record: &mut Buffer) -> io::Result<Step> {
        match &mut self.state {
            State::Mark { bytes, have } => {
                *have = have.saturating_add(n);
                if *have < bytes.len() {
                    return Ok(Step::More);
                }
                let mark = u32::from_be_bytes(*bytes);
                self.state = State::Announced { mark };
                self.fit(record)
            }
            State::Announced { .. } => Ok(Step::Large),
            State::Body { at, last } => {
                *at = at.saturating_add(n);
                let (at, last) = (*at, *last);
                if at < record.0.len() {
                    return Ok(Step::More);
                }
                self.counted(last)
            }
        }
    }

    /// Make room for the announced fragment. A record above the maximum is
    /// refused from its mark, before its body is read or stored.
    pub(super) fn fit(&mut self, record: &mut Buffer) -> io::Result<Step> {
        let State::Announced { mark } = self.state else {
            return Ok(Step::More);
        };
        let start = record.0.len();
        let end = start.saturating_add((mark & !LAST) as usize);
        if end > SMALL_RECORD && end <= self.max && !record.is_large() {
            return Ok(Step::Large);
        }
        if !reserve_fragment(&mut record.0, mark, self.max) {
            return Err(crate::invalid(BAD_RECORD));
        }
        let last = mark & LAST != 0;
        if record.0.len() == start {
            // An empty fragment has no body to wait for.
            return self.counted(last);
        }
        self.state = State::Body { at: start, last };
        Ok(Step::More)
    }

    fn counted(&mut self, last: bool) -> io::Result<Step> {
        if last {
            return Ok(Step::Done);
        }
        self.fragments = self.fragments.saturating_add(1);
        if self.fragments >= MAX_FRAGMENTS {
            return Err(crate::invalid(BAD_RECORD));
        }
        self.state = State::Mark {
            bytes: [0; 4],
            have: 0,
        };
        Ok(Step::More)
    }
}

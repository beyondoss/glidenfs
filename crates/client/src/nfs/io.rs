//! READ, WRITE and COMMIT. A large transfer is split over several slots, so
//! that several parts are at the server at once, on the one connection.
//!
//! The client keeps no written data. A WRITE that was not stable is durable
//! once a COMMIT answers with the verifier its [`Written`] carries; with
//! another verifier the server restarted and the bytes must be written again.
use super::{
    Class, Client, Cred, Error, OpenId, Result, Session, SessionId, Stateid,
    compound::Ops,
    open::Target,
    session::{Answer, Finished, Patience, Pending},
};
use glidenfs_kernels::opcode::OpCode;
use std::{collections::VecDeque, sync::Arc};

/// The read-ahead of the first sequential read, doubled by each that follows.
const FIRST_AHEAD: u32 = 128 << 10;
/// The most asked for ahead of a sequential reader.
const MOST_AHEAD: u32 = 4 << 20;

/// What a WRITE left at the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    /// The server instance that took the bytes.
    pub verifier: [u8; 8],
    /// They are on its disk already.
    pub stable: bool,
}

fn read_ops(open: &Target, offset: u64, count: u32) -> Result<Ops> {
    let mut ops = Ops::on(&open.handle, OpCode::Read)?;
    ops.bytes.0.extend_from_slice(&open.stateid.0);
    ops.bytes.quad(offset);
    ops.bytes.word(count);
    Ok(ops)
}

/// The data and whether the file ends with it.
fn read_result(answer: &Answer) -> Result<(&[u8], bool)> {
    let mut results = answer.results();
    let x = results.on(OpCode::Read)?;
    let end = x.boolean()?;
    let data = x.opaque(usize::MAX)?;
    Ok((data, end))
}

/// How far ahead to read after a read that did or did not follow the last one.
fn ahead(before: u32, follows: bool) -> u32 {
    if follows {
        before.saturating_mul(2).clamp(FIRST_AHEAD, MOST_AHEAD)
    } else {
        0
    }
}

/// The reads of one open file, asked ahead while they follow one another. What
/// was read ahead is as old as its request: the caller drops the reader
/// ([`Reader::forget`]) when the file may have changed.
pub struct Reader {
    client: Arc<Client>,
    open: OpenId,
    /// Sent and not yet taken, in file order without a hole.
    flights: VecDeque<(u64, u32, Pending)>,
    /// The next offset to ask for.
    asked: u64,
    /// The reply being handed out, and the offset of its first byte.
    have: Option<(u64, Answer)>,
    /// Where the last read ended.
    end: u64,
    ahead: u32,
}

impl Reader {
    /// Drop what was read ahead.
    pub fn forget(&mut self) {
        self.flights.clear();
        self.have = None;
    }

    /// Fill `into` from `offset`; less only at the end of the file.
    pub fn read(&mut self, offset: u64, into: &mut [u8]) -> Result<usize> {
        self.ahead = ahead(self.ahead, offset == self.end);
        let wanted = offset.saturating_add(into.len() as u64);
        let mut filled = 0;
        let mut patience = Patience::new(self.client.patience);
        while filled < into.len() {
            let at = offset + filled as u64;
            let rest = into.get_mut(filled..).unwrap_or_default();
            match self.copy(at, rest)? {
                (0, true) => break,
                (0, false) => {
                    if self.flights.front().is_none_or(|f| f.0 != at) {
                        self.forget();
                        self.asked = at;
                    }
                    self.ask(wanted.saturating_add(self.ahead.into()))?;
                    self.take()?;
                    self.client.check_revoked();
                    if patience.out() {
                        return Err(Error::Unreachable(None));
                    }
                }
                (copied, _) => {
                    filled += copied;
                    patience.renew();
                }
            }
        }
        self.end = offset + filled as u64;
        // Keep the next read's bytes on their way.
        if self.ahead > 0 {
            self.ask(self.end.saturating_add(self.ahead.into()))?;
        }
        Ok(filled)
    }

    /// Copy what is held from `at`; and whether the file ends where it stops.
    fn copy(&self, at: u64, into: &mut [u8]) -> Result<(usize, bool)> {
        let Some((from, answer)) = &self.have else {
            return Ok((0, false));
        };
        let (data, end) = read_result(answer)?;
        let skip = at.checked_sub(*from).and_then(|n| usize::try_from(n).ok());
        let Some(rest) = skip.and_then(|skip| data.get(skip..)) else {
            return Ok((0, false));
        };
        let copied = rest.len().min(into.len());
        if let (Some(to), Some(from)) = (into.get_mut(..copied), rest.get(..copied)) {
            to.copy_from_slice(from);
        }
        Ok((copied, end))
    }

    /// Send reads until `to` is asked for, or no slot is free. One is sent
    /// whenever none is out: only then may this wait for a slot.
    fn ask(&mut self, to: u64) -> Result<()> {
        if self.asked >= to {
            return Ok(());
        }
        let most = self.client.limits()?.read;
        let open = self.client.target(self.open)?;
        while self.asked < to {
            let slot = if self.flights.is_empty() {
                Some(self.client.slots.wait())
            } else {
                self.client.slots.spare()
            };
            let Some(slot) = slot else {
                break;
            };
            let count = u32::try_from(to - self.asked).unwrap_or(most).min(most);
            let session = self.client.session()?;
            let ops = read_ops(&open, self.asked, count)?;
            let class = Class::Repeatable;
            let pending = self
                .client
                .start(slot, session, ops, &open.cred, class, None)?;
            self.flights.push_back((self.asked, count, pending));
            self.asked += u64::from(count);
        }
        Ok(())
    }

    /// Take the oldest reply.
    fn take(&mut self) -> Result<()> {
        let Some((offset, count, mut pending)) = self.flights.pop_front() else {
            return Ok(());
        };
        let finished = self.client.finish(&mut pending)?;
        drop(pending);
        match finished {
            Finished::Reply(answer) => {
                let (data, end) = read_result(&answer)?;
                // A short read leaves a hole before what is on its way.
                if data.len() < count as usize && !end {
                    self.asked = offset + data.len() as u64;
                    self.flights.clear();
                }
                self.have = Some((offset, answer));
            }
            Finished::Again => self.forget(),
            Finished::Later(_) => {
                self.forget();
                return Err(Error::Later);
            }
            Finished::Gone { old, .. } => {
                self.forget();
                self.client.recover(old)?;
            }
        }
        Ok(())
    }
}

/// One part of a transfer.
struct Part<'a> {
    offset: u64,
    data: &'a [u8],
}

fn write_ops(open: &Target, part: &Part<'_>, stable: bool) -> Result<Ops> {
    let mut ops = Ops::on(&open.handle, OpCode::Write)?;
    ops.bytes.0.reserve(part.data.len() + 64);
    ops.bytes.0.extend_from_slice(&open.stateid.0);
    ops.bytes.quad(part.offset);
    // UNSTABLE4 or FILE_SYNC4.
    ops.bytes.word(if stable { 2 } else { 0 });
    ops.bytes.opaque(part.data)?;
    Ok(ops)
}

/// How a round of writes came out.
enum Round {
    Done(Written),
    /// The server lost the session, or restarted under some of the parts:
    /// write them all again.
    Again(Option<SessionId>),
}

impl Client {
    /// Fill `into` from `offset` of an open file; less only at its end.
    /// Nothing is read ahead: what is answered is as new as the call.
    pub fn read(&self, open: OpenId, offset: u64, into: &mut [u8]) -> Result<usize> {
        let held = self.target(open)?;
        self.read_at(&held, offset, into)
    }

    fn read_at(&self, held: &Target, offset: u64, into: &mut [u8]) -> Result<usize> {
        let most = self.limits()?.read;
        let mut filled = 0;
        while let Some(rest) = into.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let count = u32::try_from(rest.len()).unwrap_or(most).min(most);
            let at = offset.saturating_add(filled as u64);
            let answer = self.call(&held.cred, || read_ops(held, at, count))?;
            let (data, end) = read_result(&answer)?;
            let copied = data.len().min(rest.len());
            if let (Some(to), Some(from)) = (rest.get_mut(..copied), data.get(..copied)) {
                to.copy_from_slice(from);
            }
            filled += copied;
            if end || copied == 0 {
                break;
            }
        }
        Ok(filled)
    }

    /// Read the file `handle` names as `cred` may, with no open: what a
    /// file opened under a grant holds at the server.
    pub fn read_handle(
        &self,
        cred: &Cred,
        handle: &[u8],
        offset: u64,
        into: &mut [u8],
    ) -> Result<usize> {
        let held = Target {
            handle: handle.to_vec(),
            stateid: Stateid::default(),
            cred: cred.clone(),
        };
        self.read_at(&held, offset, into)
    }

    /// A reader of `open`.
    pub fn reader(self: &Arc<Self>, open: OpenId) -> Reader {
        Reader {
            client: Arc::clone(self),
            open,
            flights: VecDeque::new(),
            asked: 0,
            have: None,
            end: 0,
            ahead: 0,
        }
    }

    /// Write `data` at `offset`; on the server's disk when this returns if
    /// `stable`, else after a [`Client::commit`]. [`Error::Later`]: write it
    /// all again after a pause.
    pub fn write(&self, open: OpenId, offset: u64, data: &[u8], stable: bool) -> Result<Written> {
        let mut patience = Patience::new(self.patience);
        loop {
            let session = self.session()?;
            match self.write_round(session, open, offset, data, stable)? {
                Round::Done(written) => {
                    self.check_revoked();
                    return Ok(written);
                }
                Round::Again(old) => {
                    if let Some(old) = old {
                        self.recover(old)?;
                    }
                }
            }
            if patience.out() {
                return Err(Error::Unreachable(None));
            }
        }
    }

    /// The parts of `data`, several in flight. However it ends, no part is
    /// still on its way to the server when it returns, so that it cannot land
    /// on a later write.
    fn write_round(
        &self,
        session: Session,
        open: OpenId,
        offset: u64,
        data: &[u8],
        stable: bool,
    ) -> Result<Round> {
        let mut out = VecDeque::new();
        let round = self.write_parts(&mut out, session, open, offset, data, stable);
        for (_, mut pending) in out {
            // What it answers no longer matters.
            drop(self.finish(&mut pending));
        }
        round
    }

    fn write_parts<'a>(
        &self,
        out: &mut VecDeque<(Part<'a>, Pending)>,
        session: Session,
        open: OpenId,
        offset: u64,
        data: &'a [u8],
        stable: bool,
    ) -> Result<Round> {
        let open = self.target(open)?;
        let most = self.limits()?.write as usize;
        let mut parts: VecDeque<_> = data
            .chunks(most)
            .enumerate()
            .map(|(n, data)| Part {
                offset: offset + (n * most) as u64,
                data,
            })
            .collect();
        if parts.is_empty() {
            // Nothing to write is a WRITE of nothing: the server still says
            // whether it may be, and under which verifier.
            parts.push_back(Part { offset, data });
        }
        let mut written: Option<Written> = None;
        loop {
            while let Some(part) = parts.front() {
                let slot = if out.is_empty() {
                    Some(self.slots.wait())
                } else {
                    // None to spare: the part waits for one of ours.
                    self.slots.spare()
                };
                let Some(slot) = slot else {
                    break;
                };
                let ops = write_ops(&open, part, stable)?;
                let class = Class::Repeatable;
                let pending = self.start(slot, session, ops, &open.cred, class, None)?;
                if let Some(part) = parts.pop_front() {
                    out.push_back((part, pending));
                }
            }
            let Some((part, mut pending)) = out.pop_front() else {
                break;
            };
            let finished = self.finish(&mut pending)?;
            drop(pending);
            let answer = match finished {
                Finished::Reply(answer) => answer,
                Finished::Again => return Ok(Round::Again(None)),
                Finished::Later(_) => return Err(Error::Later),
                Finished::Gone { old, .. } => return Ok(Round::Again(Some(old))),
            };
            let (count, this) = write_result(&answer)?;
            if written.is_some_and(|w| w.verifier != this.verifier) {
                return Ok(Round::Again(None));
            }
            written = Some(Written {
                stable: this.stable && written.is_none_or(|w| w.stable),
                ..this
            });
            if let Some(rest) = part.data.get(count..).filter(|rest| !rest.is_empty()) {
                if count == 0 {
                    return Err(Error::Protocol("a WRITE that took nothing"));
                }
                parts.push_front(Part {
                    offset: part.offset + count as u64,
                    data: rest,
                });
            }
        }
        written
            .map(Round::Done)
            .ok_or(Error::Protocol("no WRITE was answered"))
    }

    /// Make every earlier write of `open`'s file durable, and give the
    /// verifier to compare with theirs.
    pub fn commit(&self, open: OpenId) -> Result<[u8; 8]> {
        let held = self.target(open)?;
        let answer = self.call(&held.cred, || {
            let mut ops = Ops::on(&held.handle, OpCode::Commit)?;
            ops.bytes.quad(0);
            ops.bytes.word(0);
            Ok(ops)
        })?;
        let verifier = answer.results().on(OpCode::Commit)?.fixed()?;
        Ok(verifier)
    }
}

/// The bytes taken, and how.
fn write_result(answer: &Answer) -> Result<(usize, Written)> {
    let mut results = answer.results();
    let x = results.on(OpCode::Write)?;
    let count = x.word()? as usize;
    let stable = x.word()? == 2;
    let verifier = x.fixed()?;
    Ok((count, Written { verifier, stable }))
}

//! READ and WRITE. A large write is split over several slots, so that several
//! parts are at the server at once, on the one connection.
//!
//! Every WRITE is stable: on the server's disk when it is answered. Nothing
//! written is kept, and nothing is read ahead: the guest's kernel does that.
use super::{
    Class, Client, Cred, Error, OpenId, Result, SessionId, Stateid,
    compound::Ops,
    establish::Whole,
    open::Target,
    session::{Answer, Backoff, Finished, Patience, Pending},
};
use glidenfs_kernels::opcode::OpCode;
use std::{collections::VecDeque, sync::atomic::Ordering};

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

/// One part of a transfer.
struct Part<'a> {
    offset: u64,
    data: &'a [u8],
}

/// FILE_SYNC4.
const STABLE: u32 = 2;

fn write_ops(open: &Target, part: &Part<'_>) -> Result<Ops> {
    let mut ops = Ops::on(&open.handle, OpCode::Write)?;
    ops.bytes.0.reserve(part.data.len() + 64);
    ops.bytes.0.extend_from_slice(&open.stateid.0);
    ops.bytes.quad(part.offset);
    ops.bytes.word(STABLE);
    ops.bytes.opaque(part.data)?;
    Ok(ops)
}

/// APPEND: WRITE's arguments without the offset.
fn append_ops(open: &Target, data: &[u8]) -> Result<Ops> {
    let mut ops = Ops::on(&open.handle, OpCode::Append)?;
    ops.bytes.0.reserve(data.len() + 64);
    ops.bytes.0.extend_from_slice(&open.stateid.0);
    ops.bytes.word(STABLE);
    ops.bytes.opaque(data)?;
    Ok(ops)
}

/// How a round of writes came out.
enum Round {
    Done,
    /// The server lost the session: write them all again.
    Again(Option<SessionId>),
}

impl Client {
    /// Fill `into` from `offset` of an open file; less only at its end.
    /// Nothing is read ahead: what is answered is as new as the call.
    pub fn read(&self, open: OpenId, offset: u64, into: &mut [u8]) -> Result<usize> {
        self.read_at(&|| self.target(open), offset, into)
    }

    /// `named` is asked for each send: a new session gives an open another
    /// stateid.
    #[allow(clippy::disallowed_methods, reason = "both are cut to one length")]
    fn read_at(
        &self,
        named: &dyn Fn() -> Result<Target>,
        offset: u64,
        into: &mut [u8],
    ) -> Result<usize> {
        let held = named()?;
        let most = self.limits()?.read;
        let mut filled = 0;
        while let Some(rest) = into.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let count = u32::try_from(rest.len()).unwrap_or(most).min(most);
            let at = offset.saturating_add(filled as u64);
            let answer = self.call(&held.cred, || read_ops(&named()?, at, count))?;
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
        let held = || -> Result<Target> {
            Ok(Target {
                handle: handle.to_vec(),
                stateid: Stateid::default(),
                cred: cred.clone(),
            })
        };
        self.read_at(&held, offset, into)
    }

    /// Write `data` at `offset`; on the server's disk when this returns.
    /// [`Error::Later`]: write it all again after a pause.
    ///
    /// Answers how much was written: less than all of `data` when the server
    /// took the start of it and then refused the rest, as a full disk does.
    pub fn write(&self, open: OpenId, offset: u64, data: &[u8]) -> Result<usize> {
        self.write_as(open, offset, data, false)
    }

    /// [`Client::write`] of the kernel's pages, which no program waits in.
    /// Once one has run out of patience, these fail at once until the server
    /// answers again: a lock of any mount may be waiting for every write back
    /// on the machine, and one program's steady writes to a volume that is
    /// gone would hold it for good. The kernel keeps the failure for the
    /// program's `fsync` or `close`.
    pub fn write_back(&self, open: OpenId, offset: u64, data: &[u8]) -> Result<usize> {
        let done = self.write_as(open, offset, data, true);
        if matches!(done, Err(Error::Unreachable(_))) {
            self.gone.store(true, Ordering::Release);
        }
        done
    }

    /// [`Error::Unreachable`] for a write back while the server is known to be
    /// gone.
    fn wanted(&self, back: bool) -> Result<()> {
        if back && self.gone.load(Ordering::Acquire) {
            return Err(Error::Unreachable(None));
        }
        Ok(())
    }

    fn write_as(&self, open: OpenId, offset: u64, data: &[u8], back: bool) -> Result<usize> {
        let mut stored = 0;
        let done = self.write_rounds(open, offset, data, back, &mut stored);
        counted(done.map(|()| data.len()), stored)
    }

    /// [`Client::write`], with what is known stored from the start of `data`
    /// left in `stored`.
    fn write_rounds(
        &self,
        open: OpenId,
        offset: u64,
        data: &[u8],
        back: bool,
        stored: &mut usize,
    ) -> Result<()> {
        let mut patience = Patience::new(self.patience);
        loop {
            self.wanted(back)?;
            let session = self.session()?;
            let whole = Part { offset, data };
            match self.write_round(session, open, whole, back, stored)? {
                Round::Done => {
                    self.check_revoked();
                    return Ok(());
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

    /// Write `data` at the end of the file, wherever that is when the server
    /// runs it: another sandbox's append is never written over. A second run
    /// would add the bytes twice, so it goes as a call that must not run
    /// twice; with the session lost and no reply it is
    /// [`Error::Indeterminate`]. A payload over the server's `maxwrite` goes
    /// in parts, between which another's append may land.
    /// [`Error::Later`]: nothing of it ran; append it again after a pause.
    ///
    /// Answers how much was appended: less than all of `data` when the server
    /// took the start of it and then refused the rest, as a full disk does,
    /// or would not take it in time. A caller told of none of it would append
    /// those bytes a second time.
    pub fn append(&self, open: OpenId, data: &[u8]) -> Result<usize> {
        let mut appended = 0;
        let done = self.append_parts(open, data, &mut appended);
        counted(done, appended)
    }

    /// [`Client::append`], with how much the server has taken left in
    /// `appended`.
    fn append_parts(&self, open: OpenId, data: &[u8], appended: &mut usize) -> Result<usize> {
        let most = self.limits()?.write as usize;
        let mut backoff = Backoff::new(self.patience);
        let mut rest = data;
        loop {
            let held = self.target(open)?;
            let ops = append_ops(&held, rest.get(..most).unwrap_or(rest))?;
            let session = self.session()?;
            let slot = self.slots.wait(crate::fuse::On::Slot);
            let mut pending = self.start(slot, session, ops, &held.cred, Class::Once, None)?;
            let finished = self.finish(&mut pending)?;
            drop(pending);
            match finished {
                Finished::Reply(answer) | Finished::Unasked(answer) => {
                    let count = write_result(&answer, OpCode::Append)?;
                    if count == 0 && !rest.is_empty() {
                        return Err(Error::Protocol("a WRITE that took nothing"));
                    }
                    rest = rest.get(count..).unwrap_or_default();
                    *appended = data.len() - rest.len();
                    if rest.is_empty() {
                        self.check_revoked();
                        return Ok(data.len());
                    }
                    continue;
                }
                Finished::Gone { old, again } => {
                    self.recover(old)?;
                    if again.is_none() {
                        return Err(Error::Indeterminate);
                    }
                }
                Finished::Later(_) if *appended == 0 => return Err(Error::Later),
                // Part of it is written: the rest is waited for here.
                Finished::Later(_) | Finished::Again(_) => {}
            }
            // Every way here, the part just sent did not run.
            if !backoff.wait(&mut crate::wait::on(crate::fuse::On::ServerLater)) {
                return match *appended {
                    0 => Err(Error::Unreachable(None)),
                    appended => Ok(appended),
                };
            }
        }
    }

    /// The parts of `data`, several in flight. However it ends, no part is
    /// still on its way to a server that answers, so that it cannot land on a
    /// later write: each reply is waited for ([`Client::finish`]).
    fn write_round(
        &self,
        session: Whole,
        open: OpenId,
        whole: Part<'_>,
        back: bool,
        stored: &mut usize,
    ) -> Result<Round> {
        let mut out = VecDeque::new();
        let round = self.write_parts(&mut out, session, open, whole, back, stored);
        for (_, mut pending) in out {
            // What it answers no longer matters.
            drop(self.finish(&mut pending));
        }
        round
    }

    fn write_parts<'a>(
        &self,
        out: &mut VecDeque<(Part<'a>, Pending)>,
        session: Whole,
        open: OpenId,
        whole: Part<'a>,
        back: bool,
        stored: &mut usize,
    ) -> Result<Round> {
        let Part { offset, data } = whole;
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
            // whether it may be.
            parts.push_back(Part { offset, data });
        }
        loop {
            while let Some(part) = parts.front() {
                let slot = if out.is_empty() {
                    Some(self.slots.wait(crate::fuse::On::Slot))
                } else {
                    // None to spare: the part waits for one of ours.
                    self.slots.spare()
                };
                let Some(slot) = slot else {
                    break;
                };
                // The wait for a slot may have been long.
                self.wanted(back)?;
                let ops = write_ops(&open, part)?;
                let class = Class::Write;
                let mut pending = self.start(slot, session, ops, &open.cred, class, None)?;
                pending.back = back;
                if let Some(part) = parts.pop_front() {
                    out.push_back((part, pending));
                }
            }
            let Some((part, mut pending)) = out.pop_front() else {
                break;
            };
            // Nothing before the first byte not yet answered for is in doubt.
            let unanswered = out
                .iter()
                .map(|(part, _)| part)
                .chain(&parts)
                .chain([&part])
                .map(|part| part.offset)
                .min()
                .unwrap_or(offset);
            *stored = (*stored).max(usize::try_from(unanswered - offset).unwrap_or(0));
            let finished = self.finish(&mut pending)?;
            drop(pending);
            let answer = match finished {
                Finished::Reply(answer) | Finished::Unasked(answer) => answer,
                Finished::Again(_) => return Ok(Round::Again(None)),
                Finished::Later(_) => return Err(Error::Later),
                Finished::Gone { old, .. } => return Ok(Round::Again(Some(old))),
            };
            let count = write_result(&answer, OpCode::Write)?;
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
        Ok(Round::Done)
    }
}

/// What to tell of a write that ended in `done` after the server took `taken`
/// bytes from its start. A refusal then is told as the shorter count: the
/// caller's next write meets it again. An end that leaves unknown whether
/// more ran is told as it is.
fn counted(done: Result<usize>, taken: usize) -> Result<usize> {
    match done {
        Err(
            Error::Status { .. }
            | Error::Interrupted
            | Error::Lost
            | Error::NotOpen
            | Error::Unkept(_),
        ) if taken > 0 => Ok(taken),
        done => done,
    }
}

/// The bytes taken.
fn write_result(answer: &Answer, op: OpCode) -> Result<usize> {
    let mut results = answer.results();
    let x = results.on(op)?;
    let count = x.word()? as usize;
    if x.word()? != STABLE {
        return Err(Error::Protocol("a stable WRITE left unstable"));
    }
    Ok(count)
}

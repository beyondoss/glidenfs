//! The calls that must not run twice, and what a successor does with the ones
//! its predecessor had on the way (design section 3).
//!
//! Such a call is made through a [`Request`], named by the program's own
//! request. It is written down with its bytes before it is sent, and its slot
//! is not used again until the `Request` is dropped, so that until the program
//! has its answer a successor can send the same bytes on the same slot and get
//! the server's cached reply.
use super::{
    Client, Cred, Error, Kept, OpenState, Opened, Result, Unique,
    compound::Ops,
    decide::Class,
    open::{close_ops, opened},
    session::{Answer, Finished, OPS_AT, Pending, Slot, Take},
    tracing_line,
};
use glidenfs_kernels::opcode::OpCode;
use std::{collections::HashSet, sync::atomic::Ordering, time::Instant};

/// What an earlier process left.
#[derive(Default)]
pub(super) struct Resumed {
    /// Requests it may have sent, each with its slot held for it.
    kept: Vec<(Slot, Kept)>,
    /// Requests whose session is gone, so that whether they ran is unknown.
    doubtful: HashSet<Unique>,
}

/// One request of the program.
pub struct Request<'a> {
    pub(super) client: &'a Client,
    pub(super) unique: Unique,
    /// The last call answered, which holds its slot.
    held: Option<Pending<'a>>,
}

impl Drop for Request<'_> {
    fn drop(&mut self) {
        self.held = None;
        self.client.check_revoked();
    }
}

impl<'a> Request<'a> {
    /// Make one call that must not run twice, or finish the one an earlier
    /// process made for this request.
    pub(super) fn once(&mut self, cred: &Cred, build: impl Fn() -> Result<Ops>) -> Result<Answer> {
        let client = self.client;
        // Give the slot back before waiting for one.
        self.held = None;
        let deadline = Instant::now() + client.patience;
        loop {
            let ops = build()?;
            let mut pending = match client.claim(self.unique, &ops)? {
                Some(resumed) => resumed,
                None => {
                    let session = client.session()?;
                    let keep = Some(self.unique);
                    let started =
                        client.start(session, &ops, cred, Class::Once, keep, Take::Wait)?;
                    started.ok_or(Error::Protocol("no slot"))?
                }
            };
            match client.finish(&mut pending)? {
                Finished::Reply(answer) => {
                    self.held = Some(pending);
                    return Ok(answer);
                }
                Finished::Gone { old, repeatable } => {
                    drop(pending);
                    client.recover(old)?;
                    if !repeatable {
                        return Err(Error::Indeterminate);
                    }
                }
                Finished::Again => {}
            }
            if Instant::now() >= deadline {
                return Err(Error::Unreachable);
            }
        }
    }
}

impl Client {
    /// The calls that must not run twice, for the program's request `unique`.
    pub fn request(&self, unique: Unique) -> Request<'_> {
        Request {
            client: self,
            unique,
            held: None,
        }
    }

    /// Hold the slots whose requests the program still waits for.
    pub(super) fn set_aside(&self, unanswered: &[Unique]) -> Result<()> {
        let mut resumed = self.resumed.lock().map_err(|_| Error::Poisoned)?;
        for (index, kept) in self.store.kept() {
            if unanswered.contains(&kept.unique)
                && let Some(slot) = self.slots.reserve(index)?
            {
                resumed.kept.push((slot, kept));
            }
        }
        Ok(())
    }

    /// The session is being replaced: nothing kept can be answered now.
    pub(super) fn abandon_resumed(&self) -> Result<()> {
        let mut resumed = self.resumed.lock().map_err(|_| Error::Poisoned)?;
        let abandoned: Vec<_> = resumed.kept.drain(..).collect();
        for (slot, kept) in abandoned {
            resumed.doubtful.insert(kept.unique);
            self.slots.put(slot);
        }
        Ok(())
    }

    /// The request kept for `unique` whose operations are exactly `ops`, sent
    /// again. A request whose session is gone answers `Indeterminate`, once.
    fn claim(&self, unique: Unique, ops: &Ops) -> Result<Option<Pending<'_>>> {
        let mut resumed = self.resumed.lock().map_err(|_| Error::Poisoned)?;
        if resumed.doubtful.remove(&unique) {
            return Err(Error::Indeterminate);
        }
        let at = resumed.kept.iter().position(|(_, kept)| {
            kept.unique == unique && kept.request.get(OPS_AT..) == Some(&ops.bytes.0[..])
        });
        let Some((slot, kept)) = at.map(|at| resumed.kept.swap_remove(at)) else {
            return Ok(None);
        };
        drop(resumed);
        self.resume(slot, kept).map(Some)
    }

    /// Close the opens an earlier process sent and nobody waits for.
    pub(super) fn close_orphans(&self, unanswered: &[Unique]) -> Result<()> {
        let orphan =
            |open: &Opened| open.state == OpenState::Pending && !unanswered.contains(&open.unique);
        for open in self.store.opens().into_iter().filter(orphan) {
            match self.close_orphan(&open) {
                Ok(true) => {
                    self.counts.orphans.fetch_add(1, Ordering::Relaxed);
                }
                Ok(false) => {
                    tracing_line(format_args!("open {}: never answered, dropped", open.id.0));
                }
                // The server cannot be asked: the record stays.
                Err(e @ (Error::Unreachable | Error::Poisoned)) => return Err(e),
                Err(e) => {
                    tracing_line(format_args!("open {}: not closed: {e}", open.id.0));
                }
            }
            self.store.drop_open(open.id);
        }
        Ok(())
    }

    /// Learn the orphan's stateid from the server's reply cache and close it.
    /// False if its OPEN was never written down as sent.
    fn close_orphan(&self, open: &Opened) -> Result<bool> {
        let kept = self.store.kept();
        let Some((index, kept)) = kept.into_iter().find(|k| k.1.unique == open.unique) else {
            return Ok(false);
        };
        let Some(slot) = self.slots.reserve(index)? else {
            return Ok(false);
        };
        let mut pending = self.resume(slot, kept)?;
        let answer = match self.finish(&mut pending)? {
            Finished::Reply(answer) => answer,
            Finished::Gone { old, .. } => {
                drop(pending);
                self.recover(old)?;
                return Err(Error::Indeterminate);
            }
            Finished::Again => return Err(Error::Indeterminate),
        };
        drop(pending);
        let (stateid, node) = opened(&mut answer.results())?;
        let session = self.session()?;
        let closed = self.on_new_session(session, &open.cred, Class::Once, || {
            close_ops(&node.handle, stateid)
        })?;
        closed.results().on(OpCode::Close)?;
        Ok(true)
    }
}

//! The calls that must not run twice, and what a successor does with the ones
//! its predecessor had on the way.
//!
//! Such a call is made through a [`Request`], named by the program's own
//! request. It is written down with its bytes before it is sent, and its slot
//! is not used again until the `Request` is dropped, so that until the program
//! has its answer a successor can send the same bytes on the same slot and get
//! the server's cached reply.
use super::{
    Class, Client, Cred, Error, OpenState, Opened, Result, Unique, Waiter,
    compound::Ops,
    open::{close_ops, opened},
    session::{Answer, Backoff, Finished, Later, Patience, Pending},
};
use crate::{log, sync::lock};
use glidenfs_kernels::opcode::OpCode;
use std::{collections::HashSet, sync::atomic::Ordering, time::Instant};

/// What an earlier process left.
#[derive(Default)]
pub(super) struct Resumed {
    /// Requests it may have sent, each with its slot held for it.
    kept: Vec<Pending>,
    /// Requests whose session is gone, so that whether they ran is unknown.
    doubtful: HashSet<Unique>,
}

/// One request of the program.
///
/// A call the server puts off is waited for here: the slot it may still be
/// running on, and the calls already made for this request, must not be let go.
pub struct Request<'a> {
    pub(super) client: &'a Client,
    pub(super) unique: Unique,
    /// The last call that was answered, held for its slot.
    answered: Option<Pending>,
    waiter: Option<Waiter>,
}

impl Request<'_> {
    /// Whose request this is, for while the server puts it off.
    pub fn for_program(mut self, waiter: Waiter) -> Self {
        self.waiter = Some(waiter);
        self
    }

    /// Make one call that must not run twice, or finish the one already made
    /// for this request, by this process or an earlier one.
    pub(super) fn once(&mut self, cred: &Cred, build: impl Fn() -> Result<Ops>) -> Result<Answer> {
        let client = self.client;
        // Give the slot back before waiting for one.
        self.answered = None;
        client.check_revoked();
        // The request the server still runs.
        let mut running: Option<Pending> = None;
        let mut patience = Patience::new(client.patience);
        let mut backoff = Backoff::new(client.patience);
        // Since when the server has only said to ask again, and whether that
        // was said.
        let (mut put_off, mut told) = (None, false);
        loop {
            let ops = build()?;
            let mut pending = match running.take().filter(|p| p.sent.request.asks(&ops)) {
                Some(mut pending) => {
                    client.transmit(&mut pending);
                    pending
                }
                None => match client.claim(self.unique, &ops)? {
                    Some(resumed) => resumed,
                    None => {
                        let session = client.session()?;
                        let slot = client.slots.wait();
                        let keep = Some(self.unique);
                        client.start(slot, session, ops, cred, Class::Once, keep)?
                    }
                },
            };
            match client.finish(&mut pending)? {
                Finished::Reply(answer) => {
                    self.answered = Some(pending);
                    return Ok(answer);
                }
                Finished::Later(later) => {
                    if let Some(waiter) = &self.waiter {
                        let since = *put_off.get_or_insert_with(Instant::now);
                        client.put_off_for(waiter, since.elapsed(), &mut told);
                        // Only one that did not run may be left.
                        if matches!(later, Later::Rebuild) && waiter.gave_up() {
                            return Err(Error::Interrupted);
                        }
                    }
                    backoff.put_off();
                    // An answer to ask again is an answer: the time for none
                    // starts anew.
                    patience.renew();
                    // Rebuilt: it did not run, and its slot is free again.
                    running = matches!(later, Later::Resend).then_some(pending);
                }
                Finished::Gone { old, repeatable } => {
                    put_off = None;
                    drop(pending);
                    client.recover(old)?;
                    if !repeatable {
                        return Err(Error::Indeterminate);
                    }
                }
                Finished::Again => put_off = None,
            }
            if patience.out() {
                return Err(Error::Unreachable(None));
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
            answered: None,
            waiter: None,
        }
    }

    /// Hold the slots whose requests the program still waits for.
    pub(super) fn set_aside(&self, unanswered: &[Unique]) -> Result<()> {
        let mut resumed = lock(&self.resumed);
        for (index, kept) in self.store.kept() {
            if unanswered.contains(&kept.unique)
                && let Some(slot) = self.slots.reserve(index)
            {
                resumed.kept.push(self.kept_request(slot, kept)?);
            }
        }
        Ok(())
    }

    /// The session is being replaced: nothing kept can be answered now.
    pub(super) fn abandon_resumed(&self) {
        let mut resumed = lock(&self.resumed);
        let Resumed { kept, doubtful } = &mut *resumed;
        doubtful.extend(kept.drain(..).filter_map(|pending| pending.sent.keep));
    }

    /// The request kept for `unique` whose operations are exactly `ops`, sent
    /// again. A request whose session is gone answers `Indeterminate`, once.
    fn claim(&self, unique: Unique, ops: &Ops) -> Result<Option<Pending>> {
        let mut resumed = lock(&self.resumed);
        if resumed.doubtful.remove(&unique) {
            return Err(Error::Indeterminate);
        }
        let at = resumed.kept.iter().position(|pending| {
            pending.sent.keep == Some(unique) && pending.sent.request.asks(ops)
        });
        let Some(mut pending) = at.map(|at| resumed.kept.swap_remove(at)) else {
            return Ok(None);
        };
        drop(resumed);
        self.transmit(&mut pending);
        Ok(Some(pending))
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
                    log(format_args!("open {}: never answered, dropped", open.id.0));
                }
                // The server cannot be asked: the record stays.
                Err(e @ (Error::Unreachable(_) | Error::Later)) => return Err(e),
                Err(e) => {
                    log(format_args!("open {}: not closed: {e}", open.id.0));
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
        let Some(slot) = self.slots.reserve(index) else {
            return Ok(false);
        };
        let mut pending = self.kept_request(slot, kept)?;
        self.transmit(&mut pending);
        let finished = self.finish_waiting(&mut pending)?;
        drop(pending);
        let answer = match finished {
            Finished::Reply(answer) => answer,
            Finished::Gone { old, .. } => {
                self.recover(old)?;
                return Err(Error::Indeterminate);
            }
            Finished::Again | Finished::Later(_) => return Err(Error::Indeterminate),
        };
        let (stateid, node) = opened(&mut answer.results())?;
        let session = self.session()?;
        let closed = self.on_new_session(session, &open.cred, Class::Once, || {
            close_ops(&node.handle, stateid)
        })?;
        closed.results().on(OpCode::Close)?;
        Ok(true)
    }
}

//! The calls that must not run twice, and what a successor does with the ones
//! its predecessor had on the way.
//!
//! Such a call is made through a [`Request`], named by the program's own
//! request. It is written down with its bytes before it is sent, and its slot
//! is not used again until the `Request` is dropped, so that until the program
//! has its answer a successor can send the same bytes on the same slot and get
//! the server's cached reply.
//!
//! Nothing holds a lent folder while it waits for the server to be ready. A
//! call the server put off returns, so that its request is let go and made
//! again. Where the request cannot be made again, a call of it having run, the
//! wait is here, and the folders held for it are let go first.
use super::{
    Class, Client, Cred, Error, How, OpenState, Opened, Result, Unique, Waiter,
    compound::Ops,
    counted,
    open::{close_ops, given},
    session::{Backoff, Finished, Later, Patience, Pending, Ran, Unrun},
};
use crate::{log, sync::lock};
use glidenfs_kernels::opcode::OpCode;
use std::{collections::HashSet, time::Instant};

/// What an earlier process left.
#[derive(Default)]
pub(super) struct Resumed {
    /// Requests it may have sent, each with its slot held for it.
    kept: Vec<Pending>,
    /// Requests whose session is gone, so that whether they ran is unknown.
    doubtful: HashSet<Unique>,
}

/// What the next turn of [`Request::once`] sends.
enum Turn {
    /// A new request.
    New(Unrun),
    /// The one the server still runs.
    Same(Pending),
}

/// One request of the program.
pub struct Request<'a> {
    pub(super) client: &'a Client,
    pub(super) unique: Unique,
    /// The last call that was answered, held for its slot.
    answered: Option<Pending>,
    waiter: Option<Waiter>,
    /// A call of this request has run, so it cannot be made again.
    ran: bool,
    /// Lets go of every lent folder held for this request.
    let_go: &'a dyn Fn(),
}

impl<'a> Request<'a> {
    /// Whose request this is, for while the server puts it off.
    pub fn for_program(mut self, waiter: Waiter) -> Self {
        self.waiter = Some(waiter);
        self
    }

    /// The same request of the program, after a call of it that ran: what it
    /// calls is waited for, never begun again. The slot of the earlier call
    /// stays held by the earlier `Request`.
    pub fn following(&self) -> Request<'a> {
        Request {
            client: self.client,
            unique: self.unique,
            answered: None,
            waiter: self.waiter,
            ran: true,
            let_go: self.let_go,
        }
    }

    /// To make a file that must not be there yet. The server knows a call made
    /// again by its verifier, so no other client's may be the same: the
    /// kernel numbers the requests of every mount alike, and those of a copy
    /// go on from the original's.
    #[must_use]
    pub fn exclusive(&self, mode: u32) -> How {
        let client = self.client;
        let mut name = lock(&client.owner).clone();
        name.extend_from_slice(&client.verifier.to_be_bytes());
        name.extend_from_slice(&self.unique.0.to_be_bytes());
        How::Exclusive(mode, crate::hash64(&name).to_be_bytes())
    }

    /// Make one call that must not run twice, or finish the one already made
    /// for this request, by this process or an earlier one.
    pub(super) fn once(&mut self, cred: &Cred, build: impl Fn() -> Result<Ops>) -> Result<Ran> {
        let client = self.client;
        // Give the slot back before waiting for one.
        self.answered = None;
        client.check_revoked();
        // Every way around the loop says what is sent next.
        let mut next = Turn::New(Unrun::FIRST);
        let mut patience = Patience::new(client.patience);
        let mut backoff = Backoff::new(client.patience);
        // Since when the server has only said to ask again, and whether that
        // was said.
        let (mut put_off, mut told) = (None, false);
        loop {
            let ops = build()?;
            // One whose operations are others now is let go, and its slot,
            // before another is waited for.
            let turn = match next {
                Turn::Same(pending) if !pending.sent.request.asks(&ops) => Turn::New(Unrun::FIRST),
                turn => turn,
            };
            let mut pending = match turn {
                Turn::Same(mut pending) => {
                    client.transmit(&mut pending);
                    pending
                }
                Turn::New(_) => match client.claim(self.unique, &ops)? {
                    Some(resumed) => resumed,
                    None => {
                        let session = client.session()?;
                        let slot = client.slots.wait();
                        let keep = Some(self.unique);
                        client.start(slot, session, ops, cred, Class::Once, keep)?
                    }
                },
            };
            next = match client.finish(&mut pending)? {
                Finished::Reply(answer) => {
                    self.answered = Some(pending);
                    self.ran = true;
                    return Ok(Ran::Told(answer));
                }
                Finished::Unasked(answer) => {
                    self.answered = Some(pending);
                    self.ran = true;
                    return Ok(Ran::Unasked(answer));
                }
                // It did not run and nothing before it did: the request
                // starts again, and nothing is left for a successor to send.
                Finished::Later(Later::Rebuild(_)) if !self.ran => {
                    let (slot, sequence) = pending.used();
                    client.store.set_slot(slot, sequence, None)?;
                    let gave_up = self.waiter.as_ref().is_some_and(Waiter::gave_up);
                    return Err(if gave_up {
                        Error::Interrupted
                    } else {
                        Error::NotRun
                    });
                }
                Finished::Later(later) => {
                    if let Some(waiter) = &self.waiter {
                        let since = *put_off.get_or_insert_with(Instant::now);
                        client.put_off_for(waiter, since.elapsed(), &mut told);
                    }
                    // Did not run, after a call that did: waited for here,
                    // holding no lent folder. One the server still runs keeps
                    // what it holds until its answer is known.
                    if matches!(later, Later::Rebuild(_)) {
                        (self.let_go)();
                    }
                    backoff.put_off();
                    // An answer to ask again is an answer: the time for none
                    // starts anew.
                    patience.renew();
                    match later {
                        Later::Resend => Turn::Same(pending),
                        // It did not run, and its slot is free again.
                        Later::Rebuild(unrun) => Turn::New(unrun),
                    }
                }
                Finished::Gone { old, again } => {
                    put_off = None;
                    drop(pending);
                    client.recover(old)?;
                    Turn::New(again.ok_or(Error::Indeterminate)?)
                }
                Finished::Again(unrun) => {
                    put_off = None;
                    Turn::New(unrun)
                }
            };
            if patience.out() {
                return Err(Error::Unreachable(None));
            }
        }
    }
}

impl Client {
    /// The calls that must not run twice, for the program's request `unique`.
    /// `let_go` gives up every lent folder held for it, before any wait for
    /// the server that is made here.
    pub fn request<'a>(&'a self, unique: Unique, let_go: &'a dyn Fn()) -> Request<'a> {
        Request {
            client: self,
            unique,
            answered: None,
            waiter: None,
            ran: false,
            let_go,
        }
    }

    /// Hold the slots whose requests the program still waits for.
    pub(super) fn set_aside(&self, unanswered: &[Unique]) -> Result<()> {
        let mut resumed = lock(&self.resumed);
        let held = self.store.session().map(|session| session.id);
        for (index, kept) in self.store.kept() {
            if unanswered.contains(&kept.unique)
                && let Some(slot) = self.slots.reserve(index)
            {
                let pending = self.kept_request(slot, kept)?;
                // Of a session since replaced, which may be another machine's.
                if held == Some(pending.session()) {
                    resumed.kept.push(pending);
                } else {
                    resumed.doubtful.extend(pending.sent.keep);
                }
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
                Ok(true) => log(format_args!(
                    "orphans_total={}: open {}: never answered, closed",
                    counted(&self.counts.orphans),
                    open.id.0
                )),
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
        let held = self.store.session().map(|session| session.id);
        if held != Some(pending.session()) {
            return Ok(false);
        }
        self.transmit(&mut pending);
        let finished = self.finish_waiting(&mut pending)?;
        drop(pending);
        let answer = match finished {
            // Its attributes are not looked at, so they may be put off.
            Finished::Reply(answer) | Finished::Unasked(answer) => answer,
            Finished::Gone { old, .. } => {
                self.recover(old)?;
                return Err(Error::Indeterminate);
            }
            Finished::Again(_) | Finished::Later(_) => return Err(Error::Indeterminate),
        };
        let mut results = answer.results();
        let stateid = given(&mut results)?;
        let handle = results.ok(OpCode::Getfh)?.opaque(128)?.to_vec();
        let session = self.session()?;
        let closed = self.on_new_session(session, &open.cred, Class::Once, || {
            close_ops(&handle, stateid)
        })?;
        closed.results().on(OpCode::Close)?;
        Ok(true)
    }
}

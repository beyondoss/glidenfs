//! The loop around one operation. It is the only code that runs a `Plan`, and
//! it feeds every result back, so each effect is finished exactly once. A
//! panic in `execute` leaves the State unfinished: the server drops it and
//! recovery takes over.

use crate::plan::{Done, Outcome, Plan, Turn, Work};
use crate::reply::Res;
use crate::state::State;
use crate::types::{RequestId, SessionId, Types};
use alloc::collections::VecDeque;

/// What `drive` needs from the server around the state.
pub trait Host<T: Types> {
    /// Lock the state, call one of its methods, unlock.
    fn locked(&mut self, call: impl FnOnce(&mut State<T>, u64) -> Outcome<T>) -> Outcome<T>;
    /// Do the I/O. This is the only method that may block.
    fn execute(&mut self, work: Work<T>) -> Done<T>;
    /// Hand another request, which was parked, its turn.
    fn resume(&mut self, id: RequestId, turn: Turn<T>);
    /// Close a descriptor nothing uses any more.
    fn close(&mut self, fd: T::Fd);
    /// A session ended and `locked` did not take it.
    fn session_ended(&mut self, _session: SessionId) {}
}

/// Run `call`, and every plan it leads to for `id`. `id` is `None` for an
/// event that belongs to no request (tick, `complete`). Returns `id`'s result;
/// `None` means it is parked and no thread is held for it.
pub fn drive<T: Types>(
    host: &mut impl Host<T>,
    id: Option<RequestId>,
    call: impl FnOnce(&mut State<T>, u64) -> Outcome<T>,
) -> Option<Res<T>> {
    let mut mine = VecDeque::new();
    let mut outcome = host.locked(call);
    let mut result = None;
    loop {
        let Outcome {
            turns,
            plans,
            retired,
            replies,
            ended,
            // The host took it in `locked`.
            full: _,
        } = outcome;
        for session in ended {
            host.session_ended(session);
        }
        for fd in retired {
            host.close(fd);
        }
        drop(replies);
        for (other, turn) in turns {
            match turn {
                Turn::Done(res) if Some(other) == id => result = Some(res),
                Turn::Run(plan) if Some(other) == id => mine.push_back(plan),
                turn => host.resume(other, turn),
            }
        }
        mine.extend(plans);
        let Some(Plan { ticket, work }) = mine.pop_front() else {
            return result;
        };
        let done = host.execute(work);
        outcome = host.locked(|state, now| state.finished(now, ticket, done));
    }
}

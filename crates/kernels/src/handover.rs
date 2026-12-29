//! Which of two servers serves while a new one takes over from the running
//! one. Exactly one does at any moment: the old one stops at a point where no
//! request runs, sends what it holds, and either goes on or says the commit and
//! is gone; the new one serves only after the commit, or when it holds all of
//! the state and the old process has ended.
// The variants are described where they are used, inside `verus!`.
#![allow(missing_docs)]
use vstd::prelude::*;

verus! {

/// Where the running server is.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Old {
    /// Serving, a successor perhaps connected.
    Serving,
    /// Stopped at record boundaries, its state sent or being sent.
    Stopped,
    /// The commit is said: it never writes again.
    Gone,
}

/// What happens to the running server.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum OldEvent {
    /// A successor whose words it takes asks for the state.
    Asked,
    /// The successor holds everything and can serve.
    Ready,
    /// The commit was taken by the socket to the successor, or was not.
    Committed { sent: bool },
    /// Anything that fails: a volume that does not drain, a lost or refusing
    /// successor, a deadline.
    Failed,
}

/// What the running server does.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum OldDoes {
    Nothing,
    /// Stop every connection at a record boundary, then send the state.
    Stop,
    SendCommit,
    /// Tell the successor to leave, then serve on with everything.
    Resume,
    /// End without running anything else.
    Exit,
}

/// The server that serves: the old one while it has not stopped.
pub open spec fn old_serves(old: Old) -> bool {
    old == Old::Serving
}

pub fn old_step(old: Old, event: OldEvent) -> (r: (Old, OldDoes))
    ensures
        // Gone is for good.
        old == Old::Gone ==> r == (Old::Gone, OldDoes::Nothing),
        // It goes only by a commit that was sent, from where it had stopped.
        r.0 == Old::Gone && old != Old::Gone ==> old == Old::Stopped
            && event == (OldEvent::Committed { sent: true }) && r.1 == OldDoes::Exit,
        // Every failure before the commit leaves it serving.
        old != Old::Gone && (event == OldEvent::Failed || event == (OldEvent::Committed {
            sent: false,
        })) ==> old_serves(r.0),
        // The commit is sent only by a stopped server, which stays stopped
        // until it knows what became of it.
        r.1 == OldDoes::SendCommit ==> old == Old::Stopped && r.0 == Old::Stopped,
        // It serves again only by saying so.
        old == Old::Stopped && r.0 == Old::Serving ==> r.1 == OldDoes::Resume,
        // Completeness: an asked server stops, a stopped one commits to a
        // ready successor and leaves once that is sent.
        old == Old::Serving && event == OldEvent::Asked ==> r == (Old::Stopped, OldDoes::Stop),
        old == Old::Stopped && event == OldEvent::Ready ==> r == (Old::Stopped, OldDoes::SendCommit),
        old == Old::Stopped && event == (OldEvent::Committed { sent: true }) ==> r == (
        Old::Gone, OldDoes::Exit),
{
    match (old, event) {
        (Old::Gone, _) => (Old::Gone, OldDoes::Nothing),
        (Old::Serving, OldEvent::Asked) => (Old::Stopped, OldDoes::Stop),
        (Old::Serving, _) => (Old::Serving, OldDoes::Nothing),
        (Old::Stopped, OldEvent::Ready) => (Old::Stopped, OldDoes::SendCommit),
        (Old::Stopped, OldEvent::Committed { sent: true }) => (Old::Gone, OldDoes::Exit),
        (Old::Stopped, OldEvent::Committed { sent: false }) => (Old::Serving, OldDoes::Resume),
        (Old::Stopped, OldEvent::Failed) => (Old::Serving, OldDoes::Resume),
        (Old::Stopped, OldEvent::Asked) => (Old::Stopped, OldDoes::Nothing),
    }
}

/// Where the successor is.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum New {
    /// Taking the state.
    Loading,
    /// It holds all of it and waits for the commit.
    Ready,
    Serving,
    Gone,
}

/// What happens to the successor.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum NewEvent {
    /// Everything came and was taken up.
    Loaded,
    /// The old server says it serves no more.
    Commit,
    /// The old server says it goes on.
    Abort,
    /// The socket to the old server ended with neither: `dead` when the old
    /// process is known to have ended.
    Lost { dead: bool },
    /// Something could not be taken up.
    Failed,
}

/// What the successor does.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum NewDoes {
    Nothing,
    SayReady,
    Serve,
    /// End without running anything: nothing it holds was served.
    Exit,
}

pub open spec fn new_serves(new: New) -> bool {
    new == New::Serving
}

pub fn new_step(new: New, event: NewEvent) -> (r: (New, NewDoes))
    ensures
        new == New::Gone ==> r == (New::Gone, NewDoes::Nothing),
        // A server that serves goes on whatever the old one says.
        new == New::Serving ==> r == (New::Serving, NewDoes::Nothing),
        // It starts to serve only with everything, and only once the old one
        // cannot: it said so, or its process has ended.
        !new_serves(new) && new_serves(r.0) ==> new == New::Ready && (event == NewEvent::Commit
            || event == (NewEvent::Lost { dead: true })) && r.1 == NewDoes::Serve,
        // Completeness.
        new == New::Loading && event == NewEvent::Loaded ==> r == (New::Ready, NewDoes::SayReady),
        new == New::Ready && (event == NewEvent::Commit || event == (NewEvent::Lost { dead: true }))
            ==> r == (New::Serving, NewDoes::Serve),
{
    match (new, event) {
        (New::Gone, _) => (New::Gone, NewDoes::Nothing),
        (New::Serving, _) => (New::Serving, NewDoes::Nothing),
        (New::Loading, NewEvent::Loaded) => (New::Ready, NewDoes::SayReady),
        (New::Ready, NewEvent::Commit) => (New::Serving, NewDoes::Serve),
        (New::Ready, NewEvent::Lost { dead: true }) => (New::Serving, NewDoes::Serve),
        (New::Ready, NewEvent::Loaded) => (New::Ready, NewDoes::Nothing),
        _ => (New::Gone, NewDoes::Exit),
    }
}

} // verus!

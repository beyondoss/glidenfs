//! The points between logging a change and answering it, for a test that kills
//! the worker at each of them. Nothing watches them otherwise.
use glidenfs_kernels::ownership::{
    GrantId,
    holder::{Event, Holder, Tell},
};
use std::sync::OnceLock;

/// Where a change is on its way from the log to its program.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Point {
    /// The entry is in the ring; the holder has not heard.
    Logged,
    /// The holder has heard; the tree does not show it.
    Written,
    /// The tree shows it; the request is not over.
    Shown,
    /// The reply is about to be sent.
    Replying,
    /// The reply is sent; the ring has not been told.
    Replied,
    /// The server answered an APPLY: entries of the log are with it.
    Applied,
    /// A change is about to be asked of the server the plain way.
    Plain,
}

impl Point {
    /// Every point a logged change passes, in order.
    pub const ALL: [Self; 5] = [
        Self::Logged,
        Self::Written,
        Self::Shown,
        Self::Replying,
        Self::Replied,
    ];
}

/// What is told of each point, with the FUSE `unique` of the request; 0 for an
/// entry that does not finish its request.
pub type Watch = fn(Point, u64);

static WATCH: OnceLock<Watch> = OnceLock::new();

/// Have `watch` run at every point from now on. Only the first call counts.
pub fn watch(watch: Watch) {
    let _first = WATCH.set(watch);
}

pub(crate) fn at(point: Point, unique: u64) {
    if let Some(watch) = WATCH.get() {
        watch(point, unique);
    }
}

/// One thing the holder of a mount or its owner link did about lent folders,
/// told to the simulator, which fails a story where it is a step the lending
/// model cannot take.
#[allow(missing_docs, reason = "the fields are the kernels' own, by name")]
pub enum Lent<'a> {
    /// A process took up the holder: the one kept (`resumed`), or a fresh one
    /// over what the log holds.
    Opened { holder: &'a Holder, resumed: bool },
    /// The kernel is about to take `event`.
    Event {
        holder: &'a Holder,
        event: &'a Event,
    },
    /// The kernel is about to answer a program's call.
    Call { holder: &'a Holder },
    /// The kernel is about to say whether a name may be lent to the guest
    /// kernel.
    Lend { holder: &'a Holder },
    /// It took the event or the call.
    Stepped {
        holder: &'a Holder,
        tell: Option<Tell>,
    },
    /// A connection was made.
    Connected,
    /// The link is about to say what is owed.
    Turn {
        owner: u128,
        reclaimed: bool,
        given_up: bool,
    },
    /// HELLO was answered.
    Greeted,
    /// The opens and locks a grant alone protects, about to be given to the
    /// server.
    Adoption {
        number: GrantId,
        opens: usize,
        locks: usize,
    },
    /// A call was composed.
    Sent(Sent),
}

/// A call of the link's.
#[derive(Clone, Copy, Debug)]
#[allow(missing_docs, reason = "the procedures of the wire, by name")]
pub enum Sent {
    Hello,
    Find,
    Apply { number: GrantId },
    Sync,
    Adopt { number: GrantId },
    Release { number: GrantId },
    Renew,
    Grant,
    Sleep,
    Woke,
}

/// What is told of each [`Lent`].
pub type Lending = fn(&Lent<'_>);

static LENDING: OnceLock<Lending> = OnceLock::new();

/// Have `watch` hear every [`Lent`] from now on. Only the first call counts.
pub fn lending(watch: Lending) {
    let _first = LENDING.set(watch);
}

/// Whether anybody listens: what costs something to say is gathered only then.
pub(crate) fn watched() -> bool {
    LENDING.get().is_some()
}

pub(crate) fn lent(fact: &Lent<'_>) {
    if let Some(watch) = LENDING.get() {
        watch(fact);
    }
}

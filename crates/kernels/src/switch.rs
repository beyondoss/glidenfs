//! How a worker thread changes identity (design: real file owners, section
//! 4.3 "Enter"). A thread keeps a [`Record`] of the identity it last reached;
//! [`Record::enter`] says whether to switch, the caller makes the [`PLAN`]'s
//! system calls, and [`Record::finish`] records how far it got.
//!
//! The record is unknown from the first step to the last, and in a new thread,
//! which inherited whatever its creator was. So it never names an identity the
//! thread does not have.
//!
//! The proof assumes Linux's rules as [`apply`] writes them: the real uid stays
//! 0, so effective uid 0 can always be taken back, and groups, gid and another
//! uid need effective uid 0.
//!
//! Nothing calls this yet. Step 7's guard module will, with one identity and no
//! system call; step 10 makes the calls.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
use crate::identity::Credentials;
use vstd::prelude::*;
use vstd::slice::slice_to_vec;

verus! {

/// One thread-local system call of a switch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Effective uid 0.
    Root,
    /// The wanted supplementary groups.
    Groups,
    /// The wanted effective gid.
    Gid,
    /// The wanted effective uid.
    Uid,
}

/// How many steps a switch has.
pub const STEPS: usize = 4;

/// The steps of every switch, in order.
#[cfg(not(feature = "mut_switch_uid_first"))]
pub const PLAN: [Step; STEPS] = [Step::Root, Step::Groups, Step::Gid, Step::Uid];
/// The faulty order.
#[cfg(feature = "mut_switch_uid_first")]
pub const PLAN: [Step; STEPS] = [Step::Root, Step::Uid, Step::Groups, Step::Gid];

/// What the kernel holds for one thread.
pub struct Actual {
    pub uid: u32,
    pub gid: u32,
    pub groups: Seq<u32>,
}

/// The identity these credentials name.
pub open spec fn actual(c: Credentials) -> Actual {
    Actual { uid: c.uid, gid: c.gid, groups: c.groups@ }
}

/// One step under Linux's rules; `None` is EPERM.
pub open spec fn apply(thread: Actual, step: Step, wanted: Actual) -> Option<Actual> {
    match step {
        Step::Root => Some(Actual { uid: 0, ..thread }),
        Step::Groups => if thread.uid == 0 { Some(Actual { groups: wanted.groups, ..thread }) } else { None },
        Step::Gid => if thread.uid == 0 { Some(Actual { gid: wanted.gid, ..thread }) } else { None },
        Step::Uid => if thread.uid == 0 { Some(Actual { uid: wanted.uid, ..thread }) } else { None },
    }
}

/// The steps in order, stopping at the first refusal.
pub open spec fn run(thread: Actual, steps: Seq<Step>, wanted: Actual) -> Option<Actual>
    decreases steps.len(),
{
    if steps.len() == 0 {
        Some(thread)
    } else {
        match apply(thread, steps[0], wanted) {
            Some(next) => run(next, steps.drop_first(), wanted),
            None => None,
        }
    }
}

/// From any identity the whole plan succeeds and ends at exactly the wanted
/// one: a valid identity always has a plan.
pub proof fn plan_arrives(thread: Actual, wanted: Actual)
    ensures run(thread, PLAN@, wanted) == Some(wanted),
{
    reveal_with_fuel(run, 5);
    let p = PLAN@;
    assert(p.len() == 4);
    assert(p[0] == Step::Root);
    assert(p.drop_first()[0] == p[1]);
    assert(p.drop_first().drop_first()[0] == p[2]);
    assert(p.drop_first().drop_first().drop_first()[0] == p[3]);
    assert(p.drop_first().drop_first().drop_first().drop_first().len() == 0);
    assert(p[1] == Step::Groups);
    assert(p[2] == Step::Gid);
    assert(p[3] == Step::Uid);
}

/// The identity a thread last reached, if it is known.
#[derive(Debug)]
pub struct Record(Option<Credentials>);

/// A switch in progress: the identity being entered.
#[derive(Debug)]
pub struct Switch(Credentials);

impl Switch {
    /// The identity [`PLAN`]'s steps take.
    pub fn wanted(&self) -> (c: &Credentials)
        ensures actual(*c) == self.target(),
    {
        &self.0
    }

    /// The identity being entered.
    pub closed spec fn target(self) -> Actual {
        actual(self.0)
    }
}

fn same_ids(a: &[u32], b: &[u32]) -> (r: bool)
    ensures r == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a.len() - i,
    {
        #[allow(clippy::indexing_slicing)]
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    true
}

/// Whether two credentials name one identity.
pub fn same_identity(a: &Credentials, b: &Credentials) -> (r: bool)
    ensures r == (actual(*a) == actual(*b)),
{
    a.uid == b.uid && a.gid == b.gid && same_ids(a.groups.as_slice(), b.groups.as_slice())
}

fn owned(c: &Credentials) -> (out: Credentials)
    ensures actual(out) == actual(*c),
{
    Credentials { uid: c.uid, gid: c.gid, groups: slice_to_vec(c.groups.as_slice()) }
}

impl Record {
    /// The identity recorded.
    pub closed spec fn known(self) -> Option<Actual> {
        match self.0 {
            Some(c) => Some(actual(c)),
            None => None,
        }
    }

    /// The record never names an identity the thread does not have.
    pub open spec fn holds(self, thread: Actual) -> bool {
        self.known() matches Some(known) ==> known == thread
    }

    /// A new thread's record: unknown, whatever the thread inherited.
    pub fn new() -> (r: Record)
        ensures r.known() is None, forall|thread: Actual| #[trigger] r.holds(thread),
    {
        #[cfg(feature = "mut_thread_trusts_record")]
        return Record(Some(Credentials { uid: 0, gid: 0, groups: alloc::vec::Vec::new() }));
        #[cfg(not(feature = "mut_thread_trusts_record"))]
        Record(None)
    }

    /// `None` when the thread already is `wanted`. Otherwise the record is
    /// unknown until [`Record::finish`].
    pub fn enter(&mut self, wanted: &Credentials) -> (switch: Option<Switch>)
        ensures
            switch is None <==> old(self).known() == Some(actual(*wanted)),
            switch is None ==> final(self).known() == old(self).known(),
            switch is None ==> forall|thread: Actual| #[trigger] old(self).holds(thread) ==> thread == actual(*wanted),
            switch matches Some(s) ==> s.target() == actual(*wanted) && final(self).known() is None,
    {
        let there = match &self.0 {
            Some(known) => same_identity(known, wanted),
            None => false,
        };
        if there {
            return None;
        }
        #[cfg(not(feature = "mut_switch_keeps_old_record"))]
        {
            self.0 = None;
        }
        Some(Switch(owned(wanted)))
    }

    /// Records the switch only if all [`STEPS`] succeeded. `switch` is the one
    /// the last [`Record::enter`] returned: a thread has one in flight.
    pub fn finish(&mut self, switch: Switch, succeeded: usize)
        requires old(self).known() is None,
        ensures
            succeeded == STEPS ==> final(self).known() == Some(switch.target()),
            succeeded != STEPS ==> final(self).known() is None,
    {
        #[cfg(feature = "mut_record_after_failure")]
        let done = succeeded <= STEPS;
        #[cfg(not(feature = "mut_record_after_failure"))]
        let done = succeeded == STEPS;
        if done {
            self.0 = Some(switch.0);
        }
    }
}

} // verus!

impl Default for Record {
    fn default() -> Self {
        Self::new()
    }
}

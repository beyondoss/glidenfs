//! What a server does with a holder's entries after it restarted, and where
//! the batches end that it marks.
//!
//! There is no transaction over applying an entry and recording that it was
//! applied. The server writes one mark, a metadata operation, per batch of
//! entries that change names. [`batch_end`] says where a batch ends; the
//! server uses it when it applies and when it repeats. It may mark sooner
//! than that (it has no more entries yet), never later.
//!
//! The caller's assumption about its file system: metadata operations survive
//! a crash in the order they were made, so what survives is every name change
//! up to the mark and some first ones of the batch after it. No two entries of
//! a batch name the same thing, so whether each took effect can be read from
//! the folder.
//!
//! The server resends nothing itself: it starts again from the holder's
//! durable position ([`server`](super::server)), and [`step`] says what each
//! entry it is then handed does.
// Verus generates undocumented accessors for variants that carry fields.
#![allow(missing_docs)]
#![allow(
    clippy::indexing_slicing,
    reason = "Verus proves every index in bounds"
)]
use alloc::vec::Vec;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use super::CAP_ENTRIES;
use super::{NodeId, Position};

verus! {

/// The most name entries under one mark (measured: 1.02x at 32, 1.39x at 1).
pub const BATCH: usize = 32;

/// What an entry changes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Class {
    /// A name: create, remove, rename or link.
    Names,
    /// What an object holds or says about itself.
    Data,
}

/// One name in one folder.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Name {
    pub folder: NodeId,
    /// The caller's number for the name's bytes; equal bytes, equal numbers.
    pub name: u64,
}

/// What an entry is about: its own names and objects. The folder it is in
/// does not count.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Touch {
    pub class: Class,
    /// Both for a rename.
    pub names: Vec<Name>,
    /// What is made, removed, moved or linked.
    pub objects: Vec<NodeId>,
}

/// What to do with one entry.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Redo {
    Run,
    /// It took effect before the crash.
    Skip,
    /// It may have: look, and run it only if it did not.
    Check,
    /// Run it again unless its object has been removed since.
    RunIfThere,
}

/// Whether a change joins the batch since the mark, as the server takes it:
/// every one past the mark, also one a [`Redo::Check`] found done. Left out,
/// a later change that clashes with it would not move the mark, and a second
/// restart would end the batch before it and make it again.
pub fn batches(redo: Redo) -> (result: bool)
    ensures
        result <==> !(redo is Skip),
{
    !matches!(redo, Redo::Skip)
}

/// Why a change the server was told to run did not complete.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Cause {
    /// The server's machine is short of room, memory or files: it may pass,
    /// and says nothing about the change.
    Passing,
    /// The change itself is refused, or the disk is broken: sending it again
    /// ends the same.
    Final,
}

/// How much of the change was done when it stopped.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Reached {
    /// It stopped before its effect: nothing of it is there.
    Nothing,
    /// Some of it may be there.
    Part,
}

/// One holder's replay.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Replay {
    /// The server did not restart, or what it may have done is all behind.
    Over,
    /// Restarted: the last mark found is for entry `mark`, and the batch after
    /// it ends with entry `end`.
    From { mark: Position, end: Position },
}

pub open spec fn shares_name(a: Seq<Name>, b: Seq<Name>) -> bool {
    exists|i: int, j: int| 0 <= i < a.len() && 0 <= j < b.len() && #[trigger] a[i] == #[trigger] b[j]
}

pub open spec fn shares_object(a: Seq<NodeId>, b: Seq<NodeId>) -> bool {
    exists|i: int, j: int| 0 <= i < a.len() && 0 <= j < b.len() && #[trigger] a[i] == #[trigger] b[j]
}

/// Two name changes whose effects could not be told apart.
pub open spec fn clash(a: Touch, b: Touch) -> bool {
    shares_name(a.names@, b.names@) || shares_object(a.objects@, b.objects@)
}

/// The name entries among `log[from..to]`.
pub open spec fn named(log: Seq<Touch>, from: int, to: int) -> int
    decreases to - from,
{
    if to <= from {
        0
    } else {
        named(log, from, to - 1) + if log[to - 1].class is Names { 1int } else { 0int }
    }
}

fn same_name(a: &Vec<Name>, b: &Vec<Name>) -> (result: bool)
    ensures
        result == shares_name(a@, b@),
{
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            forall|x: int, y: int|
                0 <= x < i && 0 <= y < b@.len() ==> #[trigger] a@[x] != #[trigger] b@[y],
        decreases a.len() - i,
    {
        let mut j: usize = 0;
        while j < b.len()
            invariant
                i < a.len(),
                j <= b.len(),
                forall|y: int| 0 <= y < j ==> a@[i as int] != #[trigger] b@[y],
            decreases b.len() - j,
        {
            if a[i].folder.0 == b[j].folder.0 && a[i].name == b[j].name {
                assert(a@[i as int] == b@[j as int]);
                return true;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

fn same_object(a: &Vec<NodeId>, b: &Vec<NodeId>) -> (result: bool)
    ensures
        result == shares_object(a@, b@),
{
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            forall|x: int, y: int|
                0 <= x < i && 0 <= y < b@.len() ==> #[trigger] a@[x] != #[trigger] b@[y],
        decreases a.len() - i,
    {
        let mut j: usize = 0;
        while j < b.len()
            invariant
                i < a.len(),
                j <= b.len(),
                forall|y: int| 0 <= y < j ==> a@[i as int] != #[trigger] b@[y],
            decreases b.len() - j,
        {
            if a[i].0 == b[j].0 {
                assert(a@[i as int] == b@[j as int]);
                return true;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

/// Whether `change` clashes with a name entry of `log[from..to]`.
fn clashes(log: &Vec<Touch>, from: usize, to: usize, change: &Touch) -> (result: bool)
    requires
        from <= to <= log@.len(),
    ensures
        result <==> exists|k: int|
            from <= k < to && (#[trigger] log@[k]).class is Names && clash(log@[k], *change),
{
    let mut k: usize = from;
    while k < to
        invariant
            from <= k <= to <= log@.len(),
            forall|j: int|
                from <= j < k && (#[trigger] log@[j]).class is Names ==> !clash(log@[j], *change),
        decreases to - k,
    {
        if matches!(log[k].class, Class::Names) && (same_name(&log[k].names, &change.names)
            || same_object(&log[k].objects, &change.objects)) {
            return true;
        }
        k += 1;
    }
    false
}

/// Where the batch that starts at `log[from]` ends, exclusive.
pub fn batch_end(log: &Vec<Touch>, from: usize) -> (end: usize)
    requires
        from <= log@.len(),
    ensures
        from <= end <= log@.len(),
        from < log@.len() ==> end > from,
        named(log@, from as int, end as int) <= BATCH,
        // Nothing in a batch clashes with anything else in it.
        forall|a: int, b: int|
            from <= a < b < end && (#[trigger] log@[a]).class is Names && (
            #[trigger] log@[b]).class is Names ==> !clash(log@[a], log@[b]),
        // It ends only when it must.
        end < log@.len() ==> log@[end as int].class is Names && (named(log@, from as int, end as int)
            == BATCH || exists|k: int|
            from <= k < end && (#[trigger] log@[k]).class is Names && clash(log@[k], log@[end as int])),
{
    let mut at = from;
    let mut count: usize = 0;
    while at < log.len()
        invariant
            from <= at <= log@.len(),
            count == named(log@, from as int, at as int),
            count <= BATCH,
            from < log@.len() && at == from ==> count == 0,
            forall|a: int, b: int|
                from <= a < b < at && (#[trigger] log@[a]).class is Names && (
                #[trigger] log@[b]).class is Names ==> !clash(log@[a], log@[b]),
        decreases log@.len() - at,
    {
        if matches!(log[at].class, Class::Names) {
            if count == BATCH || clashes(log, from, at, &log[at]) {
                return at;
            }
            count += 1;
        }
        at += 1;
    }
    at
}

/// The name entries run since the last mark: what [`batch_end`] would keep of
/// them, one change at a time.
pub struct Batch {
    names: Vec<Touch>,
}

impl View for Batch {
    type V = Seq<Touch>;

    closed spec fn view(&self) -> Seq<Touch> {
        self.names@
    }
}

/// `change` cannot go under the mark that covers `batch`.
pub open spec fn must_end(batch: Seq<Touch>, change: Touch) -> bool {
    change.class is Names && (batch.len() == BATCH || exists|k: int|
        0 <= k < batch.len() && clash(#[trigger] batch[k], change))
}

impl Batch {
    #[verifier::type_invariant]
    closed spec fn well_formed(&self) -> bool {
        &&& self.names@.len() <= BATCH
        &&& forall|a: int| 0 <= a < self.names@.len() ==> (#[trigger] self.names@[a]).class is Names
        &&& forall|a: int, b: int|
            0 <= a < b < self.names@.len() ==> !clash(
                #[trigger] self.names@[a],
                #[trigger] self.names@[b],
            )
    }

    pub fn new() -> (result: Batch)
        ensures
            result@ == Seq::<Touch>::empty(),
    {
        Batch { names: Vec::new() }
    }

    /// The changes it holds, for a server that takes over.
    pub fn entries(&self) -> (result: &Vec<Touch>)
        ensures
            result@ == self@,
    {
        &self.names
    }

    /// Whether the mark has to move before `change` runs: the batch ends only
    /// when it must.
    pub fn ends_before(&self, change: &Touch) -> (result: bool)
        ensures
            result == must_end(self@, *change),
    {
        proof {
            use_type_invariant(self);
        }
        matches!(change.class, Class::Names) && (self.names.len() == BATCH || clashes(
            &self.names,
            0,
            self.names.len(),
            change,
        ))
    }

    /// `change` is about to run, the mark having moved if it had to. A change
    /// of data is under no mark and is not kept.
    pub fn join(&mut self, change: Touch)
        ensures
            change.class is Data ==> final(self)@ == old(self)@,
            change.class is Names ==> final(self)@ == if must_end(old(self)@, change) {
                seq![change]
            } else {
                old(self)@.push(change)
            },
            final(self)@.len() <= BATCH,
            forall|a: int, b: int|
                0 <= a < b < final(self)@.len() ==> !clash(
                    #[trigger] final(self)@[a],
                    #[trigger] final(self)@[b],
                ),
    {
        if matches!(change.class, Class::Names) {
            let ends = self.ends_before(&change);
            // Taken whole: a type with an invariant lends out no field.
            let mut taken = Batch::new();
            core::mem::swap(self, &mut taken);
            proof {
                use_type_invariant(&taken);
            }
            let mut names = taken.names;
            if ends {
                names.clear();
            }
            names.push(change);
            *self = Batch { names };
        }
        proof {
            use_type_invariant(&*self);
        }
    }
}

/// Decide the entry at `seq`. Entries arrive in order, one position at a time.
pub fn step(replay: Replay, class: Class, seq: Position) -> (result: (Replay, Redo))
    ensures
        replay is Over ==> result == (Replay::Over, Redo::Run),
        // Past the mark and the batch, a change of data is as any.
        replay matches Replay::From { mark, end } ==> (class is Data && seq.0 > end.0 && seq.0
            > mark.0 ==> result == (Replay::Over, Redo::Run)),
        // A name change the mark covers is never made twice; one in the batch
        // after it is looked at; past that batch nothing was done.
        replay matches Replay::From { mark, end } ==> (class is Names ==> {
            &&& seq.0 <= mark.0 ==> result == (replay, Redo::Skip)
            &&& mark.0 < seq.0 <= end.0 ==> result == (replay, Redo::Check)
            &&& seq.0 > mark.0 && seq.0 > end.0 ==> result == (Replay::Over, Redo::Run)
        }),
        // Data is written again: the same writes in the same order end the
        // same.
        replay matches Replay::From { end, .. } ==> (class is Data && seq.0 <= end.0 ==> result == (
            replay,
            Redo::RunIfThere,
        )),
{
    match replay {
        Replay::Over => (Replay::Over, Redo::Run),
        Replay::From { mark, end } => match class {
            Class::Data => if seq.0 <= end.0 || seq.0 <= mark.0 {
                (replay, Redo::RunIfThere)
            } else {
                (Replay::Over, Redo::Run)
            },
            Class::Names => if seq.0 <= mark.0 {
                (replay, Redo::Skip)
            } else if seq.0 <= end.0 {
                (replay, Redo::Check)
            } else {
                (Replay::Over, Redo::Run)
            },
        },
    }
}

/// Where a repeat stands against the last mark `mark`, given the name changes
/// the holder still has past it, oldest first, at the places `places`: the
/// batch after the mark may have run, and ends as [`batch_end`] says. The holder
/// runs it over its own log, with the mark the server answers HELLO with, and
/// then [`step`] for each entry it sends.
pub fn repeat(mark: Position, places: &Vec<Position>, changes: &Vec<Touch>) -> (replay: Replay)
    requires
        places@.len() == changes@.len(),
    ensures
        replay is From,
        replay->mark == mark,
        changes@.len() == 0 ==> replay->end == mark,
        changes@.len() > 0 ==> exists|n: int|
            #![trigger places@[n - 1]]
            0 < n <= changes@.len() && replay->end == places@[n - 1] && named(changes@, 0, n)
                <= BATCH && (n < changes@.len() ==> changes@[n].class is Names && (named(
                changes@,
                0,
                n,
            ) == BATCH || exists|k: int|
                0 <= k < n && (#[trigger] changes@[k]).class is Names && clash(
                    changes@[k],
                    changes@[n],
                ))),
{
    let end = batch_end(changes, 0);
    let end = if end == 0 { mark } else { places[end - 1] };
    Replay::From { mark, end }
}

/// Whether a change that stopped is to be told to run again, and its position
/// not taken, instead of ending the owner. Only where running it once more
/// ends as running it once: data is written again, the same writes in the
/// same order ([`step`]), and a name change that stopped before its effect
/// has done nothing.
pub fn postpone(class: Class, cause: Cause, reached: Reached) -> (result: bool)
    ensures
        result == (cause is Passing && (class is Data || reached is Nothing)),
{
    match cause {
        Cause::Final => false,
        Cause::Passing => match class {
            Class::Data => true,
            Class::Names => match reached {
                Reached::Nothing => true,
                Reached::Part => false,
            },
        },
    }
}

/// The mark of one owner: how far the server has applied, how far what it
/// applied is saved, and a counter that moves at every write, so that writing it
/// always commits something.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Mark {
    pub position: Position,
    pub saved: Position,
    pub count: u64,
}

/// What to write over `old` once `position` is reached, under the owner's one
/// lock: never back, and never the same value twice. `synced` says that all the
/// data up to `position` has been written out and that this write of the mark is
/// on disk before anyone is told: only then is `position` saved.
pub fn marked(old: Mark, position: Position, synced: bool) -> (new: Mark)
    ensures
        new.position.0 >= old.position.0,
        new.position.0 >= position.0,
        new.position == old.position || new.position == position,
        new.saved.0 >= old.saved.0,
        !synced ==> new.saved == old.saved,
        synced ==> new.saved.0 >= position.0,
        new.saved == old.saved || new.saved == position,
        old.saved.0 <= old.position.0 ==> new.saved.0 <= new.position.0,
        new != old || old.count == u64::MAX,
{
    let saved = if synced && old.saved.0 < position.0 { position } else { old.saved };
    let position = if old.position.0 < position.0 { position } else { old.position };
    let count = if old.count < u64::MAX { old.count + 1 } else { old.count };
    Mark { position, saved, count }
}

/// What to write over `old` when the holder of a server that restarted says its
/// log ends at `end`, before it repeats any of it. A guest that crashed too may
/// have lost the end of its log: what the mark says past it speaks of entries
/// nobody has, and new changes take those positions, so none of them may be
/// skipped as run. This is the one place a mark goes back, never past what is
/// saved. It must be on disk before the first change: kept in memory only, a
/// second restart would skip them.
pub fn cut(old: Mark, end: Position) -> (new: Mark)
    ensures
        new.saved == old.saved,
        new.position.0 <= old.position.0,
        old.position.0 <= end.0 ==> new.position == old.position,
        new.position.0 <= end.0 || new.position.0 <= old.saved.0,
        new.position == old.position || new.position == end || new.position == old.saved,
        old.saved.0 <= old.position.0 ==> old.saved.0 <= new.position.0,
        new.position != old.position ==> new != old,
{
    let floor = if end.0 < old.saved.0 { old.saved } else { end };
    let position = if old.position.0 <= floor.0 { old.position } else { floor };
    let count = if old.count < u64::MAX { old.count + 1 } else { old.count };
    Mark { position, saved: old.saved, count }
}

/// How far an owner's log is saved after a restart. The table is not written at
/// every sync, so the mark may be ahead of it. After a failed sync nothing past
/// what the table says ever will be saved.
pub fn reloaded(table: Position, mark: Mark, unsaved: bool) -> (durable: Position)
    ensures
        durable.0 >= table.0,
        durable == table || durable == mark.saved,
        unsaved ==> durable == table,
        !unsaved ==> durable.0 >= mark.saved.0,
{
    if !unsaved && table.0 < mark.saved.0 { mark.saved } else { table }
}

/// What is left of an entry that takes the last name of an open file: the file
/// is linked into the hidden folder before the name goes (a remove moves it
/// there, a rename over it links it and then renames).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Keep {
    pub link: bool,
    pub take: bool,
}

/// What a repeat still has to do, from what it finds: whether the hidden link
/// is there and whether the name has gone.
pub fn keep(linked: bool, taken: bool) -> (left: Keep)
    ensures
        left.take == !taken,
        // Never the name before the file is safe.
        left.take && !linked ==> left.link,
        linked || taken ==> !left.link,
{
    Keep { link: !linked && !taken, take: !taken }
}

/// What a name shows, against the object the entry is about.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Shows {
    Nothing,
    /// The object the entry made, moved, linked or removed, or one that
    /// nothing can tell from it.
    Ours,
    /// Somebody else's: what the entry would do to it, or did not do, is not
    /// to be guessed.
    Other,
}

/// What a name change that may have run finds in the folder.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Looked {
    /// A create or a link: the name it makes.
    Made(Shows),
    /// A remove: the name it takes.
    Removed(Shows),
    /// A rename: the name it had and the name it has.
    Moved { from: Shows, to: Shows },
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Did {
    /// It did not: run it.
    Run,
    /// It did.
    Done,
    /// Neither can be told: loud, never a guess.
    Stranger,
}

/// Whether a name change a batch may have made was made. Nothing else in the
/// batch names what it names ([`batch_end`]), so the folder holds either what
/// was there before it or what it leaves.
pub fn done(looked: Looked) -> (result: Did)
    ensures
        result is Done <==> (looked == Looked::Made(Shows::Ours) || looked == Looked::Removed(
            Shows::Nothing,
        ) || looked == (Looked::Moved { from: Shows::Nothing, to: Shows::Ours })),
        result is Run <==> (looked == Looked::Made(Shows::Nothing) || looked == Looked::Removed(
            Shows::Ours,
        ) || (looked matches Looked::Moved { from, .. } && from is Ours)),
{
    match looked {
        Looked::Made(Shows::Nothing) => Did::Run,
        Looked::Made(Shows::Ours) => Did::Done,
        Looked::Removed(Shows::Nothing) => Did::Done,
        Looked::Removed(Shows::Ours) => Did::Run,
        Looked::Moved { from: Shows::Ours, .. } => Did::Run,
        Looked::Moved { from: Shows::Nothing, to: Shows::Ours } => Did::Done,
        _ => Did::Stranger,
    }
}

/// An object a later entry names by an id, looked up when the first entry that
/// needs it is reached.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Found {
    Use,
    /// It was removed later: its writes are skipped.
    Skip,
    /// No place and no removal: loud, never a skip.
    Fail,
}

pub fn found(placed: bool, removed_later: bool) -> (result: Found)
    ensures
        result is Use <==> placed,
        result is Skip <==> !placed && removed_later,
{
    if placed {
        Found::Use
    } else if removed_later {
        Found::Skip
    } else {
        Found::Fail
    }
}

}

impl Default for Batch {
    fn default() -> Self {
        Self::new()
    }
}

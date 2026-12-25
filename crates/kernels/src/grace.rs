//! Eligibility to reclaim and admission of new state during server restart.
use vstd::prelude::*;

verus! {

/// The on-disk record for one client incarnation. Preserve the V2 discriminants.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum Kind {
    /// Wait for this client at restart, without granting reclaim authority.
    Participant = 0,
    /// This incarnation may reclaim while it is pending.
    Eligible = 1,
}

/// Whether a record found at a start is still its client's: the grant admits
/// the principal it was written for, and the export acts for callers as it did
/// then (the terms: identity mapping and RPC flavors).
pub open spec fn kept(admitted: bool, same_terms: bool) -> bool {
    admitted && same_terms
}

/// Decide [`kept`] for one record.
pub fn carried(admitted: bool, same_terms: bool) -> (result: bool)
    ensures
        result == kept(admitted, same_terms),
        result <==> (admitted && same_terms),
{
    admitted && same_terms
}

/// What a start does to the records on disk before it serves.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Opening {
    /// Some record is lost: write those that are kept, and only then serve.
    Rewrite,
    /// Every record is kept: the disk already says so, and nothing is written.
    AsItIs,
}

/// Decide [`Opening`] from the number of records a start lost.
pub fn opening(lost: usize) -> (result: Opening)
    ensures
        result == opens(lost as nat),
        result is Rewrite <==> lost > 0,
{
    if lost > 0 {
        Opening::Rewrite
    } else {
        Opening::AsItIs
    }
}

/// [`opening`], as a proof says it.
pub open spec fn opens(lost: nat) -> Opening {
    if lost > 0 {
        Opening::Rewrite
    } else {
        Opening::AsItIs
    }
}

/// The records on disk once a start has done what [`opening`] says, before it
/// serves. `holds` says which of `disk` the start keeps.
pub open spec fn disk_after_start(disk: Set<int>, holds: spec_fn(int) -> bool) -> Set<int> {
    let survivors = disk.filter(holds);
    match opens(disk.difference(survivors).len()) {
        Opening::Rewrite => survivors,
        Opening::AsItIs => disk,
    }
}

/// The records on disk after the starts `starts`, one after another.
pub open spec fn disk_after(disk: Set<int>, starts: Seq<spec_fn(int) -> bool>) -> Set<int>
    decreases starts.len(),
{
    if starts.len() == 0 {
        disk
    } else {
        disk_after_start(disk_after(disk, starts.drop_last()), starts.last())
    }
}

/// What a start serves is what it leaves on disk: nothing it lost can come
/// back at a later start, under any grant.
pub proof fn start_leaves_what_it_serves(disk: Set<int>, holds: spec_fn(int) -> bool)
    requires
        disk.finite(),
    ensures
        disk_after_start(disk, holds) =~= disk.filter(holds),
        disk_after_start(disk, holds).finite(),
{
    broadcast use vstd::set::group_set_lemmas;
    broadcast use vstd::set_lib::group_set_lib_default;

    let survivors = disk.filter(holds);
    if disk.difference(survivors).len() == 0 {
        assert(disk.difference(survivors).finite());
        assert(disk.difference(survivors) =~= Set::empty());
        assert forall|r: int| disk.contains(r) implies survivors.contains(r) by {
            assert(!disk.difference(survivors).contains(r));
        }
        assert(disk =~= survivors);
    }
}

/// No reclaim crosses grants: a record still on disk after any sequence of
/// starts was kept (its principal admitted, under the same terms) by every
/// one of them.
pub proof fn no_record_crosses_a_grant(disk: Set<int>, starts: Seq<spec_fn(int) -> bool>, r: int)
    requires
        disk.finite(),
        disk_after(disk, starts).contains(r),
    ensures
        disk.contains(r),
        disk_after(disk, starts).finite(),
        forall|i: int| 0 <= i < starts.len() ==> #[trigger] starts[i](r),
    decreases starts.len(),
{
    broadcast use vstd::set::group_set_lemmas;

    if starts.len() > 0 {
        let before = disk_after(disk, starts.drop_last());
        disk_after_finite(disk, starts.drop_last());
        start_leaves_what_it_serves(before, starts.last());
        assert(before.contains(r) && starts.last()(r));
        no_record_crosses_a_grant(disk, starts.drop_last(), r);
        assert forall|i: int| 0 <= i < starts.len() implies #[trigger] starts[i](r) by {
            if i < starts.len() - 1 {
                assert(starts[i] == starts.drop_last()[i]);
            }
        }
    }
    disk_after_finite(disk, starts);
}

/// The disk stays finite over any starts.
pub proof fn disk_after_finite(disk: Set<int>, starts: Seq<spec_fn(int) -> bool>)
    requires
        disk.finite(),
    ensures
        disk_after(disk, starts).finite(),
    decreases starts.len(),
{
    if starts.len() > 0 {
        disk_after_finite(disk, starts.drop_last());
        start_leaves_what_it_serves(disk_after(disk, starts.drop_last()), starts.last());
    }
}

/// A decision while holding the recovery book lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// No reclaim authority for this request.
    NoGrace,
    /// Ordinary state cannot be granted yet.
    Wait,
    /// A completed client must have a durable record.
    Inconsistent,
    /// Reclaim under the lock and extend grace only on success.
    Reclaim,
    /// Durably promote before publishing the first new state.
    First,
    /// Ordinary state for an already eligible client.
    Ordinary,
}

/// A completed client with recovered state can retain its authority after
/// expiry. Completing alone never promotes a participant.
pub fn completion(previous: Option<Kind>, has_state: bool) -> (record: Kind)
    ensures
        record is Eligible <==> (previous == Some(Kind::Eligible) || (previous is None && has_state)),
        previous == Some(Kind::Participant) ==> record is Participant,
{
    match previous {
        Some(k) => k,
        None if has_state => Kind::Eligible,
        None => Kind::Participant,
    }
}

/// The record a client keeps after a conflicting grant took state from it.
pub open spec fn forfeited(previous: Option<Kind>) -> Option<Kind> {
    match previous {
        Some(_) => Some(Kind::Participant),
        None => None,
    }
}

/// RFC 8881 8.4.3 edge condition 1: once the server grants a conflicting
/// lock for B, A's lapsed state is gone, and "the server must reject a
/// reclaim from client A with NFS4ERR_NO_GRACE". The record loses its
/// authority to reclaim but stays, so grace still waits for the client.
#[allow(clippy::manual_map)] // Verus proves the match, not `Option::map`.
pub fn forfeit(previous: Option<Kind>) -> (record: Option<Kind>)
    ensures
        record == forfeited(previous),
        previous is None ==> record is None,
        previous is Some ==> record == Some(Kind::Participant),
{
    match previous {
        Some(_) => Some(Kind::Participant),
        None => None,
    }
}

/// A forfeited record cannot reclaim: `admit` grants a reclaim only to an
/// `Eligible` record, so no standing built on this record is admitted.
pub proof fn forfeit_ends_reclaim(previous: Option<Kind>)
    ensures
        forfeited(previous) != Some(Kind::Eligible),
{
}

/// Liveness (ranking: the clients grace waits for): a forfeit never removes
/// a record, so the set grace waits for is unchanged, and it is final, so
/// the record never drops below `Participant` and `completion_ranks` still
/// ends grace.
pub proof fn forfeit_keeps_the_wait(previous: Option<Kind>)
    ensures
        forfeited(previous) is Some <==> previous is Some,
        forfeited(forfeited(previous)) == forfeited(previous),
{
}

/// The outcome of a client's RECLAIM_COMPLETE (RFC 8881 18.51.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    /// First global completion: the client's reclaim window closes.
    Done,
    /// A second one: NFS4ERR_COMPLETE_ALREADY.
    Already,
}

/// Decide a global RECLAIM_COMPLETE from whether the client already sent one.
pub fn complete(already: bool) -> (result: Completion)
    ensures
        result is Already <==> already,
{
    if already {
        Completion::Already
    } else {
        Completion::Done
    }
}

/// What a client about to be confirmed gets of the recovery book.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Place {
    /// It has a place, or takes a free one.
    Take,
    /// No place is free, and some are held for records grace still waits for,
    /// which it gives up at its deadline: ask again (NFS4ERR_DELAY).
    Wait,
    /// Every place is a live client's (NFS4ERR_NOSPC).
    Full,
}

/// A confirmed client holds one place from its CREATE_SESSION on, so that no
/// later write of its record can find the book full (RFC 8881 §15.2 gives
/// RECLAIM_COMPLETE no such error). `held` places are taken, `known` says one
/// of them is this owner's, `unclaimed` that some are records nobody has come
/// back for, and the book holds `limit`.
pub fn place(held: usize, known: bool, unclaimed: bool, limit: usize) -> (verdict: Place)
    ensures
        verdict is Take <==> (known || held < limit),
        verdict is Wait <==> (!known && held >= limit && unclaimed),
        // Taking never overfills: an owner that has a place takes no second.
        verdict is Take && held <= limit ==> held + (if known { 0int } else { 1int }) <= limit,
        // Liveness: with a place free, or one's own, the client is admitted.
        held == 0 && limit > 0 ==> verdict is Take,
{
    if known || held < limit {
        Place::Take
    } else if unclaimed {
        Place::Wait
    } else {
        Place::Full
    }
}

/// Completing removes one record from the set of clients grace waits for, so
/// grace ends once every pending client completes or is withdrawn at the
/// deadline: the ranking is the size of that set.
pub proof fn completion_ranks(pending: Set<int>, record: int)
    requires
        pending.contains(record),
    ensures
        pending.remove(record).len() < pending.len(),
{
    broadcast use vstd::set::group_set_lemmas;
}

/// What the recovery book says about one confirmed client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Standing {
    /// The client's durable record, if it has one.
    pub record: Option<Kind>,
    /// The client has sent its global RECLAIM_COMPLETE.
    pub complete: bool,
    /// The client's record is still pending in this grace period.
    pub pending: bool,
    /// Some client's record is still pending, so grace is not over.
    pub waiting: bool,
}

/// What the request asks for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    /// A reclaim of state held before the restart (RFC 8881 18.16.3).
    Reclaim,
    /// Any other state-changing request.
    New,
}

/// Whether SEQUENCE reports SEQ4_STATUS_RESTART_RECLAIM_NEEDED to this client
/// (RFC 8881 18.46.3: "Until the client sends a global RECLAIM_COMPLETE, every
/// SEQUENCE operation will return" it). It is exactly the clients `admit`
/// would let reclaim: eligible, still pending, not yet complete.
pub fn reclaim_needed(who: Standing) -> (result: bool)
    ensures
        result <==> (!who.complete && who.pending && who.record == Some(Kind::Eligible)),
        who.complete ==> !result,
        who.record != Some(Kind::Eligible) ==> !result,
{
    matches!(admit(who, Request::Reclaim), Admission::Reclaim)
}

/// What a READ, WRITE or size change runs under.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Under {
    /// An open or lock stateid that names state held now.
    State,
    /// Anything else: a special stateid, or one that names nothing held.
    NoState,
}

/// Whether I/O runs, or waits for grace to end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Io {
    /// Go ahead: the stateid's own rules decide the rest.
    Run,
    /// NFS4ERR_GRACE.
    Wait,
}

/// RFC 8881 8.4.2.1: "the server must reject READ and WRITE operations ...
/// with an error of NFS4ERR_GRACE, unless it can guarantee that these may be
/// done safely". `admit` gives no new state while any client is waited for,
/// so every open held then was reclaimed in this instance, and granted beside
/// every other reclaim: a reclaim that would forbid its I/O already conflicts
/// with the open. Byte-range locks do not block I/O on this server.
pub fn io(waiting: bool, under: Under) -> (result: Io)
    ensures
        result is Wait <==> (waiting && under is NoState),
{
    match under {
        Under::NoState if waiting => Io::Wait,
        _ => Io::Run,
    }
}

/// Decide for a confirmed client after checking the deadline and storage fence.
pub fn admit(who: Standing, request: Request) -> (result: Admission)
    ensures
        request is Reclaim && who.complete ==> result is NoGrace,
        result is Reclaim <==> (request is Reclaim && !who.complete && who.pending
            && who.record == Some(Kind::Eligible)),
        result is NoGrace <==> (request is Reclaim && (who.complete || !who.pending
            || who.record != Some(Kind::Eligible))),
        result is Wait <==> (request is New && (!who.complete || who.waiting)),
        result is First <==> (request is New && who.complete && !who.waiting
            && who.record == Some(Kind::Participant)),
        result is Ordinary <==> (request is New && who.complete && !who.waiting
            && who.record == Some(Kind::Eligible)),
        result is Inconsistent <==> (request is New && who.complete && !who.waiting
            && who.record is None),
{
    let open = !who.complete;
    match request {
        Request::Reclaim => {
            if open && who.pending && matches!(who.record, Some(Kind::Eligible)) {
                Admission::Reclaim
            } else {
                Admission::NoGrace
            }
        },
        Request::New => if !who.complete || who.waiting {
            Admission::Wait
        } else {
            match who.record {
                Some(Kind::Eligible) => Admission::Ordinary,
                Some(Kind::Participant) => Admission::First,
                None => Admission::Inconsistent,
            }
        },
    }
}

}

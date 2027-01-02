//! One scenario per concern, each small enough to close.
use crate::world::{At, NOTHING, Scenario, Third, Use};
use crate::{
    ACROSS, ADOPT_IN_GRACE, ADOPT_WAITED, ADOPTED_BESIDE, ALONE, ARRIVAL_WAITED, ASIDE, BACK,
    BY_ID, CARRIED, CIRCLE, CLOSED, CRASH_AND_DROP, CRASH_AND_DUP, CROSSED, CUT, DIED_BETWEEN,
    DISK_FILLED, DURABLE, ENDED, FORGOTTEN, FULL, GIVEN_BACK, HALF_RECLAIMED, HANDED, HANDED_KEPT,
    KEPT, KEPT_RECLAIMED, LAPSED, LAPSED_AFTER_CRASH, LATE, LEFT_BEFORE_MOUNT, LENT_AGAIN,
    LENT_ANEW, LENT_AWAKE, LET_GO, LINKED_BACK, LOCAL, LOST, MADE_UNDER, MOVED_AWAY,
    MOVED_BETWEEN_LISTINGS, OPEN, OUTRAN, PAST, PLAIN_RAN_OUT, RACED, RAN_OUT, RAN_OUT_AND_LOST,
    REBOOTED, RECLAIMED_LENT, RECOVERED, REMOUNTED, RENEWED_GONE, REOPENED, REPEATED, REPLAYED,
    REPLY_LOST, RESTARTED, RESTARTED_ACROSS, RESTARTED_OPEN, RETURNED, REVOKED, RUNS_SWAPPED,
    SERVED, SLEPT_ON, SPOILED, STOPPED_LENDING, STREAMED, TABLE_GONE, TAKEN_HALF, TWO, UNTOLD,
    VANISHED, WALKED, check,
};
use glidenfs_kernels::ownership::room::{Takes, takes};

/// Two holders on nested folders and a plain client: reads, writes, a move,
/// messages in any order.
#[test]
fn sharing() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::D]],
        files: [&[At::G], &[At::F]],
        plain: &[Use::Write(At::G), Use::Move(At::D)],
        asked: 1,
        writes: 2,
        fsyncs: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, RETURNED, SERVED, STREAMED]);
}

/// Two holders on separate folders.
#[test]
fn neighbours() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        plain: &[Use::Write(At::G)],
        asked: 2,
        writes: 1,
        looks: true,
        ticks: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED, TWO]);
}

/// Messages lost, repeated and late, then lease end.
#[test]
fn lossy() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 1,
        fsyncs: 1,
        ticks: 2,
        drops: 1,
        dups: 1,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, RETURNED, SERVED, CUT, LOST]);
}

/// A page stored into a mapping of a lent file is written back while the
/// folder is taken back: logged and sent before the RETURN.
#[test]
fn mapped_writes() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        stores: 1,
        opens: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[BACK, SERVED]);
}

/// A rename across the grant's edge behind unsent changes, into a folder
/// outside it: the grant stays while the request is at the server, so only the
/// holder keeps a local change off what moves. A rename into a folder under the
/// grant takes it back first. The file held open outside keeps the server from
/// lending the root, which would put the other folder under the grant.
#[test]
fn borders() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Read(At::F), Use::Hold(At::Link)],
        asked: 1,
        writes: 3,
        borders: true,
        into: [Some(At::X), None],
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED]);
}

/// A change sent to the server before the folder is lent, the grant arriving
/// after it, and the worker killed before the answer is here: the successor
/// does not answer it from what it was lent.
#[test]
fn a_crash_with_a_request_at_the_server() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        asked: 1,
        writes: 1,
        crashes: 1,
        borders: true,
        unanswered: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[REPLAYED]);
}

/// The holder crashes with changes unsent.
#[test]
fn holder_crash() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        fsyncs: 1,
        crashes: 1,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, RETURNED, SERVED]);
}

/// The worker dies and a message is lost, the answer to a GRANT among them:
/// the successor learns what the server holds from the answer to its HELLO.
#[test]
fn crash_and_a_lost_message() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        fsyncs: 1,
        crashes: 1,
        drops: 1,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, REPLY_LOST, CRASH_AND_DROP]);
}

/// The worker dies and a message arrives twice.
#[test]
fn crash_and_a_doubled_message() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        fsyncs: 1,
        crashes: 1,
        dups: 1,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, CRASH_AND_DUP]);
}

/// The server restarts with changes unsynced and a delegation unreclaimed.
#[test]
fn server_restart() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Delegate(At::F), Use::Write(At::F)],
        asked: 2,
        writes: 2,
        fsyncs: 1,
        restarts: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED]);
}

/// A change names the oldest unsaved one's create by id, inside a window of
/// one, and past it waits for the reply, which may be lost: the server has
/// every id it is asked for, and nobody waits for ever.
#[test]
fn a_change_named_by_id() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        window: 1,
        asked: 1,
        writes: 3,
        drops: 1,
        ticks: 2,
        slow: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, BY_ID]);
}

/// The server restarts after it listed the room of a change it had run and not
/// saved: it keeps that change's room again until it has run it, so that no
/// holder ever has more than it (audit 10 M1).
#[test]
fn restart_with_room() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        rooms: true,
        asked: 1,
        writes: 2,
        fsyncs: 1,
        restarts: 1,
        slow: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE]);
}

/// The same with a worker's death anywhere around the restart, so HELLO is
/// said twice too. One write: two with a death are 4.5 million states, and the
/// scenarios beside them then fill a 32 GiB machine.
#[test]
fn restart_and_reconnect_with_room() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        rooms: true,
        asked: 1,
        writes: 1,
        fsyncs: 1,
        restarts: 1,
        crashes: 1,
        slow: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE]);
}

/// The server restarts keeping what it ran, with a delete and a write past its
/// mark, and the worker may die anywhere: the holder's successor finds what was
/// made, computes the repeat again from the mark and its own log, and every
/// change runs once.
#[test]
fn a_repeat_over_a_kept_disk() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        window: 1,
        asked: 1,
        writes: 1,
        unlinks: 1,
        keeps_most: 1,
        restarts: 1,
        kept: true,
        crashes: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, REPEATED, BY_ID]);
}

/// A second restart with the repeat part way: a name change the first found
/// done is still in the batch after the mark, and none runs twice. Two changes
/// of names, the delete of an open file and its close.
#[test]
fn a_restart_mid_repeat() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        window: 1,
        asked: 1,
        unlinks: 1,
        shuts: true,
        keeps_most: 1,
        restarts: 2,
        kept: true,
        slow: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, REPEATED]);
}

/// The same with a change of data beside a change of names, on a server that
/// finishes what it starts at once: a restart still falls between the repeat's
/// changes, but never inside a run or a flush. That is left to
/// `a_restart_mid_repeat` (names) and `restart_with_room` (data, one restart).
/// Neither the slow server with this pair nor the close beside it closes on a
/// 32 GiB machine (40.5 and 44.7 million states).
#[test]
fn a_restart_mid_repeat_with_data() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        window: 1,
        asked: 1,
        writes: 1,
        unlinks: 1,
        keeps_most: 1,
        restarts: 2,
        kept: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, REPEATED]);
}

/// Pauses with and without the announcement; the holder's clock misses the
/// time it was stopped.
#[test]
fn pauses() {
    let scenario = Scenario {
        asks: [&[At::F], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        ticks: 2,
        pauses: 1,
        no_word: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, RETURNED, SERVED, CUT, LOST]);
}

/// A copy of a holder that owns and has unsent changes.
#[test]
fn copies() {
    let scenario = Scenario {
        asks: [&[At::F], &[At::F]],
        files: [&[At::F], &[At::F]],
        plain: &[Use::Read(At::F)],
        asked: 1,
        writes: 2,
        ticks: 2,
        copies: 1,
        no_word: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED, LOST]);
}

/// A holder restored from a snapshot of itself after the original has run on
/// and died, and told it is the one that slept: what it calls saved is at the
/// server. A plain read takes the folder back, so that the original may also
/// have given back the grant the snapshot holds.
#[test]
fn restored_behind() {
    let scenario = Scenario {
        asks: [&[At::F], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Read(At::F)],
        asked: 2,
        writes: 3,
        fsyncs: 1,
        restores: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, OUTRAN, SLEPT_ON, LOST]);
}

/// A copy announced first: the original gives everything back, so what is
/// copied owns nothing.
#[test]
fn announced_copies() {
    let scenario = Scenario {
        asks: [&[At::F], &[At::F]],
        files: [&[At::F], &[At::F]],
        plain: &[Use::Read(At::F)],
        asked: 1,
        writes: 2,
        copies: 1,
        pauses: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED]);
}

/// A lock held by a holder that stops.
#[test]
fn locks() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Lock],
        asked: 2,
        ticks: 2,
        pauses: 1,
        locks: [2, 0],
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, REVOKED, ALONE, HANDED]);
}

/// A holder whose program opened `f` at the server and locks it: its locks are
/// the holder's once the folder is lent, and one taken at the server before is
/// let go there.
#[test]
fn opened_at_the_server() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Lock],
        asked: 2,
        ticks: 2,
        locks: [2, 0],
        served_open: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, ALONE, HANDED, LET_GO]);
}

/// Two programs that lock: one owns the folder, the other asks the server.
#[test]
fn lockers() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[At::F]],
        plain: &[Use::Lock],
        asked: 1,
        ticks: 2,
        locks: [1, 1],
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, ALONE, HANDED]);
}

/// A file with names in two folders, one holder over both and another over
/// one of them.
#[test]
fn names() {
    let scenario = Scenario {
        asks: [&[At::D, At::X], &[At::X]],
        files: [&[At::F, At::Link], &[At::Link]],
        plain: &[Use::Read(At::Link)],
        linked: true,
        asked: 2,
        writes: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED]);
}

/// The sandbox dies with changes unsent; the platform may or may not say so.
#[test]
fn deaths() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        ticks: 2,
        deaths: 1,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED, CUT]);
}

/// The same file, when the holders have only seen one of its names: neither
/// may answer for it. A file of two names is placed by neither, so asking for
/// it keeps no folder in use: the plain client also reads `X`, as on its way
/// to the name, without which the first holder is lent the root.
#[test]
fn unseen_name() {
    let scenario = Scenario {
        asks: [&[At::D], &[At::X]],
        files: [&[At::F], &[At::Link]],
        plain: &[Use::Read(At::X), Use::Read(At::Link)],
        linked: true,
        unseen: true,
        asked: 2,
        ticks: 1,
        writes: 2,
        looks: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, TWO]);
}

/// Room for one holder's unsent changes, and a log that holds one.
#[test]
fn limits() {
    let scenario = Scenario {
        asks: [&[At::D], &[At::X]],
        files: [&[At::F], &[At::Link]],
        plain: &[Use::Write(At::F)],
        room: 1,
        rooms: true,
        cap: 1,
        asked: 1,
        writes: 2,
        fsyncs: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED, FULL]);
}

/// A grant with room for one write: the next waits for the server to have it,
/// and the folder is kept.
#[test]
fn short_room() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        rooms: true,
        blocks_room: takes(Takes::Write { offset: 0, len: 1 }).blocks,
        asked: 1,
        writes: 2,
        fsyncs: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE]);
}

/// F3: the server takes its time over changes and syncs while others wait and
/// a lease runs out.
#[test]
fn slow_server() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 1,
        fsyncs: 1,
        ticks: 2,
        slow: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED, CUT]);
}

/// A change the server cannot run.
#[test]
fn failures() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        fsyncs: 1,
        fails: 1,
        slow: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, LOST]);
}

/// The server's machine cannot run a change yet and says so: nothing is
/// lost, the change runs when it is sent again.
#[test]
fn postponed() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        fsyncs: 1,
        postpones: 1,
        slow: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED]);
}

/// The worker dies with a lock held, and the server with it.
#[test]
fn worker_and_server() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Lock],
        asked: 1,
        writes: 1,
        crashes: 1,
        restarts: 1,
        locks: [1, 0],
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED, ALONE]);
}

/// The guest and the server die, with late requests from the old boot.
#[test]
fn guest_and_server() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        reboots: 1,
        restarts: 1,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED]);
}

/// A rename behind unsent changes while the program never stops writing.
#[test]
fn never_stops() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        asked: 1,
        writes: 3,
        borders: true,
        nonstop: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE]);
}

/// A holder's clock that runs slow.
#[test]
fn drift() {
    let scenario = Scenario {
        asks: [&[At::F], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        ticks: 2,
        drifts: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, CUT]);
}

/// H1: names lent to the guest kernel, and a reader using them while the
/// folder is taken back.
#[test]
fn lent_names() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 1,
        ticks: 2,
        lend: crate::world::TICK,
        looks: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED]);
}

/// H4: a file held open when its folder is taken back.
#[test]
fn open_files() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 1,
        opens: true,
        fails: 1,
        slow: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, OPEN, LOST]);
}

/// Each renames out of its own folder into the other's.
#[test]
fn two_crossings() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        asked: 2,
        writes: 1,
        ticks: 1,
        borders: true,
        looks: true,
        into: [Some(At::X), Some(At::E)],
        eager: true,
        calm: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, TWO]);
}

/// H2: the network is cut for longer than the lease and nobody wants the
/// folder: nothing is lost.
#[test]
fn cut_nobody_minds() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        asked: 1,
        writes: 2,
        fsyncs: 1,
        ticks: 2,
        drops: 2,
        calm: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, LAPSED]);
}

/// H3, M10: the guest boots again with a tail nobody else wants: all its disk
/// kept arrives, and the old boot's grants go after it.
#[test]
fn reboot_with_a_tail() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        asked: 2,
        writes: 3,
        fsyncs: 1,
        reboots: 1,
        calm: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, REBOOTED]);
}

/// An owner that never comes back after the server restarts.
#[test]
fn never_returns() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        deaths: 1,
        restarts: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, CUT]);
}

/// M3: the volume cannot be flushed while something waits for it.
#[test]
fn flush_fails() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        fsyncs: 1,
        flush_fails: 1,
        slow: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, LOST]);
}

/// An owner that stops answering while a plain client waits for its file.
#[test]
fn silent_for_a_day() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        ticks: 2,
        days: 1,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, LAPSED, ENDED, LOST]);
}

/// The server does not know which folder the plain client's file is in: a
/// read of it, or a delegation on it, meets every grant.
#[test]
fn unplaced() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Read(At::F), Use::Delegate(At::F)],
        unplaced: true,
        asked: 2,
        writes: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED]);
}

/// The same with indexes, each grant's answering anything the server's can
/// (not complete; complete and right; complete and listing a file that is not
/// there): nobody is shown less than a holder had done.
#[test]
fn unplaced_indexed() {
    let scenario = Scenario {
        asks: [&[At::D], &[At::E]],
        files: [&[At::F], &[At::G]],
        plain: &[Use::Read(At::F)],
        unplaced: true,
        indexed: true,
        asked: 2,
        writes: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED]);
}

/// A holder asks for a folder while a plain move of the one above it runs,
/// also after what the move contended has cooled and before the move has
/// changed the name, when its own chain is still known: the running move
/// alone then bars the grant.
#[test]
fn running_move() {
    let scenario = Scenario {
        asks: [&[At::E], &[]],
        files: [&[At::G], &[]],
        plain: &[Use::Move(At::D)],
        long_moves: true,
        asked: 1,
        writes: 1,
        ticks: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED]);
}

/// A holder that lives and never answers a recall: whoever waits goes on, as
/// long as time passes.
#[test]
fn mute() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        mute: true,
        asked: 1,
        writes: 2,
        fsyncs: 1,
        ticks: 3,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, LOST]);
}

/// A holder alone on the root, and a client that keeps reading one file of
/// it: the folder beside that file is lent again at the holder's next ask,
/// and the reader costs one take back while no time passes.
#[test]
fn company() {
    let scenario = Scenario {
        asks: [&[At::E], &[]],
        files: [&[At::G], &[]],
        plain: &[Use::Read(At::F)],
        again: true,
        aside: Some(At::E),
        asked: 2,
        writes: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, ASIDE]);
}

/// One client alone renames a file the server cannot place while it is lent a
/// folder: the folder stays lent.
#[test]
fn own_rename_of_an_unplaced_file() {
    let scenario = Scenario {
        asks: [&[At::E], &[]],
        files: [&[At::F], &[]],
        unplaced: true,
        alone: true,
        borders: true,
        asked: 1,
        writes: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[ACROSS]);
}

/// A holder renames a file another client has locked into a folder it asked
/// for just before: the grant, given in between, comes back first, and the
/// folder is not lent over the locked file again. A link is asked the same.
#[test]
fn own_rename_into_a_folder_asked_for() {
    let scenario = Scenario {
        asks: [&[At::E], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Lock],
        borders: true,
        into: [Some(At::E), None],
        asked: 2,
        writes: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[ARRIVAL_WAITED]);
}

/// The worker dies between logging a change and answering it, with the server
/// making it durable meanwhile, and a change failing: the entry stays for the
/// successor to answer from.
#[test]
fn answered_again() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        asked: 1,
        writes: 2,
        fsyncs: 1,
        crashes: 1,
        fails: 1,
        slow: true,
        pending: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, LOST]);
}

/// One client alone opens a file, closes it and opens it again, its grant with
/// room for one open at a time: it never gives the folder back for want of
/// room, a worker's death between or not.
#[test]
fn alone_reopens() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        asked: 1,
        writes: 1,
        crashes: 1,
        opens: true,
        reopens: true,
        opens_room: 1,
        alone: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[REOPENED]);
}

/// One client alone renames out of the folder it holds: it asks for it again
/// only once that call is done, and is lent it again.
#[test]
fn alone_after_its_own_call() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        asked: 2,
        writes: 2,
        borders: true,
        into: [Some(At::E), None],
        alone: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, LENT_AGAIN]);
}

/// A plain move reads what its name shows and asks a step later, and another
/// client puts a folder under that name meanwhile, while a holder asks for that
/// folder: the folder is never moved from under a grant.
#[test]
fn a_name_that_changes_under_a_move() {
    let scenario = Scenario {
        asks: [&[At::E], &[]],
        files: [&[At::G], &[]],
        plain: &[Use::Move(At::F)],
        long_moves: true,
        raced: true,
        asked: 2,
        writes: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[RACED, RUNS_SWAPPED]);
}

/// A plain change reads where its file is; before it asks, another client
/// moves the folder over it under one that is then lent. It runs only where
/// nothing is lent now.
#[test]
fn a_folder_carried_under_a_lent_one() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::Link)],
        carried: true,
        asked: 2,
        writes: 1,
        ticks: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, CARRIED]);
}

/// A plain move reads that its name shows no folder. Before it claims, one is
/// made there and lent: by what takes no name away, so the move is not told to
/// read again. It looks again once it has claimed, and never moves the folder
/// from under its grant.
///
/// A folder is lent alone only where the folders above it are not: somebody has
/// looked at `d` while the holder had it. Otherwise the grant made would cover
/// the name the move takes, and the move would be told to wait for it.
#[test]
fn a_folder_made_and_lent_under_a_move() {
    let scenario = Scenario {
        asks: [&[At::D, At::E], &[]],
        plain: &[Use::Read(At::D), Use::Move(At::F)],
        long_moves: true,
        raced: true,
        makes: true,
        asked: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[MADE_UNDER, RUNS_SWAPPED]);
}

/// A folder is removed while a holder is about to ask for it, or has asked,
/// and the server still has it open: it is not lent.
#[test]
fn a_removed_folder_is_not_lent() {
    let scenario = Scenario {
        asks: [&[At::E], &[]],
        vanishes: Some(At::E),
        asked: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[VANISHED]);
}

/// Files deleted while open, one place to keep them: the next delete goes to
/// the server, a close gives the place back, and the grant goes back with one
/// kept.
#[test]
fn kept_files() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 2,
        unlinks: 2,
        shuts: true,
        keeps_most: 1,
        fsyncs: 1,
        ..NOTHING
    };
    check(scenario, &[KEPT, PAST, CLOSED, GIVEN_BACK]);
}

/// A file deleted while open is handed over, the grant goes back, the program
/// closes it and the server forgets it; an ADOPT of it comes again, late.
#[test]
fn kept_files_forgotten() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        unlinks: 1,
        shuts: true,
        keeps_most: 1,
        dups: 1,
        ..NOTHING
    };
    check(scenario, &[KEPT, HANDED_KEPT, FORGOTTEN, LATE]);
}

/// The holder's process and the server crash with files kept.
#[test]
fn kept_files_and_crashes() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 2,
        unlinks: 2,
        keeps_most: 1,
        fsyncs: 1,
        crashes: 1,
        restarts: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[KEPT, PAST, RECOVERED, RESTARTED]);
}

/// The file system is mounted again in the same boot with changes applied and
/// not yet durable, and the server restarts.
#[test]
fn remount_and_server() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        remounts: 1,
        restarts: 1,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, SERVED, REMOUNTED]);
}

/// The mount has a new NFS client, holding nothing or a folder, and its link's
/// connection is kept.
#[test]
fn new_client() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 2,
        writes: 1,
        forgets: 1,
        ticks: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, LENT_ANEW]);
}

/// Put to sleep and booted again in place of waking: nobody says WOKE.
#[test]
fn slept_then_booted() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 2,
        writes: 1,
        pauses: 1,
        reboots: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, LENT_AWAKE]);
}

/// The same with the folder mounted again in the same boot.
#[test]
fn slept_then_mounted_again() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 2,
        writes: 1,
        pauses: 1,
        remounts: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, LENT_AWAKE]);
}

/// The worker dies and the lease runs out under its successor.
#[test]
fn crash_and_lease() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 2,
        crashes: 1,
        ticks: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, LAPSED_AFTER_CRASH]);
}

/// The server restarts with a rename across the grant's edge not yet made.
#[test]
fn restart_across_a_border() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        asked: 1,
        writes: 2,
        borders: true,
        into: [Some(At::E), None],
        restarts: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, DURABLE, RESTARTED_ACROSS]);
}

/// A file held open when the server restarts.
#[test]
fn open_and_server() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 1,
        opens: true,
        restarts: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, OPEN, RESTARTED_OPEN]);
}

/// The server has given a folder away while its holder's lease ran out: the
/// answer to the holder's RENEW says both that it lives and that the grant is
/// gone.
#[test]
fn renewal_of_a_grant_gone() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 1,
        ticks: 2,
        looks: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, RENEWED_GONE]);
}

/// A holder writes in the folder it holds while its rename of a file outside
/// it is at the server.
#[test]
fn write_beside_a_rename() {
    let scenario = Scenario {
        asks: [&[At::E], &[]],
        files: [&[At::F, At::G], &[]],
        asked: 1,
        writes: 2,
        borders: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, CROSSED]);
}

/// A program has a file open at the server when its folder is lent to the same
/// mount, and the server restarts: the reclaim waits until the server has
/// heard the mount's HELLO, which its link says meanwhile. Nothing is lost.
#[test]
fn a_reclaim_in_a_lent_folder() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        asked: 1,
        writes: 1,
        opens: true,
        opens_of: [Some(At::F), None],
        restarts: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, RECLAIMED_LENT]);
}

/// The same with the client's process dying before all is reclaimed: its
/// successor runs its link and leaves the reclaim for after.
#[test]
fn a_reclaim_taken_over() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        asked: 1,
        writes: 1,
        opens: true,
        opens_of: [Some(At::F), None],
        restarts: 1,
        crashes: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, TAKEN_HALF]);
}

/// Two holders, each with an open file the server cannot place, give their
/// folders back: the indexes tell that neither may hold the other's.
#[test]
fn two_give_back_unplaced_files() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        opens_of: [Some(At::G), Some(At::Link)],
        plain: &[Use::Write(At::F), Use::Write(At::G)],
        unplaced_opens: true,
        indexed: true,
        opens: true,
        asked: 2,
        calm: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, ADOPTED_BESIDE]);
}

/// The same with one folder too large to index: the other gives back after it.
#[test]
fn one_folder_too_large_to_index() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        opens_of: [Some(At::G), Some(At::Link)],
        refused: [false, true],
        plain: &[Use::Write(At::F), Use::Write(At::G)],
        unplaced_opens: true,
        indexed: true,
        opens: true,
        asked: 2,
        calm: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, ADOPT_WAITED]);
}

/// With both folders too large to index, each ADOPT waits for the other grant:
/// the one lent first goes past the other, which waits too.
#[test]
fn two_folders_too_large_to_index() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        opens_of: [Some(At::G), Some(At::Link)],
        refused: [true, true],
        plain: &[Use::Write(At::F), Use::Write(At::G)],
        unplaced_opens: true,
        indexed: true,
        opens: true,
        asked: 2,
        calm: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, ADOPT_WAITED]);
}

/// The server restarts with a file open at it on each of two machines, neither
/// open placed any more: each reclaim waits for the other's grant only until
/// its index is walked.
#[test]
fn two_reclaim_after_a_restart() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        opens_of: [Some(At::G), Some(At::Link)],
        indexed: true,
        opens: true,
        restarts: 1,
        asked: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[TWO]);
}

/// The same with both folders too large to index. A restarted server places no
/// open file until it is looked up, so without that each reclaim would wait for
/// the other's grant, whose link gives nothing back until its own is reclaimed.
#[test]
fn two_reclaim_in_folders_too_large_to_index() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        opens_of: [Some(At::G), Some(At::Link)],
        refused: [true, true],
        indexed: true,
        opens: true,
        restarts: 1,
        asked: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[TWO]);
}

/// A holder with two grants to give back, lent after the other holder's one,
/// none indexed: the first ADOPT waits for the other grant, whose ADOPT waits
/// for the second, until that one has its turn.
#[test]
fn two_grants_to_give_back() {
    let scenario = Scenario {
        asks: [&[At::E, At::H], &[At::X]],
        files: [&[At::G], &[At::Link]],
        lent: &[(1, At::X), (0, At::E), (0, At::H)],
        opens_of: [Some(At::G), Some(At::Link)],
        refused: [true, true],
        plain: &[Use::Write(At::G)],
        unplaced_opens: true,
        opens: true,
        room: 4,
        calm: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, ADOPT_WAITED]);
}

/// Grace runs out while a holder still has an open to give the server, or
/// before it has said HELLO: the reclaim is refused, the open is made again,
/// and the folder goes to whoever asks.
#[test]
fn grace_runs_out() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        asked: 1,
        writes: 1,
        opens: true,
        opens_of: [Some(At::F), None],
        restarts: 1,
        expires: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, RAN_OUT, SERVED]);
}

/// The same with a lock under the open, taken at the server: grace may end
/// between the two reclaims, and the program loses both, told.
#[test]
fn grace_runs_out_between_reclaims() {
    let scenario = Scenario {
        asks: [&[], &[At::D]],
        files: [&[], &[]],
        locks: [1, 0],
        opens: true,
        opens_of: [Some(At::F), None],
        asked: 1,
        restarts: 1,
        expires: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[RAN_OUT, RAN_OUT_AND_LOST, HALF_RECLAIMED]);
}

/// A server that lost its table of owners restarts while a client that borrows
/// nothing has a lock to reclaim: nothing is lent until it has.
#[test]
fn a_server_without_its_table() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Lock],
        locks: [1, 0],
        asked: 2,
        writes: 1,
        restarts: 1,
        forgets_table: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, TABLE_GONE]);
}

/// A client that is not ours holds a file open and a lock, beside a holder,
/// over a restart: no HELLO, no lookup first and no turn.
#[test]
fn a_plain_client_reclaims() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Hold(At::F), Use::Lock],
        asked: 2,
        writes: 1,
        restarts: 1,
        expires: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, PLAIN_RAN_OUT, SERVED]);
}

/// The same beside two holders, each with a file open at the server, and
/// nothing running out: every reclaim is made.
#[test]
fn a_plain_client_reclaims_beside_two_holders() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        opens_of: [Some(At::G), Some(At::Link)],
        plain: &[Use::Hold(At::F), Use::Lock],
        opens: true,
        asked: 1,
        restarts: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[TWO]);
}

/// A holder gives back an open while another client still reclaims: the server
/// takes it then, the folder having kept everyone else out.
#[test]
fn an_adopt_during_grace() {
    let scenario = Scenario {
        asks: [&[At::E], &[]],
        files: [&[At::G], &[]],
        lent: &[(0, At::E)],
        opens_of: [Some(At::G), None],
        opens: true,
        plain: &[Use::Hold(At::X), Use::Write(At::G)],
        restarts: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SERVED, ADOPT_IN_GRACE]);
}

/// Each holder has deleted a file it holds open, the server has both, and it
/// restarts: neither has a name to be looked up by. With whole indexes neither
/// waits for the other.
#[test]
fn two_reclaim_deleted_files() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        opens_of: [Some(At::G), Some(At::Link)],
        lent: &[(0, At::E), (1, At::X)],
        deleted: [true, true],
        opens: true,
        unlinks: 2,
        keeps_most: 2,
        restarts: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[KEPT_RECLAIMED]);
}

/// The same with indexes that are walked after the restart.
#[test]
fn two_reclaim_deleted_files_before_the_walks() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        opens_of: [Some(At::G), Some(At::Link)],
        lent: &[(0, At::E), (1, At::X)],
        deleted: [true, true],
        opens: true,
        unlinks: 2,
        keeps_most: 2,
        restarts: 1,
        walks: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[KEPT_RECLAIMED, WALKED]);
}

/// Two holders with a file open at the server, its name known, and indexes
/// that are walked late or given up.
#[test]
fn two_reclaim_with_indexes_late_or_given_up() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        opens_of: [Some(At::G), Some(At::Link)],
        lent: &[(0, At::E), (1, At::X)],
        deleted: [true, false],
        opens: true,
        unlinks: 1,
        keeps_most: 2,
        restarts: 1,
        walks: true,
        spoils: 2,
        expires: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SPOILED, CIRCLE]);
}

/// The same with nothing running out: a reclaim waits for another's folder, and
/// its holder can always give it back, so every reclaim is made.
#[test]
fn two_reclaim_with_indexes_late_or_given_up_in_time() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        opens_of: [Some(At::G), Some(At::Link)],
        lent: &[(0, At::E), (1, At::X)],
        deleted: [true, false],
        opens: true,
        unlinks: 1,
        keeps_most: 2,
        restarts: 1,
        walks: true,
        spoils: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[SPOILED]);
}

/// A file with a second name in a folder lent to the other holder is open at
/// the server over a restart. A lookup places it by neither name, so only the
/// indexes say whose grant its reclaim waits for: with whole ones none, and
/// the two are never left waiting for one another.
#[test]
fn a_reclaim_of_a_file_with_two_names() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::F], &[At::Link]],
        opens_of: [Some(At::F), None],
        linked: true,
        indexed: true,
        opens: true,
        restarts: 1,
        asked: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LINKED_BACK]);
}

/// The log's disk fills under a change: the change did not happen, and every
/// folder goes back to the server with what was written before.
#[test]
fn a_log_disk_fills() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        writes: 2,
        asked: 1,
        full: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, DISK_FILLED]);
}

/// A grant is made and what goes with it cannot be read: it is undone, and the
/// holder asks again.
#[test]
fn a_grant_nobody_can_be_told_of() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        writes: 1,
        asked: 2,
        untold: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, SERVED, UNTOLD]);
}

/// The server comes back with an export that lends nothing: every grant is
/// asked back and none ends for that, so another client waits for what its
/// holder had done alone.
#[test]
fn a_restart_that_lends_no_more() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::F)],
        writes: 2,
        asked: 1,
        restarts: 1,
        stops_lending: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, STOPPED_LENDING]);
}

/// A file open while its folder goes back is moved away by another client, and
/// the folder lent again: nothing is claimed by the name it had.
#[test]
fn a_file_moved_while_its_folder_is_not_lent() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::X), Use::Write(At::D)],
        opens_of: [Some(At::F), None],
        opens: true,
        moves_away: Some(At::F),
        asked: 3,
        writes: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, MOVED_AWAY]);
}

/// The same where the worker dies after the move: its successor keeps the
/// record, with its folder, and not the name, so no listing drops it.
#[test]
fn a_file_moved_and_the_worker_restarted() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::X), Use::Write(At::D)],
        opens_of: [Some(At::F), None],
        opens: true,
        moves_away: Some(At::F),
        crashes: 1,
        asked: 3,
        writes: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, MOVED_AWAY]);
}

/// The same where the folder over the open file moves.
#[test]
fn a_folder_moved_with_an_open_file_below() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::G], &[]],
        plain: &[Use::Write(At::X), Use::Write(At::D)],
        opens_of: [Some(At::G), None],
        opens: true,
        moves_away: Some(At::E),
        asked: 3,
        writes: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, MOVED_AWAY]);
}

/// The same for a file with a second name, one of which moves.
#[test]
fn a_file_with_two_names_one_moved() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::X), Use::Write(At::D)],
        opens_of: [Some(At::F), None],
        opens: true,
        moves_away: Some(At::F),
        linked: true,
        asked: 3,
        writes: 2,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, MOVED_AWAY]);
}

/// A folder on the way to the open file is moved by another client, and the
/// worker dies: its successor has two records and no name, and lists the
/// folders one at a time, with death and the move between any two.
#[test]
fn a_folder_moved_and_the_worker_restarted() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::G], &[]],
        plain: &[Use::Write(At::X), Use::Write(At::D)],
        opens_of: [Some(At::G), None],
        opens: true,
        moves_away: Some(At::E),
        crashes: 1,
        asked: 3,
        writes: 2,
        eager: true,
        ..NOTHING
    };
    check(
        scenario,
        &[LOCAL, MOVED_AWAY, DIED_BETWEEN, MOVED_BETWEEN_LISTINGS],
    );
}

/// The file system is mounted again beside the move: the new mount has no name
/// and no record, and finds the file by listing or by looking it up.
#[test]
fn a_file_moved_and_mounted_again() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::X), Use::Write(At::D)],
        opens_of: [Some(At::F), None],
        opens: true,
        moves_away: Some(At::F),
        remounts: 1,
        asked: 3,
        writes: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, MOVED_AWAY, LEFT_BEFORE_MOUNT]);
}

/// The same where the sandbox is booted again and a folder over the file moves.
#[test]
fn a_folder_moved_and_booted_again() {
    let scenario = Scenario {
        asks: [&[At::D], &[]],
        files: [&[At::G], &[]],
        plain: &[Use::Write(At::X), Use::Write(At::D)],
        opens_of: [Some(At::G), None],
        opens: true,
        moves_away: Some(At::E),
        reboots: 1,
        asked: 3,
        writes: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[LOCAL, MOVED_AWAY, LEFT_BEFORE_MOUNT]);
}

/// The same for a file with a second name in a folder also lent: its record
/// gives two folders, one of which the file has left.
#[test]
fn a_file_with_two_names_and_the_worker_restarted() {
    let scenario = Scenario {
        asks: [&[At::D, At::X], &[]],
        files: [&[At::F], &[]],
        plain: &[Use::Write(At::D)],
        opens_of: [Some(At::F), None],
        opens: true,
        moves_away: Some(At::F),
        linked: true,
        crashes: 1,
        asked: 3,
        writes: 1,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[MOVED_AWAY, DIED_BETWEEN]);
}

/// A third holder, of a folder beside the other two.
const THIRD: Third = Third {
    asks: &[At::H],
    files: &[At::I],
    opens_of: Some(At::I),
    deleted: false,
};

/// Three holders each give back a file the server cannot place, so each page
/// waits for the other folders: two could be a pair that wait for one another,
/// and three a ring of them. The folder lent first goes on.
#[test]
fn three_give_back_files_nobody_can_place() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        opens_of: [Some(At::G), Some(At::Link)],
        third: Some(THIRD),
        room: 3,
        lent: &[(0, At::E), (1, At::X), (2, At::H)],
        opens: true,
        unplaced_opens: true,
        plain: &[Use::Write(At::G), Use::Write(At::I)],
        walks: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[ADOPTED_BESIDE, ADOPT_WAITED]);
}

/// Three holders reclaim after a restart, one of them a file it has deleted,
/// with indexes not yet walked and
/// nothing running out: every reclaim is made, however the three wait for one
/// another.
#[test]
fn three_reclaim_before_the_walks() {
    let scenario = Scenario {
        asks: [&[At::E], &[At::X]],
        files: [&[At::G], &[At::Link]],
        opens_of: [Some(At::G), Some(At::Link)],
        third: Some(THIRD),
        room: 3,
        lent: &[(0, At::E), (1, At::X), (2, At::H)],
        deleted: [true, false],
        opens: true,
        unlinks: 1,
        keeps_most: 2,
        restarts: 1,
        walks: true,
        eager: true,
        ..NOTHING
    };
    check(scenario, &[WALKED]);
}

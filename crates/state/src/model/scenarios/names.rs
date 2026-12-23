//! Files and directories: each operation on names and data, with the client
//! that runs it as one COMPOUND per script, and what only the handle table
//! and the flush state can get wrong.

use super::*;
use Witness::{
    Committed, DirVictim, Discarded, Evicted, Exists, Fenced, Held, InGrace, Linked, Listed,
    Looked, Made, Opened, ReadBusy, ReadStill, Removed, Renamed, ReopenRaced, Reopened, Returned,
    Set, ShareDenied, Shared, Synced, TableFull, TimedOut, Undone, Unstable,
};
use glidenfs_kernels::grace::Kind;

const CURRENT: StateId = StateId::CURRENT;

fn open_how(at: (u8, u8), how: How, truncate: bool) -> Op {
    Op::Open {
        dir: at.0,
        name: at.1,
        owner: owner(),
        share: Share {
            access: BOTH,
            deny: 0,
        },
        how,
        truncate,
    }
}

fn open_create(at: (u8, u8)) -> Op {
    open_how(at, How::Unchecked, false)
}

/// Each script is one client's COMPOUND.
fn scripts(name: &'static str, ops: &[&[Op]], witnesses: &'static [Witness]) -> Scenario {
    let calls = ops
        .iter()
        .zip(0..)
        .map(|(ops, client)| call(client, 0, 1, ops))
        .collect();
    let mut s = base(name, ops.len() as u8, calls, witnesses);
    s.errors = 1;
    s
}

pub fn scenarios() -> Vec<Scenario> {
    let mut all = hard_cases();
    all.extend(flushes());
    all.extend(table());
    all.iter_mut().for_each(|s| s.watch = true);
    all
}

fn hard_cases() -> Vec<Scenario> {
    let mut all = Vec::new();

    // OPEN(create) over an existing file, truncating, beside a second one and
    // a guarded one.
    all.push(scripts(
        "open-over",
        &[
            &[open_how(A, How::Unchecked, true), close(CURRENT)],
            &[open_how(A, How::Guarded, false)],
            &[open_how(A, How::Unchecked, true)],
        ],
        &[Opened, Exists, Fenced],
    ));

    // Two creates of one new name, and one of another kind: at most one wins,
    // and every loser leaves nothing.
    let mut s = scripts(
        "create-race",
        &[
            &[create(NEW)],
            &[create_kind(NEW, ObjectKind::Symlink)],
            &[open_create(NEW)],
        ],
        &[Made, Opened, Exists, Discarded, Undone, Fenced],
    );
    s.errors = 2;
    all.push(s);

    // Two clients renaming across directories in opposite orders, and a third
    // taking a source away.
    all.push(scripts(
        "rename-cross",
        &[&[rename(A, B)], &[rename(B, A)], &[remove(A)]],
        &[Renamed, Removed, Fenced],
    ));

    // A rename that replaces nothing can be moved back.
    let mut s = scripts(
        "rename-new",
        &[
            &[rename(A, (D1, 0))],
            &[create_kind((D1, 0), ObjectKind::Special)],
        ],
        &[Renamed, Made, Undone],
    );
    s.errors = 2;
    all.push(s);

    // A directory is the victim of a rename, while a create goes into it.
    all.push(scripts(
        "rename-over-dir",
        &[
            &[create((ROOT, 0)), create((D0, 1))],
            &[rename((ROOT, 1), (D0, 1))],
            &[create((D1, 0))],
        ],
        &[Renamed, DirVictim, Made],
    ));

    // A listing beside a rename into and a create in its directory: it holds
    // the directory while it lists.
    all.push(scripts(
        "list-beside-names",
        &[&[Op::List { dir: D0 }], &[rename(B, A)], &[create((D0, 1))]],
        &[Listed, Renamed, Made],
    ));

    // LINK and a truncate beside the removal of their object.
    all.push(scripts(
        "link-setattr",
        &[
            &[PF0, Op::Link { dir: D1, name: 0 }],
            &[remove(A)],
            &[PF0, set_size(StateId::ANONYMOUS)],
        ],
        &[Linked, Removed, Set, Fenced],
    ));

    // A LOOKUP beside the removal, the rename and the create that takes its
    // object away: it gets a handle of what is there, or none.
    let mut s = scripts(
        "lookup-unnamed",
        &[
            &[Op::Lookup {
                dir: A.0,
                name: A.1,
            }],
            &[remove(A)],
            &[create(A)],
        ],
        &[Looked, Removed, Made, Undone],
    );
    s.errors = 1;
    s.crashes = 0;
    all.push(s);

    // REMOVE and RENAME over a file another client holds against writing,
    // and over one it merely has open.
    let mut s = scripts(
        "denied-removal",
        &[&[remove(A)], &[rename(B, A)], &[rename(A, (D1, 0))]],
        &[Held],
    );
    s.clients = 4;
    s.setup = vec![call(3, 0, 1, &[open(A, READ, WRITE)])];
    s.crashes = 0;
    all.push(s);

    // A truncating OPEN that asks only to read, and a size SETATTR, against a
    // client that denies writing.
    let mut s = scripts(
        "denied-truncate",
        &[
            &[open_how(A, How::Unchecked, true)],
            &[PF0, set_size(StateId::ANONYMOUS)],
        ],
        &[ShareDenied],
    );
    if let Op::Open { share, .. } = open_how(A, How::Unchecked, true) {
        s.calls[0].ops = ops(&[Op::Open {
            dir: A.0,
            name: A.1,
            owner: owner(),
            share: Share {
                access: READ,
                ..share
            },
            how: How::Unchecked,
            truncate: true,
        }]);
    }
    s.clients = 3;
    s.setup = vec![call(2, 0, 1, &[open(A, READ, WRITE)])];
    s.crashes = 0;
    all.push(s);

    // GETATTR of a file and a directory beside the changes to them: no value
    // is reported with two contents. `mut_observe_shares_change`.
    let mut s = scripts(
        "read-beside-changes",
        &[
            &[PF0, write_sync(StateId::ANONYMOUS)],
            &[PF0, Op::GetAttr, Op::GetAttr],
            &[remove(B)],
            &[Op::PutFh { file: D1 }, Op::GetAttr, Op::GetAttr],
        ],
        &[ReadBusy, ReadStill, Removed],
    );
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    // LINK and a SETATTR of no size wait out the grace period (the
    // temporary `reclaiming` check of the switch, now State's).
    let mut s = scripts(
        "grace-attrs",
        &[
            &[PF0, Op::Link { dir: D1, name: 0 }],
            &[
                PF0,
                Op::SetAttr {
                    stateid: StateId::ANONYMOUS,
                    sets: crate::op::Sets::Attributes,
                },
            ],
        ],
        &[InGrace],
    );
    s.recovery = Some(&[(2, Kind::Eligible)]);
    s.ticks = &[10];
    s.crashes = 0;
    all.push(s);

    // REMOVE of a file another client has open, while it writes, commits and
    // closes.
    all.push(scripts(
        "remove-used",
        &[
            &[
                open_create(A),
                write_as(CURRENT),
                Op::Commit,
                close(CURRENT),
            ],
            &[remove(A)],
        ],
        &[Removed, Unstable, Committed, Fenced],
    ));

    // CLOSE on one slot while a WRITE runs on another.
    let mut s = base(
        "close-write",
        1,
        vec![
            call(0, 0, 2, &[PF0, write_as(held(1))]),
            call(0, 1, 1, &[PF0, close(held(1))]),
        ],
        &[Unstable],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, BOTH, 0)])];
    s.crashes = 0;
    all.push(s);

    // Waiters reach their deadlines.
    let mut s = scripts(
        "name-deadline",
        &[
            &[open_create(A), write_as(CURRENT), Op::Commit],
            &[PF0, set_size(StateId::ANONYMOUS)],
            &[remove(A)],
        ],
        &[TimedOut],
    );
    s.timeouts = 2;
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    all
}

fn flushes() -> Vec<Scenario> {
    let mut all = Vec::new();

    // COMMIT beside writes, with a flush or a writeback that fails.
    let mut s = scripts(
        "commit-writers",
        &[
            &[open_create(A), write_as(CURRENT), Op::Commit],
            &[open_create(A), write_as(CURRENT), write_as(CURRENT)],
            &[PF0, Op::Commit],
        ],
        &[Unstable, Committed, Fenced],
    );
    s.crashes = 0;
    all.push(s);

    // A crash at every step of a write and its commit.
    all.push(scripts(
        "commit-crash",
        &[
            &[open_create(A), write_as(CURRENT), Op::Commit],
            &[PF0, Op::Commit],
        ],
        &[Committed, Fenced],
    ));

    // A failed writeback is seen by the COMMIT and by the next stable write,
    // whose descriptor was opened after the write that failed.
    let mut s = base(
        "flush-error-seen",
        2,
        vec![
            call(0, 0, 2, &[PF0, write_as(held(1))]),
            after(1, call(1, 0, 1, &[open(A, BOTH, 0), write_sync(CURRENT)])),
            after(1, call(0, 0, 3, &[PF0, Op::Commit])),
        ],
        &[Unstable, Synced, Committed, Fenced],
    );
    s.setup = vec![call(0, 0, 1, &[open(A, BOTH, 0)])];
    s.errors = 1;
    s.crashes = 0;
    all.push(s);

    // Three COMMITs and a stable write meet a running WRITE, then each
    // other's flush: the step that wakes them ends. `mut_wait_again_wakes`.
    let mut s = base(
        "commits-behind-a-flush",
        4,
        vec![
            call(3, 0, 1, &[PF0, write()]),
            call(0, 0, 3, &[PF0, Op::Commit]),
            call(1, 0, 1, &[PF0, Op::Commit]),
            call(2, 0, 1, &[PF0, Op::Commit]),
            call(0, 1, 1, &[PF0, write_sync(StateId::ANONYMOUS)]),
        ],
        &[Committed, Synced],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, BOTH, 0)]),
        call(0, 0, 2, &[PF0, write_as(held(1))]),
    ];
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    // A stable write drains the pending ones, and no witness to be had.
    let mut s = scripts(
        "sync-write",
        &[
            &[open_create(A), write_as(CURRENT), Op::Commit],
            &[open_create(A), write_sync(CURRENT), close(CURRENT)],
            &[open_create(B), write_as(CURRENT)],
        ],
        &[Unstable, Synced, Committed, Fenced],
    );
    s.limits.witnesses = 1;
    s.crashes = 0;
    all.push(s);

    all
}

fn table() -> Vec<Scenario> {
    let mut all = Vec::new();

    // A full handle table refuses before any effect, or gives up an idle one.
    // Three of its five places are the directories.
    let mut s = scripts(
        "handles-full",
        &[
            &[create(NEW)],
            &[open_create((D1, 0))],
            &[open_create(B), write_as(CURRENT)],
        ],
        &[Made, TableFull, Evicted],
    );
    s.limits.handles = limit(5, 5);
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    // A file that changed is given up to make room, and comes back with its
    // change value.
    let mut s = base(
        "evicted-change",
        2,
        vec![
            call(0, 0, 1, &[PF0, write_sync(StateId::ANONYMOUS)]),
            after(
                1,
                call(1, 0, 1, &[Op::PutFh { file: D0 }, PF1, create((D1, 0))]),
            ),
            after(2, call(0, 1, 1, &[PF0, Op::Commit])),
        ],
        &[Evicted, Returned, Committed],
    );
    s.watch = true;
    s.limits.handles = limit(5, 5);
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    // A handle of a file whose name goes between the open and its admission:
    // nothing with no name and no open enters the table.
    // A file only its handle knows, opened while its name goes.
    let file = |name, other: &[Op], witnesses| {
        let mut s = scripts(name, &[&[PF0], other], witnesses);
        s.cold = &[F0];
        // The race, not a failing disk.
        s.errors = 0;
        s
    };
    all.push(file(
        "handle-removed",
        &[Op::PutFh { file: D0 }, Op::Remove { dir: D0, name: 0 }],
        &[Reopened, ReopenRaced, Removed],
    ));
    all.push(file(
        "handle-renamed-over",
        &[Op::Rename {
            from: D1,
            name: 1,
            to: D0,
            newname: 0,
        }],
        &[Reopened, ReopenRaced, Renamed],
    ));
    // The same with a table that gives handles up while another request runs.
    let mut s = scripts(
        "handle-evicted",
        &[&[PF0], &[PF1, Op::Remove { dir: D0, name: 0 }]],
        &[Reopened, ReopenRaced, Evicted],
    );
    s.errors = 0;
    s.limits.handles = limit(3, 3);
    all.push(s);

    // A file that was never changed, in the bucket of one that was and was
    // given up: it reports a new value once, never an old one.
    let mut s = base(
        "shared-bucket",
        2,
        vec![
            call(0, 0, 1, &[PF0, write_sync(StateId::ANONYMOUS)]),
            after(1, call(1, 0, 1, &[create((D1, 0))])),
        ],
        &[Evicted, Shared],
    );
    s.limits.handles = limit(3, 3);
    s.watch = true;
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    // A table that only what is in use fills: SERVERFAULT, not DELAY.
    let mut s = base(
        "handles-pinned",
        3,
        vec![call(1, 0, 1, &[create(NEW)]), call(2, 0, 1, &[remove(B)])],
        &[TableFull],
    );
    s.setup = vec![
        call(0, 0, 1, &[open(A, READ, 0)]),
        call(0, 0, 2, &[open(B, READ, 0)]),
    ];
    s.limits.handles = limit(5, 5);
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    all
}

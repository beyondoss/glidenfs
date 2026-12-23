//! Real file owners (design: real file owners, section 4.7): root, the owner
//! and a member of the file's group on one mount or two, with chmod and chown
//! between OPEN, I/O, COMMIT, replay, restart and reclaim. The files belong to
//! the owner and that group.

use super::*;
use crate::model::owners::{MEMBER, OWNER, ROOT_USER};
use Witness::{Allowance, Committed, Crashed, FalseRetry, Reclaimed, Refused, Replayed};
use glidenfs_kernels::grace::Kind;

fn chmod(mode: u32) -> Op {
    Op::Chmod { mode }
}

/// The owner's OPEN for both, before the run: stateid `held(1)`.
fn opened() -> Spec {
    by(OWNER, call(0, 0, 1, &[open(A, BOTH, 0)]))
}

pub fn scenarios() -> Vec<Scenario> {
    let mut all = Vec::new();

    // One mount: a stateid serves every user of it, each by its own right.
    // The member reads under an approval that a chmod ends; the owner goes on
    // writing a file its mode no longer lets anyone write; a write without a
    // stateid is checked as an open is.
    let mut s = base(
        "owners-io",
        1,
        vec![
            by(MEMBER, call(0, 0, 2, &[PF0, read(held(1))])),
            by(OWNER, call(0, 1, 1, &[PF0, chmod(0o000)])),
            after(2, by(OWNER, call(0, 1, 2, &[PF0, write_sync(held(1))]))),
            after(1, by(MEMBER, call(0, 0, 3, &[PF0, read(held(1))]))),
            after(8, by(MEMBER, call(0, 0, 4, &[PF0, write()]))),
        ],
        &[Refused, Allowance],
    );
    s.setup = vec![opened()];
    s.mode = Some(0o640);
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    // COMMIT is the owner's, or a writer's now: a chmod or a chown between the
    // WRITE and the COMMIT, and a restart anywhere.
    let mut s = base(
        "owners-commit",
        2,
        vec![
            by(MEMBER, call(0, 0, 2, &[PF0, write_as(held(1))])),
            by(OWNER, call(0, 1, 1, &[PF0, chmod(0o640)])),
            after(1, by(MEMBER, call(0, 0, 3, &[PF0, Op::Commit]))),
            after(3, by(OWNER, call(0, 1, 2, &[PF0, Op::Commit]))),
            by(ROOT_USER, call(1, 0, 1, &[PF0, Op::Chown { uid: 2000 }])),
        ],
        &[Committed, Refused, Crashed],
    );
    s.setup = vec![opened()];
    s.mode = Some(0o660);
    s.errors = 0;
    all.push(s);

    // A reclaim has the owner's allowance, so a file that admits no writer
    // keeps its open across the restart; an open by handle that is no reclaim,
    // and another user's reclaim, are the kernel's alone.
    let mut s = base(
        "owners-reclaim",
        1,
        vec![
            by(MEMBER, call(0, 0, 1, &[PF0, reclaim_open(WRITE, 0)])),
            by(
                OWNER,
                call(
                    0,
                    1,
                    1,
                    &[
                        PF0,
                        reclaim_open(WRITE, 0),
                        Op::ReclaimComplete,
                        write_sync(StateId::CURRENT),
                    ],
                ),
            ),
            after(2, by(OWNER, call(0, 0, 2, &[PF0, open_fh(WRITE, 0)]))),
        ],
        &[Reclaimed, Refused, Allowance],
    );
    s.recovery = Some(&[(0, Kind::Eligible)]);
    s.complete = false;
    s.ticks = &[10];
    s.mode = Some(0o400);
    s.errors = 0;
    s.crashes = 0;
    all.push(s);

    // The approvals die with the server: after a restart each reclaim is asked
    // about the file as it then is.
    let mut s = base(
        "owners-restart",
        1,
        vec![
            by(MEMBER, call(0, 0, 2, &[PF0, write_as(held(1))])),
            by(OWNER, call(0, 1, 1, &[PF0, chmod(0o600)])),
            after(
                2,
                restarted(by(MEMBER, call(0, 0, 1, &[PF0, reclaim_open(WRITE, 0)]))),
            ),
        ],
        &[Refused, Crashed],
    );
    s.setup = vec![opened()];
    s.recovery = Some(&[]);
    s.mode = Some(0o660);
    s.ticks = &[10];
    s.errors = 0;
    all.push(s);

    // A reply is its own user's: another user's retry of the slot is refused.
    let mut s = base(
        "owners-replay",
        1,
        vec![
            by(MEMBER, call(0, 0, 2, &[PF0, read(held(1))])),
            by(OWNER, call(0, 1, 1, &[PF0, chmod(0o600)])),
        ],
        &[Replayed, FalseRetry, Refused],
    );
    s.setup = vec![opened()];
    s.mode = Some(0o640);
    s.errors = 0;
    s.crashes = 0;
    s.retries = 1;
    s.false_retries = 1;
    all.push(s);

    all
}

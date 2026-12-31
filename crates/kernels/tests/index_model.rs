//! Stateright drives `ownership::index::walk` against a walk that reads two
//! folders, one step each in either order, while the log's changes move a file
//! between them. A change is taken apart as the server does it: it says it has
//! begun, moves the name on disk, adds the file to the index if one is begun,
//! and says it is done. A walk, and so its index, is begun at any time.
//!
//! One property: a complete index lists the file, whichever folder it is in.
#![allow(clippy::indexing_slicing, reason = "the model's own fixed tables")]
use glidenfs_kernels::ownership::index::{Walk, Walked, walk, wants_step};
use stateright::{Checker, Model, Property};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Change {
    Idle,
    Begun,
    Moved,
    Listed,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct World {
    /// The folder the file is in.
    at: usize,
    walk: Option<Walk>,
    /// The folders read, and the one the step out has read.
    read: [bool; 2],
    out: Option<usize>,
    listed: bool,
    change: Change,
    changes: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Begin,
    Read(usize),
    Back,
    Change,
    Disk,
    List,
    Done,
}

struct Index;

impl Model for Index {
    type State = World;
    type Action = Action;

    fn init_states(&self) -> Vec<World> {
        vec![World {
            at: 0,
            walk: None,
            read: [false; 2],
            out: None,
            listed: false,
            change: Change::Idle,
            changes: 2,
        }]
    }

    fn actions(&self, w: &World, out: &mut Vec<Action>) {
        match w.walk {
            None => out.push(Action::Begin),
            Some(state) if wants_step(state) => {
                let left = (0..2).filter(|&f| !w.read[f]);
                out.extend(left.map(Action::Read));
                // Nothing left to read: the step ends the walk.
                if w.read == [true; 2] {
                    out.push(Action::Back);
                }
            }
            Some(Walk::Reading) => out.push(Action::Back),
            Some(_) => {}
        }
        match w.change {
            Change::Idle if w.changes > 0 => out.push(Action::Change),
            Change::Idle => {}
            Change::Begun => out.push(Action::Disk),
            Change::Moved => out.push(Action::List),
            Change::Listed => out.push(Action::Done),
        }
    }

    fn next_state(&self, last: &World, action: Action) -> Option<World> {
        let mut w = last.clone();
        let changing = w.change != Change::Idle;
        match action {
            Action::Begin => w.walk = Some(Walk::Fresh),
            Action::Read(folder) => {
                w.walk = w.walk.map(|at| walk(at, Walked::Taken, changing));
                w.out = Some(folder);
                w.read[folder] = true;
                w.listed |= w.at == folder;
            }
            Action::Back => {
                if w.walk != Some(Walk::Reading) {
                    w.walk = w.walk.map(|at| walk(at, Walked::Taken, changing));
                }
                let what = if w.read == [true; 2] {
                    Walked::Ended
                } else {
                    Walked::Left
                };
                w.walk = w.walk.map(|at| walk(at, what, changing));
                w.out = None;
            }
            Action::Change => w.change = Change::Begun,
            Action::Disk => {
                w.at = 1 - w.at;
                w.change = Change::Moved;
            }
            Action::List => {
                // Only an index there is is added to.
                w.listed |= w.walk.is_some();
                w.change = Change::Listed;
            }
            Action::Done => {
                w.change = Change::Idle;
                w.changes -= 1;
            }
        }
        (w != *last).then_some(w)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("a complete index lists the file", |_, w: &World| {
                w.walk != Some(Walk::Complete) || w.listed
            }),
            Property::sometimes(
                "a walk ends after a change ran beside it",
                |_, w: &World| w.walk == Some(Walk::Complete) && w.changes < 2,
            ),
        ]
    }
}

#[test]
fn a_complete_index_misses_no_name() {
    Index.checker().spawn_bfs().join().assert_properties();
}

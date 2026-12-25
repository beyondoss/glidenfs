//! One change of a lent folder, logged: the entry is the commit.
use super::{Asked, Mount, Named, Step};
use crate::{holder::Draft, owner::State, ring::Stamp, tree::Handle};
use glidenfs_kernels::ownership::{
    NodeId,
    holder::{Answer, Call, Kind, Saved},
};
use glidenfs_wire::{
    attr::Time,
    codec::Bytes,
    errno::errno,
    owner::{Change, Made, Object},
};
use rustix::{
    io::Errno,
    time::{ClockId, clock_gettime},
};

/// What an entry says beside its change.
#[derive(Clone, Copy, Debug)]
pub(super) struct Said {
    /// The node whose data or attributes it changes.
    pub(super) node: NodeId,
    /// What a successor tells the request it answered; `None` for an entry
    /// that does not finish its request.
    pub(super) answers: Option<u64>,
    /// The node's size before.
    pub(super) size_before: u64,
}

impl Said {
    /// A change of `node` that finishes its request.
    pub(super) fn of(node: NodeId) -> Self {
        Self {
            node,
            answers: Some(0),
            size_before: 0,
        }
    }
}

/// Whether a change was made here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Appended {
    Done,
    /// The grant has no room for it: the server makes it.
    Elsewhere,
}

/// The time now, which an entry's times are.
pub(super) fn now() -> Time {
    let now = clock_gettime(ClockId::Realtime);
    Time {
        seconds: u64::try_from(now.tv_sec).unwrap_or(0),
        nanos: u32::try_from(now.tv_nsec).unwrap_or(0),
    }
}

/// How a change names `node`, whose handle is `handle` if it has come.
pub(super) fn object(handle: &Option<Handle>, node: NodeId) -> Object<'_> {
    match handle {
        Some(handle) => Object::Held {
            handle: Bytes(&handle.0),
        },
        None => Object::Created { id: Made(node.0) },
    }
}

impl Mount {
    /// Log `change` of the names of `named`, and show it.
    pub(super) fn append(
        &self,
        asked: &Asked<'_, '_>,
        state: &mut State,
        named: Named,
        said: Said,
        change: Change<'_>,
    ) -> Result<Appended, Step> {
        // What the server would refuse is refused here, to this call: a change
        // answered and then refused would end the log. Every change a holder
        // answers is logged through here.
        if let Some(status) = change.refused(state.owned.holder().ids) {
            return Err(Step::fail(errno(status)));
        }
        let bytes = match change {
            Change::Write { data, .. } => u64::try_from(data.0.len()).unwrap_or(u64::MAX),
            _ => 0,
        };
        let linked = named.links > 1;
        let call = Call {
            names: named.names,
            links: named.links,
            opened: named.opened,
            kind: Kind::Change {
                bytes,
                takes: change.takes(),
            },
        };
        let draft = Draft {
            stamp: Stamp {
                mount: self.mount,
                unique: said.answers.map_or(0, |_| asked.unique),
                result: said.answers.unwrap_or(0),
                node: said.node,
                size_before: said.size_before,
                linked,
                ..Stamp::default()
            },
            time: now(),
            change,
        };
        let seen = state.ends();
        match state.call(call, Some(draft), self.owner.clock())? {
            Answer::Local => {
                self.owner.stir(state);
                Ok(Appended::Done)
            }
            Answer::Wait => {
                self.owner.stir(state);
                Err(Step::Park { seen })
            }
            Answer::After { upto, id } => {
                self.owner.stir(state);
                let losses = state.owned.holder().losses;
                self.remember(asked.unique, |note| {
                    note.crossing = Some((upto, id, losses))
                });
                match state.owned.saved(upto) {
                    Saved::Yes => Ok(Appended::Elsewhere),
                    _ => Err(Step::Park { seen }),
                }
            }
            Answer::Server => Err(Step::fail(Errno::IO)),
        }
    }
}

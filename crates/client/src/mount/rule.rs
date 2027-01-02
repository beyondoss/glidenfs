//! Each call is put to the holder's kernel before it goes anywhere: it may go
//! to the server, must wait, or is refused.
use super::{Mount, Step, own::Named};
use crate::fuse::On;
use crate::owner::State;
use glidenfs_kernels::ownership::{
    CrossId, Node, NodeId, Position,
    holder::{Answer, Call, Event, Holder, Kind, Saved, WriteBack},
};
use rustix::io::Errno;
use std::time::Instant;

/// What is remembered of a call while it is made, by its `unique`.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Note {
    /// What an fsync waits for, and the holder's count of losses when it
    /// came.
    pub(super) fsync: Option<(Position, u64)>,
    /// What the server must have before it is asked about a lent folder, and
    /// the holder's count of losses when that was noted.
    pub(super) settle: Option<(Position, u64)>,
    /// How often it was refused for now.
    pub(super) tries: u32,
    /// The folder to ask for once the call is over: not while a request of
    /// ours under it is at the server.
    pub(super) wants: Option<NodeId>,
    /// Since when, and whether the length of the wait was said.
    pub(super) put_off: Option<Instant>,
    pub(super) told: bool,
    /// The last time the kernel forgot the file's pages for this call.
    pub(super) forgotten: Option<Forgotten>,
    /// The answer of a direct write, while the kernel drops the pages it wrote
    /// past ([`Forgotten::Wrote`]).
    pub(super) written: Option<[u8; 8]>,
    /// The call is a write back, or holds some back ([`WriteBack`]).
    pub(super) write_back: Option<WriteBack>,
    /// An `O_APPEND` write of it was sent: counted in `Mount::appends`.
    pub(super) appended: bool,
}

/// Why a call had the kernel forget a file's pages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Forgotten {
    /// Every write of the file is answered: the lock may be said gone, or
    /// smaller.
    Written,
    /// The lock is had: the program may be told.
    Locked,
    /// A direct write is made: the program may be told.
    Wrote,
    /// What mapped pages held is at the server: a direct write may be sent.
    Flushed,
}

/// Ids in chains that stand for a name, which is what a change of names is
/// about whether or not anything has it yet. No node has one.
const NAME: u64 = 1 << 53;

/// The chain from the root to `node`; one whose folders are unknown is under
/// the root.
pub(super) fn chain(state: &State, node: NodeId) -> Node {
    let chains = state.tree.chains(node);
    chains
        .into_iter()
        .next()
        .unwrap_or_else(|| vec![crate::tree::ROOT, node])
}

/// The chain that stands for `name` of `folder`.
pub(super) fn key(state: &State, folder: NodeId, name: &[u8]) -> Node {
    let mut key = chain(state, folder);
    let low = crate::hash64(name);
    key.push(NodeId(NAME | (low & (NAME - 1))));
    key
}

/// Says that a call holds nothing at the server. A pause before it is made
/// again takes one, and only [`Mount::let_go`] makes it, so no call waits out
/// the server while it holds a lent folder.
pub(super) struct LetGo(());

/// What a request at the server does now, `saved` being whether the server
/// holds what it goes after.
pub(super) fn go_after(saved: Saved, seen: u64) -> Result<(), Step> {
    match saved {
        Saved::Yes => Ok(()),
        Saved::NotYet => Err(Step::Park {
            seen,
            on: On::LogUnsent,
        }),
        // It was lost: the server never gets it, and waiting would not end.
        Saved::Lost => Err(Step::fail(Errno::IO)),
    }
}

/// Where the kernel sends a call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Ruling {
    /// To the server, now.
    Server,
    /// Answered here.
    Owned,
}

impl Mount {
    /// Ask where the call `unique` about `names` goes. One to the server that
    /// changes anything is held by the kernel until it is answered.
    pub(super) fn rule(
        &self,
        unique: u64,
        named: impl FnOnce(&State) -> Named,
        changes: bool,
    ) -> Result<Ruling, Step> {
        self.decided(unique, named, Kind::Read, changes)
    }

    /// Have the call `unique` go to the server after the log, giving back what
    /// is held over its names.
    pub(super) fn rule_outside(
        &self,
        unique: u64,
        named: impl FnOnce(&State) -> Named,
    ) -> Result<(), Step> {
        self.decided(unique, named, Kind::Outside, false)?;
        Ok(())
    }

    fn decided(
        &self,
        unique: u64,
        named: impl FnOnce(&State) -> Named,
        kind: Kind,
        changes: bool,
    ) -> Result<Ruling, Step> {
        let clock = self.owner.clock();
        let mut state = self.owner.state();
        let seen = state.ends();
        let named = named(&state);
        let write_back = self.write_back_of(unique);
        let asked = |kind| Call {
            id: CrossId(unique),
            names: named.names.clone(),
            links: named.links,
            opened: named.opened,
            kind,
            write_back,
        };
        let mut answer = self.owner.call(&mut state, asked(kind), None, clock);
        // A change to what is not held is held until it is done.
        if changes && matches!(answer, Ok(Answer::Server)) {
            answer = self
                .owner
                .call(&mut state, asked(Kind::Outside), None, clock);
        }
        let answer = match answer {
            Ok(answer) => answer,
            Err(e) => return Err(Step::io(&e)),
        };
        match answer {
            Answer::Server => Ok(Ruling::Server),
            Answer::After { upto, .. } => {
                go_after(state.owned.saved(upto), seen)?;
                Ok(Ruling::Server)
            }
            Answer::Wait => {
                let holder = state.owned.holder();
                let on = if holder.base < holder.carried {
                    On::LogUnsent
                } else if holder.grants.is_empty() {
                    // With nothing lent here, it is another call at the
                    // server that holds this one back.
                    On::ServerStillRunning
                } else {
                    On::LentFolder
                };
                Err(Step::Park { seen, on })
            }
            Answer::Local => Ok(Ruling::Owned),
        }
    }

    /// Put a call that no log entry finishes to the holder's kernel: whether
    /// it is answered here. One held as a request at the server waits for the
    /// log it is to go after.
    pub(super) fn answered_here(&self, state: &mut State, call: Call) -> Result<bool, Step> {
        let seen = state.ends();
        match self.owner.call(state, call, None, self.owner.clock())? {
            Answer::Local => Ok(true),
            Answer::Server => Ok(false),
            Answer::Wait => Err(Step::Park {
                seen,
                on: On::LentFolder,
            }),
            Answer::After { upto, .. } => {
                go_after(state.owned.saved(upto), seen)?;
                Ok(false)
            }
        }
    }

    /// End the request at the server of the call `unique`, if it has one: a
    /// folder it names may then be given back. For a call that waits for the
    /// server with nothing of it running there.
    pub(super) fn let_go(&self, unique: u64) -> LetGo {
        self.cross_done(unique);
        LetGo(())
    }

    /// A call of the request `unique` has run and the next one is waited for
    /// here: a folder it names may be given back, and its record stays, so that
    /// a successor of this worker sends it to the server again.
    pub(super) fn ran(&self, unique: u64) {
        let id = CrossId(unique);
        let names_something = |h: &Holder| {
            let mut crossings = h.crossings.iter();
            crossings.any(|c| c.id == id && !c.names.is_empty())
        };
        if self.owner.holder(names_something)
            && let Err(e) = self.owner.event(Event::Ran { id }, self.owner.clock())
        {
            crate::log(format_args!("a request that ran could not be kept: {e}"));
        }
    }

    pub(super) fn cross_done(&self, unique: u64) {
        let id = CrossId(unique);
        // Asked first: an event wakes every parked call.
        if self
            .owner
            .holder(|h| h.crossings.iter().any(|c| c.id == id))
            && let Err(e) = self.owner.event(Event::Crossed { id }, self.owner.clock())
        {
            crate::log(format_args!("a finished request could not be kept: {e}"));
        }
    }

    /// What the call `unique` is to the writes the guest kernel holds.
    pub(super) fn write_back_of(&self, unique: u64) -> WriteBack {
        self.note(unique).write_back.unwrap_or(WriteBack::Apart)
    }

    pub(super) fn note(&self, unique: u64) -> Note {
        crate::sync::lock(&self.notes)
            .get(&unique)
            .copied()
            .unwrap_or_default()
    }

    pub(super) fn remember(&self, unique: u64, change: impl FnOnce(&mut Note)) {
        change(crate::sync::lock(&self.notes).entry(unique).or_default());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mount::Reply;

    #[test]
    fn a_request_whose_log_was_lost_fails() {
        assert!(go_after(Saved::Yes, 1).is_ok());
        let waits = go_after(Saved::NotYet, 1);
        assert!(
            matches!(waits, Err(Step::Park { seen: 1, .. })),
            "{waits:?}"
        );
        let lost = go_after(Saved::Lost, 1);
        let failed = matches!(lost, Err(Step::Done(Reply::Fail(Errno::IO))));
        assert!(failed, "{lost:?}");
    }
}

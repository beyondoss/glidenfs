//! Each call is put to the holder's kernel before it goes anywhere: it may go
//! to the server, must wait, or is refused.
use super::{Mount, Step, own::Named};
use crate::owner::State;
use glidenfs_kernels::ownership::{
    CrossId, Node, NodeId, Position,
    holder::{Answer, Call, Event, Kind, Saved, gone},
};
use rustix::io::Errno;
use std::time::Instant;

/// What is remembered of a call while it is made, by its `unique`.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Note {
    /// Where the log ended when it must be durable before going, and the
    /// holder's count of losses then.
    pub(super) crossing: Option<(Position, CrossId, u64)>,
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
}

/// Why a lock call had the kernel forget a file's pages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Forgotten {
    /// Mapped writes are out: the server may be told the lock is gone, or
    /// smaller.
    Written,
    /// The lock is had: the program may be told.
    Locked,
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
    let hash = blake3::hash(name);
    let low = hash
        .as_bytes()
        .first_chunk()
        .map_or(0, |b| u64::from_le_bytes(*b));
    key.push(NodeId(NAME | (low & (NAME - 1))));
    key
}

/// Says that a call holds nothing at the server. A pause before it is made
/// again takes one, and only [`Mount::let_go`] makes it, so no call waits out
/// the server while it holds a lent folder.
pub(super) struct LetGo(());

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
    /// changes anything is held by the kernel until [`Mount::ruled`] ends it.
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
        let note = self.note(unique);
        let clock = self.owner.clock();
        let mut state = self.owner.state();
        let seen = state.ends();
        if let Some((upto, id, losses)) = note.crossing {
            // What it was to go after is lost.
            let saved = if gone(losses, state.owned.holder().losses) {
                Saved::Lost
            } else {
                state.owned.saved(upto)
            };
            return match saved {
                Saved::Yes => Ok(Ruling::Server),
                Saved::NotYet => Err(Step::Park { seen }),
                Saved::Lost => {
                    drop(state);
                    self.cross_done(unique, id);
                    Err(Step::fail(Errno::IO))
                }
            };
        }
        let named = named(&state);
        let asked = |kind| Call {
            names: named.names.clone(),
            links: named.links,
            opened: named.opened,
            kind,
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
            Answer::After { upto, id } => {
                let saved = state.owned.saved(upto);
                let losses = state.owned.holder().losses;
                drop(state);
                self.remember(unique, |note| note.crossing = Some((upto, id, losses)));
                match saved {
                    Saved::Yes => Ok(Ruling::Server),
                    _ => Err(Step::Park { seen }),
                }
            }
            Answer::Wait => Err(Step::Park { seen }),
            Answer::Local => Ok(Ruling::Owned),
        }
    }

    /// Put a call that no log entry finishes to the holder's kernel: whether
    /// it is answered here. One held as a request at the server is remembered,
    /// so that it is ended when the call is, and waits for the log it is to go
    /// after.
    pub(super) fn answered_here(
        &self,
        state: &mut State,
        unique: u64,
        call: Call,
    ) -> Result<bool, Step> {
        let seen = state.ends();
        match self.owner.call(state, call, None, self.owner.clock())? {
            Answer::Local => Ok(true),
            Answer::Server => Ok(false),
            Answer::Wait => Err(Step::Park { seen }),
            Answer::After { upto, id } => {
                let losses = state.owned.holder().losses;
                self.remember(unique, |note| note.crossing = Some((upto, id, losses)));
                match state.owned.saved(upto) {
                    Saved::Yes => Ok(false),
                    _ => Err(Step::Park { seen }),
                }
            }
        }
    }

    /// End the request at the server of the call `unique`, if it has one: a
    /// folder it names may then be given back. For a call that waits for the
    /// server with nothing of it running there.
    pub(super) fn let_go(&self, unique: u64) -> LetGo {
        if let Some((_, id, _)) = self.note(unique).crossing {
            self.cross_done(unique, id);
        }
        LetGo(())
    }

    pub(super) fn cross_done(&self, unique: u64, id: CrossId) {
        self.remember(unique, |note| note.crossing = None);
        if let Err(e) = self.owner.event(Event::Crossed { id }, self.owner.clock()) {
            crate::log(format_args!("a finished request could not be kept: {e}"));
        }
    }

    /// The call `unique` is over: free what it held.
    pub(super) fn ruled(&self, unique: u64) {
        let Some(note) = crate::sync::lock(&self.notes).remove(&unique) else {
            return;
        };
        if let Some((_, id, _)) = note.crossing
            && let Err(e) = self.owner.event(Event::Crossed { id }, self.owner.clock())
        {
            crate::log(format_args!("a finished request could not be kept: {e}"));
        }
        if let Some(folder) = note.wants {
            // Still not to be asked for: the request in the way wants it too.
            let _asked = self.ask_for(folder);
        }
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

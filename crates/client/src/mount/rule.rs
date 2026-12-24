//! Each call is put to the holder's kernel before it goes anywhere: it may go
//! to the server, must wait, or is refused.
use super::{Mount, Step};
use crate::owner::State;
use glidenfs_kernels::ownership::{
    CrossId, Node, NodeId, Position,
    holder::{Answer, Call, Event, Kind, Saved},
};
use rustix::io::Errno;

/// What is remembered of a call while it is made, by its `unique`.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Note {
    /// Where the log ended when it must be durable before going.
    pub(super) crossing: Option<(Position, CrossId)>,
    /// What an fsync waits for, and the holder's count of losses when it
    /// came.
    pub(super) fsync: Option<(Position, u64)>,
    /// How often it was refused for now.
    pub(super) tries: u32,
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

/// What a call about `name` of `folder` is about.
pub(super) fn named(state: &State, folder: NodeId, name: &[u8]) -> Vec<Node> {
    let mut key = chain(state, folder);
    let hash = blake3::hash(name);
    let low = hash
        .as_bytes()
        .first_chunk()
        .map_or(0, |b| u64::from_le_bytes(*b));
    key.push(NodeId(NAME | (low & (NAME - 1))));
    let mut names = vec![key];
    if let crate::tree::Find::Node(node) = state.tree.find(folder, name) {
        names.push(chain(state, node));
    }
    names
}

impl Mount {
    /// Ask whether the call `unique` about `names` may go to the server now.
    /// One that changes anything is held by the kernel until [`Mount::ruled`]
    /// ends it.
    pub(super) fn to_server(
        &self,
        unique: u64,
        names: impl FnOnce(&State) -> Vec<Node>,
        changes: bool,
    ) -> Result<(), Step> {
        let note = self.note(unique);
        let clock = self.owner.clock();
        let mut state = self.owner.state();
        let seen = state.ends();
        if let Some((upto, id)) = note.crossing {
            return match state.owned.saved(upto) {
                Saved::Yes => Ok(()),
                Saved::NotYet => Err(Step::Park { seen }),
                Saved::Lost => {
                    drop(state);
                    self.cross_done(unique, id);
                    Err(Step::fail(Errno::IO))
                }
            };
        }
        let ask = |names, outside| Call {
            names,
            links: 1,
            opened: None,
            kind: if outside { Kind::Outside } else { Kind::Read },
        };
        let first = ask(names(&state), changes);
        let answer = state
            .call(first, None, clock)
            .and_then(|answer| match answer {
                // Reads of a folder that is lent: until they are answered here,
                // the grant is given back, as for a change.
                Answer::Local => {
                    let all = ask(vec![chain(&state, crate::tree::ROOT)], true);
                    state.call(all, None, clock)
                }
                other => Ok(other),
            });
        let answer = match answer {
            Ok(answer) => answer,
            Err(e) => return Err(Step::io(&e)),
        };
        match answer {
            Answer::Server => Ok(()),
            Answer::After { upto, id } => {
                let saved = state.owned.saved(upto);
                self.owner.stir(&mut state);
                drop(state);
                self.remember(unique, |note| note.crossing = Some((upto, id)));
                match saved {
                    Saved::Yes => Ok(()),
                    _ => Err(Step::Park { seen }),
                }
            }
            Answer::Wait => Err(Step::Park { seen }),
            // A call from outside is never the holder's to answer.
            Answer::Local => Err(Step::fail(Errno::IO)),
        }
    }

    fn cross_done(&self, unique: u64, id: CrossId) {
        self.remember(unique, |note| note.crossing = None);
        if let Err(e) = self.owner.event(Event::Crossed { id }, self.owner.clock()) {
            crate::log(format_args!("a finished request could not be kept: {e}"));
        }
    }

    /// The call `unique` is over: free what it held.
    pub(super) fn ruled(&self, unique: u64) {
        let note = crate::sync::lock(&self.notes).remove(&unique);
        if let Some((_, id)) = note.and_then(|note| note.crossing)
            && let Err(e) = self.owner.event(Event::Crossed { id }, self.owner.clock())
        {
            crate::log(format_args!("a finished request could not be kept: {e}"));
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

//! A request an earlier worker changed something for and did not answer: the
//! ring holds its entry, so it is answered from that and not run again. One
//! with no entry changed nothing and runs.
use super::{Asked, Handled, Mount, Reply, attr::stat, held_node};
use crate::{
    cache,
    fuse::{Call, reply},
    nfs::OpenId,
    ring::Stamp,
};
use rustix::io::Errno;

impl Mount {
    /// The answer `asked` was not told, if an earlier worker logged its change.
    pub(super) fn replayed(&self, asked: &Asked<'_, '_>, call: &Call<'_>) -> Option<Handled> {
        if !asked.request.recovered() {
            return None;
        }
        let (stamp, lost) = {
            let state = self.owner.state();
            let holder = state.owned.holder();
            let ring = state.owned.ring();
            let stamp = ring.answered(holder.boot, self.mount, asked.unique)?;
            (stamp, holder.lost)
        };
        // A close has nothing to be told: its open goes, lost or not.
        if let Call::Release { handle, .. } = *call {
            return Some(match self.close_local(OpenId(handle)) {
                Ok(()) => Ok(Reply::Data(Vec::new())),
                Err(step) => Err(step),
            });
        }
        // Not yet told it was done, and now it never will be.
        Some(if lost {
            Ok(Reply::Fail(Errno::IO))
        } else {
            self.answer_of(call, stamp)
        })
    }

    /// The reply to `call`, whose change `stamp` logged. The result it holds is
    /// a WRITE's length and a CREATE's file handle.
    fn answer_of(&self, call: &Call<'_>, stamp: Stamp) -> Handled {
        let entry = || -> Result<[u8; 128], Errno> {
            let mut state = self.owner.state();
            let shown = held_node(&state, stamp.node)?;
            // Before the reply: the count may be too high, never too low.
            state.tree.looked_up(stamp.node).map_err(|_| Errno::IO)?;
            let valid = cache::valid(None);
            Ok(reply::entry(
                stamp.node.0,
                self.generation(&state, stamp.node),
                valid,
                &stat(stamp.node, &shown),
            ))
        };
        let answer = match *call {
            Call::Write { .. } => u32::try_from(stamp.result)
                .map(|written| reply::size(written).to_vec())
                .map_err(|_| Errno::IO),
            Call::Setattr { .. } => held_node(&self.owner.state(), stamp.node).map(|shown| {
                reply::attributes(cache::valid(None), &stat(stamp.node, &shown)).to_vec()
            }),
            Call::Mkdir { .. } | Call::Symlink { .. } | Call::Mknod { .. } | Call::Link { .. } => {
                entry().map(|entry| entry.to_vec())
            }
            Call::Create { .. } => entry().map(|entry| {
                let mut data = entry.to_vec();
                data.extend_from_slice(&reply::opened(stamp.result, cache::OPEN_FLAGS));
                data
            }),
            Call::Unlink { .. } | Call::Rmdir { .. } | Call::Rename { .. } => Ok(Vec::new()),
            // Nothing else logs a change.
            _ => Err(Errno::IO),
        };
        Ok(answer.map_or_else(Reply::Fail, Reply::Data))
    }
}

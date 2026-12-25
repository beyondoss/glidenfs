//! Who stands in the way of a request, and whether they must give way.

use crate::reply::Status;
use crate::session::{Busy, Next};
use crate::state::{Ctx, State};
use crate::types::{ClientId, Key, Types};
use glidenfs_kernels::courtesy::{self, Action};

/// The answer to "these hold what I want".
pub(crate) enum Claimants {
    /// Nobody does.
    Clear,
    /// One of them has its lease: the request is refused because of it.
    Refuse(u64),
    /// All have lapsed: this one's client is ended, then look again.
    End(ClientId),
}

impl<T: Types> State<T> {
    /// RFC 8881 §8.4.3: "locks associated with an expired lease do not prevent
    /// such a conflicting lock from being granted".
    pub(crate) fn claimants(&self, holders: impl IntoIterator<Item = u64>, now: u64) -> Claimants {
        let mut lapsed = Claimants::Clear;
        // Stops at the first live one, however many stand behind it.
        for id in holders {
            let Some((client, c)) = self
                .states
                .get(id)
                .and_then(|h| Some((h.client, self.clients.get(h.client)?)))
            else {
                return Claimants::Refuse(id);
            };
            if courtesy::step(c.standing, courtesy::Event::Conflict, now).action != Action::Discard
            {
                return Claimants::Refuse(id);
            }
            lapsed = Claimants::End(client);
        }
        lapsed
    }

    /// End a lapsed client that stands in the way: all its state, its
    /// sessions and its ID. Its record leaves the disk first, so it can never
    /// reclaim (§8.4.3 edge condition 1), and nothing is taken until then.
    pub(crate) fn end_first(&mut self, ctx: &mut Ctx<T>, key: Key, loser: ClientId) -> Next<T> {
        // A client that is coming back or going already: ask again later.
        let busy = self.clients.get(loser).and_then(|c| c.busy);
        if matches!(busy, Some(Busy::Confirming | Busy::Forgetting)) {
            return Next::fail(Status::Delay);
        }
        self.record_first_forget(ctx, key, loser)
    }
}

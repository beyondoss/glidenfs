//! Share reservations: OPEN's grant and upgrade, OPEN_DOWNGRADE and CLOSE
//! (§§9.7, 9.9, 18.2, 18.16, 18.18).

use super::{Grants, Held, Holding, Kind, Stored};
use crate::op::{Share, StateId};
use crate::reply::{Change, Res, Status};
use crate::reserve::{Claim, Resource};
use crate::session::Next;
use crate::state::{Ctx, State};
use crate::types::{ClientId, Key, Types};
use alloc::vec::Vec;
use glidenfs_kernels::{
    shares::{Modes, Scan},
    stateid::next,
};

impl<T: Types> State<T> {
    /// The open entry of an open-owner on a file.
    pub(crate) fn open_of(&self, client: ClientId, owner: &[u8], file: T::Object) -> Option<u64> {
        self.of_owner(file, Kind::Open, client, owner)
            .find(|(_, h)| matches!(h.held, Held::Open { .. }))
            .map(|(id, _)| id)
    }

    /// Whether `client` holds an open of `file` whose write descriptor `is`
    /// accepts.
    pub fn open_for_write(
        &self,
        client: ClientId,
        file: T::Object,
        is: impl Fn(&T::Fd) -> bool,
    ) -> bool {
        self.on_file(file, Kind::Open, Some(client)).any(|(_, h)| {
            matches!(&h.held, Held::Open { fds: [_, write], .. } if write.as_ref().is_some_and(&is))
        })
    }

    /// The opens of `file` that `want` cannot be granted beside (§9.7). `own`
    /// is the asking client, whose opens do not count.
    pub(crate) fn share_holders(
        &self,
        file: T::Object,
        want: Modes,
        own: Option<ClientId>,
    ) -> Vec<u64> {
        let Some(mut scan) = Scan::new(want) else {
            return Vec::new();
        };
        //= rfc8881.txt#section-9.7
        //# file_state used in the algorithm includes bits that reflect all
        //# current opens, including those for the open-owner making the new OPEN request.
        self.on_file(file, Kind::Open, None)
            .filter(|(_, h)| Some(h.client) != own)
            .filter_map(|(id, h)| match h.held {
                Held::Open { modes, .. } => (!scan.add(modes.into(), false)).then_some(id),
                _ => None,
            })
            .collect()
    }

    /// Whether any client has `file` open.
    pub fn is_open(&self, file: T::Object) -> bool {
        self.on_file(file, Kind::Open, None).next().is_some()
    }

    /// Install a finished OPEN. Room was charged when it reserved.
    pub(crate) fn opened(
        &mut self,
        ctx: &mut Ctx<T>,
        key: Key,
        (file, fd): (T::Object, T::Fd),
        owner: Vec<u8>,
        want: Share,
        dir: Change,
    ) -> Next<T> {
        let payer = self.payer(key);
        let (Some(req), Some(who)) = (self.requests.get_mut(key), payer) else {
            return Next::Wait;
        };
        let Some(client) = req.pinned else {
            return Next::fail(Status::Inval);
        };
        if let Some(bytes) = core::mem::take(&mut req.charged) {
            self.states.refund(&who, bytes);
        }
        let want = Modes {
            access: want.access,
            deny: want.deny,
        };
        let prior = self.open_of(client, &owner, file);
        let stateid = match prior {
            // §9.9: an upgrade keeps the "other" and increments the seqid.
            Some(id) => StateId {
                seq: self.states.get(id).map_or(1, |h| next(h.seq)),
                other: id,
            },
            None => self.fresh_stateid(),
        };
        let (mut modes, mut grants, mut fds) = match prior.and_then(|id| self.states.get(id)) {
            Some(Holding {
                held: Held::Open { modes, grants, fds },
                ..
            }) => (*modes, *grants, fds.clone()),
            _ => (
                Stored { access: 0, deny: 0 },
                Grants::default(),
                [None, None],
            ),
        };
        modes.access |= want.access;
        modes.deny |= want.deny;
        grants.add(want);
        let mut kept = false;
        for (slot, bit) in fds.iter_mut().zip([1, 2]) {
            if slot.is_none() && want.access & bit != 0 {
                *slot = Some(fd.clone());
                kept = true;
            }
        }
        if !kept {
            ctx.out.retired.push(fd);
        }
        let holding = Holding {
            client,
            file,
            seq: stateid.seq,
            owner,
            held: Held::Open { modes, grants, fds },
        };
        let held = holding.held.clone();
        if self.states.insert(stateid.other, &who, holding).is_err() {
            return Next::fail(Status::ServerFault);
        }
        // An upgrade replaces the entry it had.
        if prior.is_none() {
            self.count(&held);
        }
        Next::Done(Res::Opened { file, stateid, dir })
    }

    /// §18.2.3: CLOSE releases the open and every lock under it. It waits for
    /// I/O running on the file, so no descriptor is closed in use.
    pub(crate) fn close(&mut self, ctx: &mut Ctx<T>, key: Key, id: StateId) -> Next<T> {
        let Some(file) = self.current(key) else {
            return Next::fail(Status::NoFileHandle);
        };
        let open = match self.resolve_open(key, id, file) {
            Ok(open) => open,
            Err(status) => return Next::fail(status),
        };
        if !self.acquire(ctx, key, &[Claim::exclusive(Resource::Object(file))]) {
            return Next::Wait;
        }
        let Some(client) = self.states.get(open).map(|h| h.client) else {
            return Next::fail(Status::BadStateid);
        };
        let under: Vec<u64> = self
            .on_file(file, Kind::Lock, Some(client))
            .filter(|(_, h)| matches!(h.held, Held::Lock { open: o } if o == open))
            .map(|(id, _)| id)
            .collect();
        for id in under.into_iter().chain([open]) {
            self.discard(id, &mut ctx.out);
        }
        Next::Done(Res::Stateid(StateId::INVALID))
    }

    /// §18.18.3: replace the modes with a union of some already granted.
    pub(crate) fn downgrade(&mut self, key: Key, id: StateId, to: Share) -> Next<T> {
        let Some(file) = self.current(key) else {
            return Next::fail(Status::NoFileHandle);
        };
        let open = match self.resolve_open(key, id, file) {
            Ok(open) => open,
            Err(status) => return Next::fail(status),
        };
        if !(1..=3).contains(&to.access) || to.deny > 3 {
            return Next::fail(Status::Inval);
        }
        let Some(holding) = self.states.get_mut(open) else {
            return Next::fail(Status::BadStateid);
        };
        let Held::Open { modes, grants, .. } = &mut holding.held else {
            return Next::fail(Status::BadStateid);
        };
        let Some(remaining) = grants.downgrade(Modes {
            access: to.access,
            deny: to.deny,
        }) else {
            return Next::fail(Status::Inval);
        };
        *grants = remaining;
        *modes = Stored {
            access: to.access,
            deny: to.deny,
        };
        holding.seq = next(holding.seq);
        let stateid = StateId {
            seq: holding.seq,
            other: open,
        };
        Next::Done(Res::Stateid(stateid))
    }
}

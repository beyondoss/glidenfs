//! FREE_STATEID and TEST_STATEID (§§18.38, 18.48).

use super::{Held, Kind};
use crate::op::StateId;
use crate::reply::{Res, Status};
use crate::session::Next;
use crate::state::{Ctx, State};
use crate::types::{Key, Types};
use alloc::vec::Vec;
use glidenfs_kernels::stateid::{Seqid, check};

impl<T: Types> State<T> {
    /// §18.38.3: a stateid with no locks is freed, revoked ones included;
    /// that acknowledges the loss.
    pub(crate) fn free_stateid(&mut self, ctx: &mut Ctx<T>, key: Key, id: StateId) -> Next<T> {
        let Some(client) = self.client_of(key) else {
            return Next::fail(Status::Inval);
        };
        let Some(holding) = self.states.get(id.other).filter(|h| h.client == client) else {
            return Next::fail(Status::BadStateid);
        };
        let status = match holding.held {
            Held::Revoked { .. } => Status::Ok,
            _ => match check(id.seq, holding.seq) {
                Seqid::Old => Status::OldStateid,
                Seqid::Bad => Status::BadStateid,
                Seqid::Current => match holding.held {
                    Held::Lock { .. } if self.ranges_of(id.other).next().is_none() => Status::Ok,
                    _ => Status::LocksHeld,
                },
            },
        };
        if status != Status::Ok {
            return Next::fail(status);
        }
        // A revoked open goes with the lock states revoked under it: they
        // are valid only while it is (§8.2.4).
        let mut freed = Vec::new();
        if matches!(holding.held, Held::Revoked { under: None }) {
            let locks = self.on_file(holding.file, Kind::Lock, Some(holding.client));
            freed.extend(locks.filter_map(|(other, h)| {
                matches!(h.held, Held::Revoked { under: Some(open) } if open == id.other)
                    .then_some(other)
            }));
        }
        freed.push(id.other);
        for id in freed {
            self.discard(id, &mut ctx.out);
        }
        Next::Done(Res::Ok)
    }

    pub(crate) fn test_stateids(&self, key: Key, ids: &[StateId]) -> Next<T> {
        let Some(client) = self.client_of(key) else {
            return Next::fail(Status::Inval);
        };
        Next::Done(Res::Tested(
            ids.iter().map(|id| self.test(client, *id)).collect(),
        ))
    }
}

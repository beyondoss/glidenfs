//! An owner id given up after a loss. Its link goes on only until the server
//! has back every grant it gave this id: nothing else ever would, the NFS client
//! that carries the id living on, and everyone who wants those folders would
//! wait for good. The holder is already the next owner's, so nothing heard here
//! is for it.
use super::{Answer, Asked, Talk, answer, coded, wire};
use crate::link::Ended;
use glidenfs_kernels::ownership::{GrantId, Millis};
use glidenfs_wire::{
    codec::Xdr as _,
    owner::{Granted, Released},
    status::STALE,
    xdr::Input,
};
use std::{collections::BTreeSet, io};

/// The grants the server says this owner has, and whether the id is given up.
#[derive(Default)]
pub(super) struct Given {
    pub(super) grants: BTreeSet<GrantId>,
    pub(super) up: bool,
}

impl Talk {
    /// Give up the owner id: end once the server has every grant back.
    pub(in crate::link) fn renew(&mut self) {
        // A copy's link has ended already, and the grants are the original's.
        if self.ended.is_none() {
            self.given.up = true;
            self.releasing.extend(self.given.grants.iter().copied());
            // A failed owner's last grant is not released by itself: its
            // HELLO drops them all.
            (self.greeted, self.hello_said) = (false, false);
        }
    }

    pub(in crate::link) fn ended(&self) -> Option<Ended> {
        let left = self.given.up && self.releasing.is_empty();
        self.ended.or(left.then_some(Ended::NewOwner))
    }

    /// A reply that comes to an id given up.
    pub(super) fn left(&mut self, asked: Asked, results: &[u8], now: Millis) -> io::Result<()> {
        match asked {
            Asked::Hello(_) => self.greeted = true,
            Asked::Release { number } => {
                self.released_out.remove(&number);
                match answer::<Released>(results)? {
                    // A failed owner keeps nothing, and a stale grant is gone.
                    Answer::Done(_) | Answer::Failed { .. } | Answer::Refused(STALE) => {
                        self.releasing.remove(&number);
                    }
                    Answer::Refused(status) => self.refused("RELEASE", status, now),
                }
            }
            // Given while the id was being given up.
            Asked::Grant { .. } => {
                if let Answer::Done(Some(granted)) = answer::<Option<Granted>>(results)? {
                    self.releasing.insert(GrantId(granted.grant.0));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// A recall of an id given up: what it names goes back.
    pub(super) fn left_recalled(&mut self, args: &[u8]) -> io::Result<()> {
        let mut x = Input(args);
        let recall = coded(wire::Recall::decode(&mut x))?;
        self.releasing.insert(GrantId(recall.grant.0));
        Ok(())
    }
}

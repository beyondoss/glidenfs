//! Giving grants back without being asked: at an unmount, and for an owner id
//! given up.
//!
//! An unmount takes the way a recall takes, for every grant: what is unsent
//! goes up and is SYNCed, and only then is the grant released. Nothing more is
//! borrowed.
//!
//! An owner id given up after a loss. Its link goes on only until the server
//! has back every grant it gave this id: nothing else ever would, the NFS client
//! that carries the id living on, and everyone who wants those folders would
//! wait for good. The holder is already the next owner's, so nothing heard here
//! is for it.
use super::{Answer, Asked, Greeting, Purpose, Talk, answer, coded, stale_release, wire};
use crate::{
    link::{Ended, Host},
    owner::Owner,
};
use glidenfs_kernels::ownership::{GrantId, Millis, holder::Event};
use glidenfs_wire::{
    codec::Xdr as _,
    owner::{Granted, Hello, Released},
    status::{ACCESS, BAD_SESSION, DEAD_SESSION, STALE},
    xdr::Input,
};
use std::io;

impl Talk {
    /// The mount is gone.
    pub(in crate::link) fn leave(&mut self) {
        if self.purpose == Purpose::Serving {
            self.purpose = Purpose::Leaving;
        }
    }

    /// Nothing is held, unsent, or still on its way to or from the server.
    pub(in crate::link) fn gone(&self, owner: &Owner) -> bool {
        // Only the answer to HELLO says what the server holds: an earlier
        // boot's grants are not known here before it. A link that has ended
        // hears nothing more.
        (self.on.greeting.greeted()
            || matches!(self.on.greeting, Greeting::Dropped)
            || self.ended.is_some())
            && self.releasing.is_empty()
            // Also what an earlier boot was lent and the server still counts.
            && self.given.is_empty()
            && !self
                .asked
                .values()
                .any(|call| matches!(call.asked, Asked::Grant { .. }))
            && owner.holder(|h| h.grants.is_empty() && h.entries.is_empty())
    }

    /// While leaving, every grant held is one asked back, also one whose
    /// answer only came now.
    pub(super) fn hand_back(&mut self, owner: &Owner, host: &dyn Host) -> io::Result<()> {
        self.wanted.clear();
        let kept: Vec<GrantId> = owner.holder(|h| {
            let kept = h.grants.iter().filter(|g| g.recalled.is_none());
            kept.map(|g| g.number).collect()
        });
        // A grant of an earlier boot is held by the server and not here: the
        // kernel gives it back once nothing of it is unsent.
        let earlier: Vec<GrantId> = owner.holder(|h| {
            let here = |n: &GrantId| h.grants.iter().any(|g| g.number == *n);
            // Asked about only once it can go: each asking wakes the sender.
            let unsent = |n: &GrantId| h.entries.iter().any(|e| e.number == *n || e.linked);
            let elsewhere = self.given.iter();
            elsewhere
                .filter(|n| !here(n) && !unsent(n))
                .filter(|n| !self.releasing.contains(n))
                .copied()
                .collect()
        });
        for number in kept.into_iter().chain(earlier) {
            self.event(owner, host, Event::Recalled { number })?;
        }
        Ok(())
    }

    /// Give up the owner id: end once the server has every grant back.
    pub(in crate::link) fn renew(&mut self) {
        // A copy's link has ended already, and the grants are the original's.
        if self.ended.is_none() {
            self.purpose = Purpose::GivenUp;
            self.releasing.extend(self.given.iter().copied());
            // A failed owner's last grant is not released by itself: its
            // HELLO drops them all.
            self.on.greeting.again();
        }
    }

    pub(in crate::link) fn ended(&self) -> Option<Ended> {
        // Heard from the server first: a successor of the worker that borrowed
        // learns the grants from the answer to its HELLO, as does one whose
        // GRANT was answered to nobody.
        let left = self.purpose == Purpose::GivenUp
            && self.on.greeting.greeted()
            && self.releasing.is_empty();
        self.ended.or(left.then_some(Ended::NewOwner))
    }

    /// A reply that comes to an id given up.
    pub(super) fn left(
        &mut self,
        host: &dyn Host,
        asked: Asked,
        results: &[u8],
        now: Millis,
    ) -> io::Result<()> {
        match asked {
            Asked::Hello(session) => match answer::<Hello>(results)? {
                Answer::Done(Hello::Welcome { held, .. }) => {
                    self.on.greeting.greet(None);
                    self.releasing.extend(held.iter().map(|g| GrantId(g.0)));
                }
                // It has no log of this id, drops a failed one's grants with
                // this HELLO, or the id is another's: nothing of it is left.
                Answer::Done(Hello::Unknown) | Answer::Failed { .. } | Answer::Refused(ACCESS) => {
                    self.on.greeting.greet(None);
                    self.releasing.clear();
                }
                Answer::Done(Hello::Version(version)) => {
                    self.ended = Some(Ended::Version(version));
                }
                Answer::Refused(status) => {
                    if status == BAD_SESSION || status == DEAD_SESSION {
                        host.session_gone(session);
                    }
                    self.on.greeting.refused();
                    self.refused("HELLO", status, now);
                }
            },
            Asked::Release { number } => {
                self.on.released_out.remove(&number);
                match answer::<Released>(results)? {
                    // A failed owner keeps nothing, and a stale grant is gone.
                    answered @ (Answer::Done(_)
                    | Answer::Failed { .. }
                    | Answer::Refused(STALE)) => {
                        if matches!(answered, Answer::Refused(_)) {
                            stale_release(number);
                        }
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

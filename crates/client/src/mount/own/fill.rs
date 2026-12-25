//! What a grant makes true has first to be learnt: every name of a lent folder
//! and the attributes of what is in it, from the server, which by then has
//! everything this holder logged before it asked.
use super::{Asked, Mount, Step, held, route::Subject};
use crate::{
    mount::rule,
    nfs,
    owner::State,
    sync::lock,
    tree::{Find, Mark, Refreshed},
};
use glidenfs_kernels::ownership::{
    GrantId, NodeId,
    holder::{Event, Saved, changing, gone, log_end, may_ask},
};
use glidenfs_wire::{attr::FileType, status::ACCESS};
use rustix::io::Errno;
use std::time::{Duration, Instant};

/// A folder is asked for at most once in this long.
const ASKED: Duration = Duration::from_secs(5);

impl Mount {
    /// What to keep before the server is asked about anything it has attributes
    /// or names of.
    pub(in crate::mount) fn mark(&self) -> Mark {
        let state = self.owner.state();
        state.tree.mark(state.owned.holder().base)
    }

    /// The grant `node` is held under now.
    pub(super) fn holding(&self, node: NodeId) -> Option<GrantId> {
        self.holding_in(&self.owner.state(), node)
    }

    pub(in crate::mount) fn holding_in(&self, state: &State, node: NodeId) -> Option<GrantId> {
        let named = self.object_named(state, node);
        match named.names.first() {
            Some(chain) => super::route::grant_over(state, chain),
            None => named.opened,
        }
    }

    /// Wait until the server has what was logged before this call first asked,
    /// so that what it says next is not behind this holder.
    pub(super) fn settle(&self, unique: u64) -> Result<(), Step> {
        let noted = self.note(unique).settle;
        let (upto, losses, saved, seen) = {
            let state = self.owner.state();
            let holder = state.owned.holder();
            let (upto, losses) = noted.unwrap_or_else(|| (log_end(holder), holder.losses));
            let saved = if gone(losses, holder.losses) {
                Saved::Lost
            } else {
                state.owned.saved(upto)
            };
            (upto, losses, saved, state.ends())
        };
        match saved {
            Saved::Yes => Ok(()),
            Saved::Lost => Err(Step::fail(Errno::IO)),
            Saved::NotYet => {
                if noted.is_none() {
                    self.remember(unique, |note| note.settle = Some((upto, losses)));
                    self.owner
                        .event(Event::Wanted { upto }, self.owner.clock())?;
                }
                Err(Step::Park { seen })
            }
        }
    }

    /// Learn every name of `folder`, held under `grant`. False: the server has
    /// to answer, because this caller may not list it, or a request of ours is
    /// still at the server under it and a listing read now might lack what it
    /// does.
    pub(super) fn fill(
        &self,
        asked: &Asked<'_, '_>,
        folder: NodeId,
        grant: GrantId,
    ) -> Result<bool, Step> {
        if self.owner.state().tree.is_filled(folder, grant) {
            return Ok(true);
        }
        self.settle(asked.unique)?;
        let _one = lock(&self.filling);
        if self.owner.state().tree.is_filled(folder, grant) {
            return Ok(true);
        }
        // The wait above was for what the log held when this call first asked,
        // which a worker before this one may have noted: a create made after
        // that and never answered would be listed here as a second object.
        if self.owner.state().tree.has_unanswered(folder) {
            return Err(self.ask_again(asked.unique));
        }
        if self.changing(folder) {
            return Ok(false);
        }
        let handle = held(&self.owner.state(), folder)?;
        let mark = self.mark();
        let found = match self.everything(asked.caller.cred(), &handle.0) {
            Ok(found) => found,
            Err(nfs::Error::Status { status, .. }) if status == ACCESS => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let mut state = self.owner.state();
        // A name was made, moved or taken here since: the listing may not say so.
        if state.tree.changed_since(folder, mark) {
            drop(state);
            return Err(self.ask_again(asked.unique));
        }
        state.tree.refill(folder)?;
        for (name, object) in found {
            let handle = crate::mount::handle(&object.handle)?;
            let node = state.tree.learn(folder, &name, handle, object.attr)?;
            // One that is not laid keeps what it has, and whether that is
            // up to date is said already or asked when it is next looked at.
            let refreshed = state.tree.refresh(node, object.attr, mark, Some(grant))?;
            if matches!(refreshed, Refreshed::Laid(_)) {
                state.tree.fresh(node, grant)?;
            }
        }
        state.tree.filled(folder, grant)?;
        Ok(true)
    }

    /// Every name of `folder` at the server, with its object.
    fn everything(
        &self,
        cred: &nfs::Cred,
        folder: &[u8],
    ) -> nfs::Result<Vec<(Vec<u8>, nfs::Node)>> {
        let mut all = Vec::new();
        let (mut cookie, mut verifier) = (0, [0; 8]);
        loop {
            let page = self.client.readdir(cred, folder, cookie, verifier)?;
            verifier = page.verifier;
            let last = page.entries.last().map(|entry| entry.cookie);
            for entry in page.entries {
                let object = self.client.lookup(cred, folder, &entry.name)?;
                all.push((entry.name, object));
            }
            match last {
                Some(last) if !page.end => cookie = last,
                _ => return Ok(all),
            }
        }
    }

    fn changing(&self, node: NodeId) -> bool {
        let state = self.owner.state();
        changing(state.owned.holder(), &rule::chain(&state, node))
    }

    /// The attributes of `node`, held under `grant`, are the server's and ours.
    pub(super) fn freshen(
        &self,
        asked: &Asked<'_, '_>,
        node: NodeId,
        grant: GrantId,
    ) -> Result<(), Step> {
        {
            let mut state = self.owner.state();
            if state.tree.is_fresh(node, grant) {
                return Ok(());
            }
            // Made here and not yet named by the server: nobody else has it.
            if state.tree.handle(node).is_none() && state.tree.attr(node).is_some() {
                state.tree.fresh(node, grant)?;
                return Ok(());
            }
        }
        self.settle(asked.unique)?;
        let changing = self.changing(node);
        let handle = held(&self.owner.state(), node)?;
        let mark = self.mark();
        let attr = self.client.getattr(asked.caller.cred(), &handle.0)?;
        let mut state = self.owner.state();
        match state.tree.refresh(node, attr, mark, Some(grant))? {
            // Ask again next time: the request may not have run yet.
            Refreshed::Laid(_) if changing => {}
            Refreshed::Laid(_) => state.tree.fresh(node, grant)?,
            // Another call has made it so meanwhile.
            Refreshed::Kept(_) if state.tree.is_fresh(node, grant) => {}
            Refreshed::Kept(_) => {
                drop(state);
                return Err(self.ask_again(asked.unique));
            }
        }
        Ok(())
    }

    /// An answer was overtaken by a change made here: the call is run again,
    /// once the server has what the log holds now, that change with it.
    pub(in crate::mount) fn ask_again(&self, unique: u64) -> Step {
        self.remember(unique, |note| note.settle = None);
        self.settle(unique).err().unwrap_or(Step::Again)
    }

    /// Ask for the folder a call that went to the server was about: now, or
    /// once the call `unique` is over if a request of ours is under it.
    pub(super) fn want(&self, unique: u64, subject: &Subject<'_>) {
        let folder = {
            let state = self.owner.state();
            match *subject {
                Subject::Name(folder, _) => Some(folder),
                Subject::Renamed { from, .. } => Some(from.0),
                Subject::Linked { at, .. } => Some(at.0),
                Subject::Object(node) => match state.tree.attr(node) {
                    Some(attr) if attr.kind == FileType::Directory => Some(node),
                    _ => state.tree.parent(node),
                },
            }
        };
        if let Some(folder) = folder
            && !self.ask_for(folder)
        {
            self.remember(unique, |note| note.wants = Some(folder));
        }
    }

    /// Ask for `folder` if the kernel says it may be and it was not asked for
    /// just now with nothing given back since. False: it may not be.
    pub(in crate::mount) fn ask_for(&self, folder: NodeId) -> bool {
        let Some(link) = lock(&self.link).clone() else {
            return true;
        };
        let (handle, given) = {
            let state = self.owner.state();
            let holder = state.owned.holder();
            if !may_ask(holder, &rule::chain(&state, folder)) {
                return false;
            }
            (state.named(folder), holder.given.total())
        };
        let Some(handle) = handle else { return true };
        let mut last = lock(&self.asked);
        let now = Instant::now();
        if last
            .get(&folder)
            .is_some_and(|(at, before)| now - *at < ASKED && *before == given)
        {
            return true;
        }
        last.retain(|_, (at, _)| now - *at < ASKED);
        last.insert(folder, (now, given));
        drop(last);
        // Nothing is borrowed that the log could not take a change of.
        if self.owner.room() {
            link.ask(handle);
        }
        true
    }

    /// What `name` of a filled folder is.
    pub(super) fn named_in(&self, folder: NodeId, name: &[u8]) -> Option<NodeId> {
        match self.owner.state().tree.find(folder, name) {
            Find::Node(node) => Some(node),
            Find::Absent | Find::Unknown => None,
        }
    }
}

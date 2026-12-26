//! What a grant makes true has first to be learnt: every name of a lent folder
//! and the attributes of what is in it, from the server, which by then has
//! everything this holder logged before it asked.
use super::{Asked, Mount, Step, held, names::certain, route::Subject};
use crate::{
    mount::{Served, rule},
    nfs,
    owner::State,
    sync::lock,
    tree::{Find, Mark, Refreshed},
};
use glidenfs_kernels::ownership::{
    GrantId, Node, NodeId,
    holder::{Event, Saved, changing, may_ask},
    is_covered,
};
use glidenfs_wire::{attr::FileType, status::ACCESS};
use rustix::io::Errno;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// A folder is asked for at most once in this long.
const ASKED: Duration = Duration::from_secs(5);

/// What [`Mount::ask_for`] remembers.
#[derive(Default)]
pub(in crate::mount) struct Asks {
    /// When each folder was last asked for, and how many grants had been given
    /// back then.
    folders: HashMap<NodeId, (Instant, u64)>,
    /// The grants given back for a call of our own that were seen here, and
    /// when the latest of them was.
    own: (u64, Option<Instant>),
}

impl Asks {
    /// Whether `folder` is to be asked for now, `given` grants having been
    /// given back, `own` of them for calls of our own. It is noted if so.
    ///
    /// After a grant given back for our own call nothing is asked for: the
    /// next such call would give it back again, and a program that keeps
    /// making them would be lent and take back without end.
    fn due(&mut self, folder: NodeId, given: u64, own: u64, now: Instant) -> bool {
        if own != self.own.0 {
            self.own = (own, Some(now));
        }
        let recent = |at: Instant| now - at < ASKED;
        if self.own.1.is_some_and(recent) {
            return false;
        }
        let before = self.folders.get(&folder);
        if before.is_some_and(|&(at, before)| recent(at) && before == given) {
            return false;
        }
        self.folders.retain(|_, (at, _)| recent(*at));
        self.folders.insert(folder, (now, given));
        true
    }
}

/// Whether the folder of chain `folder` is not to be asked for: below it is a
/// file, by the names `names` says it has now, that is open at the server by an
/// open which had a grant given back. Lent, it would be given back at that
/// open's next call, and every other call in it would wait each time. This
/// only ever has less lent, so it is not the kernel's to prove.
fn left_plain(
    folder: &[NodeId],
    opens: &HashMap<u64, Served>,
    names: impl Fn(NodeId) -> Vec<Node>,
) -> bool {
    let below = |file: &Node| file.len() > folder.len() && file.starts_with(folder);
    let mut forced = opens.values().filter(|open| open.gave_back);
    forced.any(|open| names(open.node).iter().any(below))
}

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

    /// The grant over `node`, going back or not.
    pub(super) fn going(&self, node: NodeId) -> Option<GrantId> {
        let state = self.owner.state();
        let chain = self.object_named(&state, node).names.into_iter().next()?;
        let grants = &state.owned.holder().grants;
        let covering = grants.iter().find(|g| is_covered(&g.node, &chain));
        covering.map(|g| g.number)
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
            // Asked since the loss: what it took never goes, and the server's
            // word is what there is.
            if noted.is_none() && state.owned.holder().lost {
                return Ok(());
            }
            let (upto, losses, saved) = state.saving(noted);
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
        let one = self.one_filler(folder);
        let _one = lock(&one);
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
            let node = state
                .tree
                .learn_listed(folder, &name, handle, object.attr)?;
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

    /// The lock of those who learn `folder`'s names: one at a time.
    fn one_filler(&self, folder: NodeId) -> Arc<Mutex<()>> {
        let mut filling = lock(&self.filling);
        filling.retain(|_, held| Arc::strong_count(held) > 1);
        Arc::clone(filling.entry(folder).or_default())
    }

    /// Every name of `folder` at the server, with its object.
    pub(super) fn everything(
        &self,
        cred: &nfs::Cred,
        folder: &[u8],
    ) -> nfs::Result<Vec<(Vec<u8>, nfs::Node)>> {
        let mut all = Vec::new();
        let (mut cookie, mut verifier) = (0, [0; 8]);
        loop {
            let page = self.client.readdir_found(cred, folder, cookie, verifier)?;
            verifier = page.verifier;
            let last = page.entries.last().map(|entry| entry.cookie);
            for entry in page.entries {
                // Only an entry the server could not describe is asked for.
                let object = match entry.object {
                    Some(object) => object,
                    None => self.client.lookup(cred, folder, &entry.name)?,
                };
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

    /// Ask for `folder` if the kernel says it may be, no open leaves it plain,
    /// and [`Asks`] says it is due. False: it may not be.
    pub(in crate::mount) fn ask_for(&self, folder: NodeId) -> bool {
        let Some(link) = lock(&self.link).clone() else {
            return true;
        };
        // Without the platform's counter a restore would go unnoticed.
        if self.platform.get().is_some_and(|(_, borrows, _)| !borrows) {
            return true;
        }
        let (handle, given, own) = {
            let state = self.owner.state();
            let holder = state.owned.holder();
            let chain = rule::chain(&state, folder);
            let names = |file| state.tree.named_chains(file);
            if !may_ask(holder, &chain)
                || left_plain(&chain, &crate::sync::lock(&self.opens), names)
            {
                return false;
            }
            let given = holder.given;
            (state.named(folder), given.total(), given.own_call)
        };
        let Some(handle) = handle else { return true };
        // Nothing is borrowed that the log could not take a change of.
        if lock(&self.asked).due(folder, given, own, Instant::now()) && self.owner.room() {
            link.ask(handle);
        }
        true
    }

    /// What `name` of `folder` is by what is known here.
    pub(super) fn named_in(&self, folder: NodeId, name: &[u8]) -> Find {
        self.owner.state().tree.find(folder, name)
    }

    /// What `name` of a folder [`Mount::filled`] said yes to names; `None`: it
    /// has no such name. A full node table, or a grant that ended, may have
    /// dropped a name of it since: the call is then made again. That one finds
    /// the folder not listed (the eviction cleared `complete`) and lists it.
    pub(super) fn known_in(
        &self,
        unique: u64,
        folder: NodeId,
        name: &[u8],
    ) -> Result<Option<NodeId>, Step> {
        match certain(self.named_in(folder, name)) {
            Some(node) => Ok(node),
            None => Err(self.ask_again(unique)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: NodeId = NodeId(1);
    const FOLDER: NodeId = NodeId(2);
    const SIBLING: NodeId = NodeId(3);
    const FILE: NodeId = NodeId(4);

    #[test]
    fn nothing_is_asked_for_just_after_a_give_back_for_our_own_call() {
        let (mut asks, start) = (Asks::default(), Instant::now());
        assert!(asks.due(FOLDER, 0, 0, start));
        // Given back for the server: asked for again at once.
        assert!(asks.due(FOLDER, 1, 0, start));
        assert!(!asks.due(FOLDER, 2, 1, start));
        assert!(!asks.due(SIBLING, 2, 1, start));
        assert!(asks.due(FOLDER, 2, 1, start + ASKED));
    }

    fn open(gave_back: bool) -> HashMap<u64, Served> {
        let served = Served {
            node: FILE,
            gave_back,
        };
        HashMap::from([(7, served)])
    }

    fn under(folder: NodeId) -> impl Fn(NodeId) -> Vec<Node> {
        move |file| vec![vec![ROOT, folder, file]]
    }

    #[test]
    fn a_folder_and_those_above_are_left_plain_while_the_open_lives() {
        let mut opens = open(true);
        assert!(left_plain(&[ROOT, FOLDER], &opens, under(FOLDER)));
        assert!(left_plain(&[ROOT], &opens, under(FOLDER)));
        opens.remove(&7);
        assert!(!left_plain(&[ROOT, FOLDER], &opens, under(FOLDER)));
        assert!(!left_plain(&[ROOT], &opens, under(FOLDER)));
    }

    #[test]
    fn a_sibling_of_the_folder_may_be_asked_for() {
        assert!(!left_plain(&[ROOT, SIBLING], &open(true), under(FOLDER)));
    }

    #[test]
    fn an_open_that_made_nothing_be_given_back_leaves_nothing_plain() {
        assert!(!left_plain(&[ROOT, FOLDER], &open(false), under(FOLDER)));
    }

    #[test]
    fn a_file_renamed_out_frees_the_folder_and_takes_the_new_one() {
        let opens = open(true);
        assert!(!left_plain(&[ROOT, FOLDER], &opens, under(SIBLING)));
        assert!(left_plain(&[ROOT, SIBLING], &opens, under(SIBLING)));
    }

    #[test]
    fn any_name_of_the_file_counts() {
        let both = |file| vec![vec![ROOT, FOLDER, file], vec![ROOT, SIBLING, file]];
        assert!(left_plain(&[ROOT, FOLDER], &open(true), both));
        assert!(left_plain(&[ROOT, SIBLING], &open(true), both));
    }
}

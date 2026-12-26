//! What a repeat after a restart finds on disk: where the ids of a log are
//! now, and whether a name change that may have run did.
//!
//! An object the log made is told from any other by the attribute CREATE gives
//! it before it has a name (`MADE`: the owner and its id). A symbolic link, a
//! pipe or a socket takes no user attribute; its kind, and a link's text, are
//! compared instead. One of those that somebody else made and that is equal in
//! both is taken as ours: nothing can tell them apart.
use super::entry::{Lent, Placed, kept_name};
use super::*;
use crate::owner::{
    Ownership,
    applied::{Made, Recovery},
    replay::{Kind, NameChange, Obj, Place, find, history},
};
use crate::status::{EXIST, IO, NOENT, STALE};
use glidenfs_kernels::ownership::{
    GrantId, Node, OwnerId, Position, is_covered,
    redo::{self, Did, Looked, Replay, Shows, batch_end},
};
use glidenfs_wire::owner as wire;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The grants each folder looked at is under, so that a folder's chain is
/// climbed once in one recovery.
type Under = HashMap<ObjectId, Vec<GrantId>>;

/// The attribute of an object a log made: its owner and its id.
pub(super) const MADE: &str = "user.glidenfs.made";

pub(super) fn made_value(owner: u128, id: u64) -> [u8; 24] {
    let mut value = [0; 24];
    value[..16].copy_from_slice(&owner.to_be_bytes());
    value[16..].copy_from_slice(&id.to_be_bytes());
    value
}

/// Who a repeat is for and where it may look.
pub(crate) struct Recovering<'a> {
    pub core: &'a Core,
    pub owners: &'a Ownership,
    pub owner: u128,
    /// The folders the owner is lent. Nothing outside them is looked at.
    pub lent: &'a [(GrantId, Node)],
}

/// The handles of what the log's CREATEs made, where they can be found.
pub(crate) type Handles = Vec<(wire::Made, ObjectId)>;

impl Volume {
    /// Look up what the entries say the log made, remember where the files
    /// they name are, and say where the repeat stands against `mark`.
    pub(crate) fn recover(
        &self,
        at: &Recovering<'_>,
        entries: &BTreeMap<u64, NameChange>,
        made: &mut Made,
        mark: Position,
    ) -> Result<(Recovery, Handles)> {
        let creates: Vec<(u64, u64, &Kind)> = entries
            .iter()
            .filter_map(|(seq, change)| match change {
                NameChange::Create { id, kind, .. } => Some((*seq, *id, kind)),
                _ => None,
            })
            .collect();
        let mut resolved: HashMap<u64, ObjectId> = creates
            .iter()
            .filter_map(|(_, id, _)| Some((*id, made.get(*id)?)))
            .collect();
        let kinds: HashMap<u64, &Kind> = creates.iter().map(|(_, id, kind)| (*id, *kind)).collect();
        let mut under = Under::new();
        // Before the history: a folder the log names both by id and by handle
        // is one folder from the start, so the places do not change as it is
        // found.
        self.held_made(at, entries, &kinds, &mut resolved)?;
        {
            let places = history(entries, &resolved).places;
            find(&places, &mut resolved, |id, place, resolved| {
                match kinds.get(&id) {
                    Some(kind) => self.ours_at(at, place, id, kind, resolved, &mut under),
                    None => Ok(None),
                }
            })?;
        }
        // Once more with all that was found: what a later name took away.
        let history = history(entries, &resolved);
        self.remember_named(at, entries, &resolved, &mut under)?;
        let mut handles = Vec::new();
        for (seq, id, _) in &creates {
            if let Some(object) = resolved.get(id) {
                made.created(*id, *seq, *object);
                handles.push((wire::Made(*id), *object));
            }
        }
        // The batch after the mark: what may have run without being marked.
        let after: Vec<(u64, &NameChange)> = entries
            .range(mark.0.saturating_add(1)..)
            .map(|(seq, change)| (*seq, change))
            .collect();
        let touches = after
            .iter()
            .map(|(_, change)| change.touch(|id| resolved.get(&id).copied()))
            .collect();
        let end = batch_end(&touches, 0)
            .checked_sub(1)
            .and_then(|last| after.get(last))
            .map_or(mark, |(seq, _)| Position(*seq));
        let recovery = Recovery {
            from: Replay::From { mark, end },
            expects: history.expects,
            gone: history.gone,
            kinds: creates
                .iter()
                .map(|(_, id, kind)| (*id, (*kind).clone()))
                .collect(),
        };
        Ok((recovery, handles))
    }

    /// What the log made and names by a handle too: the handle is where it is.
    fn held_made(
        &self,
        at: &Recovering<'_>,
        entries: &BTreeMap<u64, NameChange>,
        kinds: &HashMap<u64, &Kind>,
        resolved: &mut HashMap<u64, ObjectId>,
    ) -> Result<()> {
        let mut seen = HashSet::new();
        for object in entries.values().flat_map(NameChange::objects).flatten() {
            let Obj::Held(object) = object else {
                continue;
            };
            if !seen.insert(object) {
                continue;
            }
            let pin = match self.pin_of(at.core, object) {
                Ok(pin) => pin,
                Err(STALE) => continue,
                Err(e) => return Err(e),
            };
            if let Some(id) = Self::made_by(&pin, at.owner)?
                && let Some(kind) = kinds.get(&id)
                && self.is_ours(&pin, at.owner, id, kind)?
            {
                resolved.entry(id).or_insert(object);
            }
        }
        Ok(())
    }

    /// The id the log of `owner` made the file or folder `pin` under. Nothing
    /// else carries the mark.
    fn made_by(pin: &File, owner: u128) -> Result<Option<u64>> {
        let kind = fs::FileType::from_raw_mode(Self::metadata(pin)?.mode());
        if !matches!(kind, fs::FileType::RegularFile | fs::FileType::Directory) {
            return Ok(None);
        }
        let mut value = [0; 24];
        match disk::server::attribute(&AsServer::server(), pin, MADE, &mut value) {
            Ok(n) if n == value.len() => {}
            Ok(_) | Err(Errno::NODATA) => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let id = value.last_chunk().copied().map(u64::from_be_bytes);
        Ok(id.filter(|id| value == made_value(owner, *id)))
    }

    /// The folder `object` is, if it is there and lent.
    fn lent_folder(
        &self,
        at: &Recovering<'_>,
        object: Obj,
        resolved: &HashMap<u64, ObjectId>,
        seen: &mut Under,
    ) -> Result<Option<(Arc<data::Descriptor>, Vec<GrantId>)>> {
        let id = match object {
            Obj::Held(object) => object,
            Obj::Made(id) => match resolved.get(&id) {
                Some(object) => *object,
                None => return Ok(None),
            },
        };
        let pin = match self.pin_of(at.core, id) {
            Ok(pin) => pin,
            Err(STALE) => return Ok(None),
            Err(e) => return Err(e),
        };
        if !Self::metadata(&pin)?.is_dir() {
            return Ok(None);
        }
        let under = match seen.get(&id) {
            Some(under) => under.clone(),
            None => {
                let chain = self.climb_chain(&pin)?;
                let under: Vec<GrantId> = at
                    .lent
                    .iter()
                    .filter(|(_, lent)| is_covered(lent, &chain))
                    .map(|(grant, _)| *grant)
                    .collect();
                seen.insert(id, under.clone());
                under
            }
        };
        Ok((!under.is_empty()).then_some((pin, under)))
    }

    /// The object at `place`, if it is the one `id` was made as.
    fn ours_at(
        &self,
        at: &Recovering<'_>,
        place: &Place<'_>,
        id: u64,
        kind: &Kind,
        resolved: &HashMap<u64, ObjectId>,
        under: &mut Under,
    ) -> Result<Option<ObjectId>> {
        let server = AsServer::server();
        let found = match place {
            Place::Name { folder, name } => match self.lent_folder(at, *folder, resolved, under)? {
                Some((folder, _)) => match component(name) {
                    Ok(name) => disk::server::lookup(&server, &folder, name, None),
                    Err(_refused_at_apply) => return Ok(None),
                },
                None => return Ok(None),
            },
            Place::Kept(keep) => disk::server::lookup(
                &server,
                &self.kept_folder()?,
                &kept_name(at.owner, *keep),
                None,
            ),
        };
        let pin = match found {
            Ok(pin) => pin,
            Err(NOENT) => return Ok(None),
            Err(e) => return Err(e),
        };
        if !self.is_ours(&pin, at.owner, id, kind)? {
            return Ok(None);
        }
        Ok(Some(self.identify(pin)?.id))
    }

    fn is_ours(&self, pin: &File, owner: u128, id: u64, kind: &Kind) -> Result<bool> {
        let kind_of = fs::FileType::from_raw_mode(Self::metadata(pin)?.mode());
        let marked = || -> Result<bool> { Ok(Self::made_by(pin, owner)? == Some(id)) };
        Ok(match kind {
            Kind::File => kind_of == fs::FileType::RegularFile && marked()?,
            Kind::Folder => kind_of == fs::FileType::Directory && marked()?,
            Kind::Symlink(digest) => {
                kind_of == fs::FileType::Symlink
                    && blake3::hash(disk::held::target(pin)?.as_bytes()) == *digest
            }
            Kind::Fifo => kind_of == fs::FileType::Fifo,
            Kind::Socket => kind_of == fs::FileType::Socket,
        })
    }

    /// A file a name of the log shows is remembered there, so that a change
    /// of its data can be placed by its handle.
    fn remember_named(
        &self,
        at: &Recovering<'_>,
        entries: &BTreeMap<u64, NameChange>,
        resolved: &HashMap<u64, ObjectId>,
        seen: &mut Under,
    ) -> Result<()> {
        let server = AsServer::server();
        for change in entries.values() {
            let names: [Option<(Obj, &[u8])>; 2] = match change {
                NameChange::Create { parent, name, .. }
                | NameChange::Link { parent, name, .. }
                | NameChange::Remove { parent, name, .. } => [Some((*parent, name)), None],
                NameChange::Rename {
                    from, old, to, new, ..
                } => [Some((*from, old)), Some((*to, new))],
                NameChange::Drop { .. } => [None, None],
            };
            for (folder, name) in names.into_iter().flatten() {
                let folder_id = match folder {
                    Obj::Held(object) => Some(object),
                    Obj::Made(id) => resolved.get(&id).copied(),
                };
                let (Some(folder_id), Some((pin, under))) =
                    (folder_id, self.lent_folder(at, folder, resolved, seen)?)
                else {
                    continue;
                };
                if component(name).is_err() {
                    continue;
                }
                let stamp = at.owners.parents.stamp();
                match disk::server::lookup(&server, &pin, name, None) {
                    Ok(file) => {
                        let metadata = Self::metadata(&file)?;
                        if !metadata.is_dir() {
                            let file = self.identify(file)?.id;
                            if metadata.nlink() == 1 {
                                at.owners.parents.remember(file, folder_id, stamp);
                            }
                            for grant in under {
                                let owner = OwnerId(at.owner);
                                at.owners.reached.found(owner, file, (grant, folder_id));
                            }
                        }
                    }
                    Err(NOENT) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    /// Whether a change that may have run before the crash did.
    pub(super) fn did(
        &self,
        lent: &Lent<'_>,
        change: &wire::Change<'_>,
        placed: &Placed,
    ) -> Result<Did> {
        use wire::Change as C;
        let server = AsServer::server();
        let recovery = lent.recovery.ok_or(IO)?;
        let first = placed.first.as_ref().map(|(_, pin)| pin);
        let second = placed.second.as_ref();
        let expect = recovery.expects.get(&lent.at).copied().unwrap_or_default();
        let shown = |dir: Option<&Arc<data::Descriptor>>, name: &[u8]| -> Result<Option<File>> {
            match disk::server::lookup(&server, dir.ok_or(IO)?, name, None) {
                Ok(pin) => Ok(Some(pin)),
                Err(NOENT) => Ok(None),
                Err(e) => Err(e),
            }
        };
        // Ours when the log made nothing that must be there.
        let whose = |pin: Option<&File>, id: Option<u64>| -> Result<Shows> {
            let Some(pin) = pin else {
                return Ok(Shows::Nothing);
            };
            let ours = match id.and_then(|id| Some((id, recovery.kinds.get(&id)?))) {
                Some((id, kind)) => self.is_ours(pin, lent.owner, id, kind)?,
                None => true,
            };
            Ok(if ours { Shows::Ours } else { Shows::Other })
        };
        let looked = match *change {
            C::Create { name, id, .. } => {
                let found = shown(first, name.0)?;
                Looked::Made(whose(found.as_ref(), Some(id.0))?)
            }
            C::Link { name, .. } => {
                let found = shown(second.map(|(_, pin)| pin), name.0)?;
                let object = placed.first.as_ref().ok_or(IO)?.0;
                Looked::Made(match found {
                    None => Shows::Nothing,
                    Some(pin) => {
                        if self.identify(pin)?.id == object {
                            Shows::Ours
                        } else {
                            Shows::Other
                        }
                    }
                })
            }
            C::Remove { name, .. } => {
                let found = shown(first, name.0)?;
                Looked::Removed(whose(found.as_ref(), expect.from)?)
            }
            C::Rename { old, new, .. } => {
                let from = shown(first, old.0)?;
                let to = shown(second.map(|(_, pin)| pin), new.0)?;
                // After the rename the new name shows what had the old one.
                Looked::Moved {
                    from: whose(from.as_ref(), expect.from)?,
                    to: whose(to.as_ref(), expect.from)?,
                }
            }
            // Dropping twice is dropping once.
            C::Drop { .. } | C::Write { .. } | C::Setattr { .. } | C::Skipped {} => {
                return Ok(Did::Run);
            }
        };
        match redo::done(looked) {
            Did::Stranger => {
                crate::report::report(format_args!(
                    "owner {:032x}: entry {} finds somebody else's object: {looked:?}",
                    lent.owner, lent.at
                ));
                Err(EXIST)
            }
            did => Ok(did),
        }
    }
}

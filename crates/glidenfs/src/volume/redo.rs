//! What a repeat after a restart finds on disk: where the ids of a log are
//! now (FIND), and whether a name change that may have run did.
//!
//! An object the log made is told from any other by the attribute CREATE gives
//! it before it has a name (`MADE`: the owner and its id). A symbolic link, a
//! pipe or a socket takes no user attribute; its kind, and a link's text, are
//! compared instead. One of those that somebody else made and that is equal in
//! both is taken as ours: nothing can tell them apart.
use super::entry::{Lent, Placed, kept_name};
use super::*;
use crate::owner::Ownership;
use crate::status::{EXIST, INVAL, IO, NOENT, STALE};
use glidenfs_kernels::ownership::{
    GrantId, Node, OwnerId, is_covered,
    redo::{self, Did, Looked, Shows},
};
use glidenfs_wire::owner as wire;
use std::collections::HashMap;

/// The grants each folder looked at is under, so that a folder's chain is
/// climbed once in one page of FIND.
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

/// What a CREATE makes: how a repeat tells its object from another.
enum Kind {
    File,
    Folder,
    /// By its target's digest.
    Symlink(blake3::Hash),
    Fifo,
    Socket,
}

impl Kind {
    fn of(new: wire::New<'_>) -> Self {
        match new {
            wire::New::File {} => Self::File,
            wire::New::Folder {} => Self::Folder,
            wire::New::Symlink { target } => Self::Symlink(blake3::hash(target.0)),
            wire::New::Fifo {} => Self::Fifo,
            wire::New::Socket {} => Self::Socket,
        }
    }
}

impl Volume {
    /// Where each item is now, or none. It is looked for at its places, then
    /// by the handles it may have; a file a looked-at name shows is remembered
    /// there, so that a change of its data can be placed by its handle.
    pub(crate) fn find(
        &self,
        at: &Recovering<'_>,
        items: &[wire::Sought<'_>],
    ) -> Result<Vec<Option<ObjectId>>> {
        let mut under = Under::new();
        let mut found = Vec::with_capacity(items.len());
        for item in items {
            let one = self.find_one(at, item, &found, &mut under)?;
            found.push(one);
        }
        Ok(found)
    }

    /// `found` has the answers of the items before this one.
    fn find_one(
        &self,
        at: &Recovering<'_>,
        item: &wire::Sought<'_>,
        found: &[Option<ObjectId>],
        under: &mut Under,
    ) -> Result<Option<ObjectId>> {
        let id = item.id.0;
        let kind = Kind::of(item.new);
        for place in item.places.iter() {
            let object = match *place {
                wire::Place::In { folder, name } => {
                    let folder = object::parse(folder.0)?;
                    self.ours_in(at, folder, name.0, (id, &kind), under)?
                }
                wire::Place::Under { item, name } => {
                    let earlier = usize::try_from(item).ok().and_then(|item| found.get(item));
                    match *earlier.ok_or(INVAL)? {
                        Some(folder) => {
                            self.ours_in(at, folder, name.0, (id, &kind), under)?
                        }
                        None => None,
                    }
                }
                wire::Place::Kept { keep } => self.ours_kept(at, keep.0, (id, &kind))?,
            };
            if object.is_some() {
                return Ok(object);
            }
        }
        for handle in item.handles.iter() {
            let object = object::parse(handle.0)?;
            if self.held_made(at, object, (id, &kind))? {
                return Ok(Some(object));
            }
        }
        Ok(None)
    }

    /// Whether `object` is a file or folder the log made under this id: the
    /// handle is where it is.
    fn held_made(
        &self,
        at: &Recovering<'_>,
        object: ObjectId,
        (id, kind): (u64, &Kind),
    ) -> Result<bool> {
        let pin = match self.pin_of(at.core, object) {
            Ok(pin) => pin,
            Err(STALE) => return Ok(false),
            Err(e) => return Err(e),
        };
        Ok(Self::made_by(&pin, at.owner)? == Some(id) && self.is_ours(&pin, at.owner, id, kind)?)
    }

    /// The object under `name` in `folder`, if the folder is lent and it is the
    /// one `id` was made as.
    fn ours_in(
        &self,
        at: &Recovering<'_>,
        folder: ObjectId,
        name: &[u8],
        (id, kind): (u64, &Kind),
        seen: &mut Under,
    ) -> Result<Option<ObjectId>> {
        let Some((pin, under)) = self.lent_folder(at, folder, seen)? else {
            return Ok(None);
        };
        let Ok(name) = component(name) else {
            return Ok(None);
        };
        let stamp = at.owners.parents.stamp();
        let file = match disk::server::lookup(&AsServer::server(), &pin, name, None) {
            Ok(file) => file,
            Err(NOENT) => return Ok(None),
            Err(e) => return Err(e),
        };
        let ours = self.is_ours(&file, at.owner, id, kind)?;
        let metadata = Self::metadata(&file)?;
        if metadata.is_dir() && !ours {
            return Ok(None);
        }
        let object = self.identify(file)?.id;
        if !metadata.is_dir() {
            if metadata.nlink() == 1 {
                at.owners.parents.remember(object, folder, stamp);
            }
            for grant in under {
                let owner = OwnerId(at.owner);
                at.owners.reached.found(owner, object, (grant, folder));
            }
        }
        Ok(ours.then_some(object))
    }

    /// The deleted file the log keeps under `keep`, if it is the one `id` was
    /// made as.
    fn ours_kept(
        &self,
        at: &Recovering<'_>,
        keep: u64,
        (id, kind): (u64, &Kind),
    ) -> Result<Option<ObjectId>> {
        let name = kept_name(at.owner, keep);
        let pin = match disk::server::lookup(&AsServer::server(), &self.kept_folder()?, &name, None)
        {
            Ok(pin) => pin,
            Err(NOENT) => return Ok(None),
            Err(e) => return Err(e),
        };
        if !self.is_ours(&pin, at.owner, id, kind)? {
            return Ok(None);
        }
        Ok(Some(self.identify(pin)?.id))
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

    /// The folder `folder` is, if it is there and lent.
    fn lent_folder(
        &self,
        at: &Recovering<'_>,
        folder: ObjectId,
        seen: &mut Under,
    ) -> Result<Option<(Arc<data::Descriptor>, Vec<GrantId>)>> {
        let pin = match self.pin_of(at.core, folder) {
            Ok(pin) => pin,
            Err(STALE) => return Ok(None),
            Err(e) => return Err(e),
        };
        if !Self::metadata(&pin)?.is_dir() {
            return Ok(None);
        }
        let under = match seen.get(&folder) {
            Some(under) => under.clone(),
            None => {
                let chain = self.climb_chain(&pin)?;
                let under: Vec<GrantId> = at
                    .lent
                    .iter()
                    .filter(|(_, lent)| is_covered(lent, &chain))
                    .map(|(grant, _)| *grant)
                    .collect();
                seen.insert(folder, under.clone());
                under
            }
        };
        Ok((!under.is_empty()).then_some((pin, under)))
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

    /// Whether a change that may have run before the crash did.
    pub(super) fn did(
        &self,
        lent: &Lent<'_>,
        change: &wire::Change<'_>,
        placed: &Placed,
    ) -> Result<Did> {
        use wire::Change as C;
        let server = AsServer::server();
        let first = placed.first.as_ref().map(|(_, pin)| pin);
        let second = placed.second.as_ref();
        // What the name a rename takes over should show is the holder's to
        // tell; only what was moved or removed is compared.
        let from = match lent.redo {
            wire::Redo::Check { from, .. } => from,
            _ => return Err(IO),
        };
        let shown = |dir: Option<&Arc<data::Descriptor>>, name: &[u8]| -> Result<Option<File>> {
            match disk::server::lookup(&server, dir.ok_or(IO)?, name, None) {
                Ok(pin) => Ok(Some(pin)),
                Err(NOENT) => Ok(None),
                Err(e) => Err(e),
            }
        };
        // Ours when the log made nothing that must be there.
        let whose = |pin: Option<&File>, made: Option<wire::Expected<'_>>| -> Result<Shows> {
            let Some(pin) = pin else {
                return Ok(Shows::Nothing);
            };
            let ours = match made {
                Some(made) => {
                    self.is_ours(pin, lent.owner, made.id.0, &Kind::of(made.new))?
                }
                None => true,
            };
            Ok(if ours { Shows::Ours } else { Shows::Other })
        };
        let looked = match *change {
            C::Create { name, id, new, .. } => {
                let found = shown(first, name.0)?;
                Looked::Made(whose(found.as_ref(), Some(wire::Expected { id, new }))?)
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
                Looked::Removed(whose(found.as_ref(), from)?)
            }
            C::Rename { old, new, .. } => {
                let gone = shown(first, old.0)?;
                let to = shown(second.map(|(_, pin)| pin), new.0)?;
                // After the rename the new name shows what had the old one.
                Looked::Moved {
                    from: whose(gone.as_ref(), from)?,
                    to: whose(to.as_ref(), from)?,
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

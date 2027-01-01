//! One change of a holder's log, carried out. Everything it names must be
//! known to lie under the folder that was lent; what cannot be placed there is
//! refused, never guessed.
use super::execute::Pinned;
use super::redo::{MADE, made_value};
use super::staged::staged_name;
use super::*;
use crate::core::Core;
use crate::owner::{Ownership, applied::Made, parents::Changed, touched::Written};
use crate::status::{EXIST, INVAL, NOENT, NOTDIR, SERVERFAULT, STALE};
use disk::entry::Staged;
use glidenfs_kernels::ownership::{
    GrantId, Node, OwnerId,
    index::last_name,
    is_covered,
    parents::{Reach, reach},
    redo::{Did, Found, found},
};
use glidenfs_state::Moved;
use glidenfs_wire::owner as wire;
use rustix::fs::{RenameFlags, Timestamps};

/// Changes that named an object with no place and no removal.
static UNPLACED: crate::report::Counter = crate::report::Counter::new();

/// The private folder of the names that open files keep after their last one.
const KEPT: &[u8] = b"kept";

type Target = (ObjectId, Arc<data::Descriptor>);

/// The objects a change names, found and shown to lie under what was lent:
/// what [`Volume::enact`] works on, never looked up a second time.
pub(crate) struct Placed {
    pub(super) first: Option<Target>,
    pub(super) second: Option<Target>,
    /// For a write: the descriptor held for its write-out.
    writer: Option<Arc<Written>>,
}

impl Placed {
    /// The first object named, for what is done to it before the change.
    pub(crate) fn first(&self) -> Option<(ObjectId, &File)> {
        self.first.as_ref().map(|(id, pin)| (*id, &***pin))
    }

    pub(crate) fn writes_to(&mut self, file: Arc<Written>) {
        self.writer = Some(file);
    }
}

/// Where what a change names is.
pub(crate) enum Placing {
    At(Placed),
    /// The folder of one of its files is not known, which is no failure:
    /// nothing may be done until it is.
    Unplaced,
    /// Something it names was removed by a later change of a repeat: nothing
    /// of it is left to do.
    Gone,
}

/// Where one object is.
enum Located {
    At(Target),
    Unplaced,
    Gone,
}

/// What one change may touch, and what its owner's log has made.
pub(crate) struct Lent<'a> {
    pub core: &'a Core,
    pub owners: &'a Ownership,
    pub folder: &'a Node,
    /// The grant the change was made under.
    pub grant: GrantId,
    pub owner: u128,
    pub made: &'a mut Made,
    /// The change's position.
    pub at: u64,
    /// When the program made it: what it changed is given this time, so that
    /// a file looks the same before and after it is given back.
    pub time: glidenfs_wire::attr::Time,
    /// What the holder decided the server does with this change.
    pub redo: wire::Redo<'a>,
    /// What it moved on the disk, for State to hear of.
    pub moved: Vec<Moved<ObjectId>>,
}

/// A time as the file system takes it; `None` leaves it.
fn timespec(set: Option<wire::SetTime>) -> Result<fs::Timespec> {
    let (tv_sec, tv_nsec) = match set {
        None => (0, fs::UTIME_OMIT),
        Some(wire::SetTime::Server {}) => (0, fs::UTIME_NOW),
        Some(wire::SetTime::Client { time }) => {
            if time.nanos >= 1_000_000_000 {
                return Err(INVAL);
            }
            (time.seconds.cast_signed(), time.nanos.into())
        }
    };
    Ok(fs::Timespec { tv_sec, tv_nsec })
}

impl Volume {
    /// Set the modification time of `pin` to the change's.
    fn dated(lent: &Lent<'_>, pin: &File) -> Result<()> {
        let times = Timestamps {
            last_access: timespec(None)?,
            last_modification: timespec(Some(wire::SetTime::Client { time: lent.time }))?,
        };
        disk::entry::times(&AsServer::server(), pin, &times)
    }

    /// Find what `change` names.
    pub(crate) fn place(&self, lent: &Lent<'_>, change: &wire::Change<'_>) -> Result<Placing> {
        use wire::Change as C;
        let (first, second) = match *change {
            C::Write { file: object, .. } | C::Setattr { object, .. } => (Some(object), None),
            C::Create { parent, .. } | C::Remove { parent, .. } => (Some(parent), None),
            C::Rename { from, to, .. } => (Some(from), Some(to)),
            C::Link { object, parent, .. } => (Some(object), Some(parent)),
            C::Drop { .. } | C::Skipped {} => (None, None),
        };
        let mut placed = Placed {
            first: None,
            second: None,
            writer: None,
        };
        for (object, into) in [(first, &mut placed.first), (second, &mut placed.second)] {
            if let Some(object) = object {
                let located = match self.placed(lent, object) {
                    // Gone, and no log of ours removed it. Of data that is one
                    // file's loss: the holder looks for it, and finding it
                    // nowhere sends the rest on. A change refused here ends
                    // the whole log.
                    Err(STALE) if matches!(change, C::Write { .. } | C::Setattr { .. }) => {
                        Located::Unplaced
                    }
                    located => located?,
                };
                match located {
                    Located::At(target) => *into = Some(target),
                    Located::Unplaced => return Ok(Placing::Unplaced),
                    Located::Gone => return Ok(Placing::Gone),
                }
            }
        }
        Ok(Placing::At(placed))
    }

    /// Note the objects and directories `change` writes to.
    fn touches(lent: &mut Lent<'_>, change: &wire::Change<'_>, placed: &Placed) {
        use wire::Change as C;
        let first = placed.first.as_ref().map(|(object, _)| *object);
        let second = placed.second.as_ref().map(|(object, _)| *object);
        let (first, second) = match change {
            C::Write { .. } | C::Setattr { .. } => (first.map(Moved::Object), None),
            C::Create { .. } | C::Remove { .. } => (first.map(Moved::Directory), None),
            C::Rename { .. } => (first.map(Moved::Directory), second.map(Moved::Directory)),
            C::Link { .. } => (first.map(Moved::Object), second.map(Moved::Directory)),
            C::Drop { .. } | C::Skipped {} => (None, None),
        };
        lent.moved.extend(first.into_iter().chain(second));
    }

    /// Carry out `change` on what [`Self::place`] found. A CREATE answers the
    /// handle of what it made.
    pub(crate) fn enact(
        &self,
        lent: &mut Lent<'_>,
        change: &wire::Change<'_>,
        placed: Placed,
    ) -> Result<Option<ObjectId>> {
        // A holder asked the same before it answered; its word is not taken.
        if let Some(status) = change.refused(disk::identity::ids()) {
            return Err(status);
        }
        // Noted before anything is done: a change that fails half way moved it.
        Self::touches(lent, change, &placed);
        if matches!(lent.redo, wire::Redo::Check { .. })
            && self.did(lent, change, &placed)? == Did::Done
        {
            return self.settled(lent, change, placed);
        }
        let server = AsServer::server();
        let Placed {
            first,
            second,
            writer,
        } = placed;
        let first = || first.ok_or(SERVERFAULT);
        let second = || second.ok_or(SERVERFAULT);
        match *change {
            wire::Change::Write { offset, data, .. } => {
                let (_, pin) = first()?;
                let file = writer.ok_or(SERVERFAULT)?;
                disk::entry::write(&server, &file, data.0, offset)?;
                Self::dated(lent, &pin)?;
            }
            wire::Change::Setattr { set, .. } => Self::set_attributes(lent, &first()?.1, set)?,
            wire::Change::Create {
                name,
                id,
                new,
                mode,
                uid,
                gid,
                ..
            } => {
                let name = component(name.0)?;
                let (folder, dir) = Self::folder(first()?)?;
                let mark = made_value(lent.owner, id.0);
                let at: (ObjectId, &File) = (folder, &dir);
                let pin = self.create_whole(at, name, new, (mode, uid, gid), &mark)?;
                Self::dated(lent, &pin)?;
                Self::dated(lent, &dir)?;
                return Ok(Some(self.made_at(lent, pin, folder, id.0)?));
            }
            wire::Change::Link { name, .. } => {
                Self::link_name(lent, first()?, second()?, component(name.0)?)?;
            }
            wire::Change::Rename { old, new, keep, .. } => {
                let (old, new) = (component(old.0)?, component(new.0)?);
                let from = Self::folder(first()?)?;
                let to = Self::folder(second()?)?;
                self.move_name(lent, (&from, old), (&to, new), keep.map(|id| id.0))?;
            }
            wire::Change::Remove {
                name,
                directory,
                keep,
                ..
            } => {
                let name = component(name.0)?;
                let dir = Self::folder(first()?)?;
                self.take_name(lent, &dir, name, directory, keep.map(|id| id.0))?;
            }
            wire::Change::Drop { id } => self.drop_kept(lent, id.0)?,
            wire::Change::Skipped {} => {}
        }
        Ok(None)
    }

    /// LINK: `object` shows under `name` in the folder `into` too.
    fn link_name(
        lent: &mut Lent<'_>,
        (object, pin): Target,
        into: Target,
        name: &[u8],
    ) -> Result<()> {
        let (into, dir) = Self::folder(into)?;
        let owners = lent.owners;
        let _changing = owners.index_changing(lent.grant)?;
        disk::entry::link(&AsServer::server(), &pin, &dir, name)?;
        Self::indexed(lent, &pin)?;
        Self::linked(lent, object, Self::changed(&pin)?, into);
        Self::dated(lent, &dir)
    }

    /// Remove the hidden name that kept the file the holder calls `id`.
    fn drop_kept(&self, lent: &mut Lent<'_>, id: u64) -> Result<()> {
        let dir = self.kept_folder()?;
        let name = kept_name(lent.owner, id);
        let taken = self.shown(&dir, &name)?;
        match disk::server::unlink(&AsServer::server(), &dir, &name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => lent.made.dropped(id),
            Err(e) => return Err(e.into()),
        }
        if let Some((object, links, inode)) = taken {
            let last = last_name(false, false, links);
            if last {
                lent.owners.index_remove(lent.grant, inode)?;
            }
            let dir = self.identify(dir)?.id;
            lent.moved.push(Moved::Name { dir, object, last });
        }
        Ok(())
    }

    fn set_attributes(lent: &Lent<'_>, pin: &File, set: wire::SetAttr) -> Result<()> {
        let server = AsServer::server();
        if set.uid.is_some() || set.gid.is_some() {
            disk::entry::owner(&server, pin, set.uid, set.gid)?;
        }
        // After the owner, which clears the set-id bits.
        if let Some(mode) = set.mode {
            disk::entry::mode(&server, pin, mode)?;
        }
        if let Some(size) = set.size {
            disk::entry::resize(&server, &disk::server::open_allowed(&server, pin, 2)?, size)?;
            Self::dated(lent, pin)?;
        }
        if set.accessed.is_some() || set.modified.is_some() {
            let times = Timestamps {
                last_access: timespec(set.accessed)?,
                last_modification: timespec(set.modified)?,
            };
            disk::entry::times(&server, pin, &times)?;
        }
        Ok(())
    }

    /// Rename `old` over whatever has `new`, which `keep` keeps.
    fn move_name(
        &self,
        lent: &mut Lent<'_>,
        ((out, from), old): (&Target, &[u8]),
        ((into, to), new): (&Target, &[u8]),
        keep: Option<u64>,
    ) -> Result<()> {
        let server = AsServer::server();
        if let Some(id) = keep {
            self.keep(lent, to, new, id, false)?;
        }
        let moved = disk::server::lookup(&server, from, old, None)?;
        let over = self.shown(to, new)?;
        let id = self.identify(moved.try_clone()?)?.id;
        let owners = lent.owners;
        let _changing = owners.index_changing(lent.grant)?;
        disk::entry::rename(&server, (from, old), (to, new), RenameFlags::empty())?;
        if let Some((over, links, inode)) = over.filter(|(over, ..)| *over != id) {
            // Replaced, so removed: nothing moved with it.
            Self::unnamed(lent, over, Changed::Name(inode), *into);
            lent.moved.push(Moved::Name {
                dir: *into,
                object: over,
                last: links == 1,
            });
        }
        lent.moved.push(Moved::Name {
            dir: *out,
            object: id,
            last: false,
        });
        self.moved(lent, (id, &moved), *out, *into)?;
        Self::dated(lent, from)?;
        Self::dated(lent, to)
    }

    /// The object `name` shows in `dir`, if any, and how many names it has.
    fn shown(&self, dir: &File, name: &[u8]) -> Result<Option<(ObjectId, u64, u64)>> {
        match disk::server::lookup(&AsServer::server(), dir, name, None) {
            Ok(pin) => {
                let metadata = Self::metadata(&pin)?;
                let (links, inode) = (metadata.nlink(), metadata.ino());
                Ok(Some((self.identify(pin)?.id, links, inode)))
            }
            Err(NOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// After a rename of the file `id` from `out` to `into`. Another client's
    /// request is placed by it only if it has this one name.
    fn moved(
        &self,
        lent: &mut Lent<'_>,
        (id, pin): (ObjectId, &File),
        out: ObjectId,
        into: ObjectId,
    ) -> Result<()> {
        let metadata = Self::metadata(pin)?;
        Self::unnamed(lent, id, Self::changed(pin)?, out);
        // A folder that moves while its grant is being walked takes what is
        // below it past the walk.
        if metadata.is_dir() {
            lent.owners.index_folder_moved(lent.grant)?;
        }
        Self::indexed(lent, pin)?;
        if metadata.nlink() == 1 {
            let stamp = lent.owners.parents.stamp();
            lent.owners.parents.remember(id, into, stamp);
        }
        lent.owners
            .reached
            .found(OwnerId(lent.owner), id, (lent.grant, into));
        Ok(())
    }

    /// What changing a name of what `pin` shows may make wrong, where it is
    /// moved and not removed.
    fn changed(pin: &File) -> Result<Changed> {
        let metadata = Self::metadata(pin)?;
        Ok(if metadata.is_dir() {
            Changed::Folder
        } else {
            Changed::Name(metadata.ino())
        })
    }

    /// What `pin` shows has a name under the grant.
    fn indexed(lent: &Lent<'_>, pin: &File) -> Result<()> {
        let inode = Self::metadata(pin)?.ino();
        lent.owners.index_add(lent.grant, inode)
    }

    /// `file` has another name in `into`: it is in no one folder.
    fn linked(lent: &mut Lent<'_>, file: ObjectId, changed: Changed, into: ObjectId) {
        lent.owners.parents.forget(file, changed);
        lent.owners
            .reached
            .found(OwnerId(lent.owner), file, (lent.grant, into));
    }

    /// `file` lost a name in `folder`: where any other is, is not known.
    fn unnamed(lent: &mut Lent<'_>, file: ObjectId, changed: Changed, folder: ObjectId) {
        lent.owners.parents.forget(file, changed);
        lent.owners
            .reached
            .unnamed(OwnerId(lent.owner), file, folder);
    }

    fn take_name(
        &self,
        lent: &mut Lent<'_>,
        (folder, dir): &Target,
        name: &[u8],
        directory: bool,
        keep: Option<u64>,
    ) -> Result<()> {
        let server = AsServer::server();
        let taken = self.shown(dir, name)?;
        match keep {
            Some(id) if !directory => self.keep(lent, dir, name, id, true)?,
            Some(_) => return Err(INVAL),
            None if directory => {
                disk::server::remove_private(&server, dir, name)?;
                disk::server::unlink(&server, dir, name, AtFlags::REMOVEDIR)?;
            }
            None => disk::server::unlink(&server, dir, name, AtFlags::empty())?,
        }
        if let Some((object, links, inode)) = taken {
            Self::unnamed(lent, object, Changed::Name(inode), *folder);
            // A kept file still has its hidden name.
            let last = last_name(keep.is_some(), directory, links);
            if last {
                lent.owners.index_remove(lent.grant, inode)?;
            }
            lent.moved.push(Moved::Name {
                dir: *folder,
                object,
                last,
            });
        }
        Self::dated(lent, dir)
    }

    /// Note what a CREATE made at `pin` in `folder`.
    fn made_at(
        &self,
        lent: &mut Lent<'_>,
        pin: File,
        folder: ObjectId,
        id: u64,
    ) -> Result<ObjectId> {
        Self::indexed(lent, &pin)?;
        let Pinned { file, id: made, .. } = self.identify(pin)?;
        let pin = data::Descriptor::pin(file);
        lent.owners
            .keep(OwnerId(lent.owner), lent.grant, made, &pin)?;
        let stamp = lent.owners.parents.stamp();
        lent.owners.parents.remember(made, folder, stamp);
        lent.owners
            .reached
            .found(OwnerId(lent.owner), made, (lent.grant, folder));
        lent.made.created(id, lent.at, made);
        Ok(made)
    }

    /// What is left of a change that ran before the crash: its folders' times,
    /// what is remembered, and the handle of what it made.
    fn settled(
        &self,
        lent: &mut Lent<'_>,
        change: &wire::Change<'_>,
        placed: Placed,
    ) -> Result<Option<ObjectId>> {
        use wire::Change as C;
        let server = AsServer::server();
        match *change {
            C::Create { name, id, .. } => {
                let (folder, dir) = Self::folder(placed.first.ok_or(SERVERFAULT)?)?;
                let pin = disk::server::lookup(&server, &dir, component(name.0)?, None)?;
                Self::dated(lent, &pin)?;
                Self::dated(lent, &dir)?;
                return Ok(Some(self.made_at(lent, pin, folder, id.0)?));
            }
            C::Rename { new, .. } => {
                let (out, from) = Self::folder(placed.first.ok_or(SERVERFAULT)?)?;
                let (into, to) = Self::folder(placed.second.ok_or(SERVERFAULT)?)?;
                let moved = disk::server::lookup(&server, &to, component(new.0)?, None)?;
                let id = self.identify(moved.try_clone()?)?.id;
                self.moved(lent, (id, &moved), out, into)?;
                Self::dated(lent, &from)?;
                Self::dated(lent, &to)?;
            }
            C::Link { .. } => {
                let (object, pin) = placed.first.ok_or(SERVERFAULT)?;
                let (into, dir) = Self::folder(placed.second.ok_or(SERVERFAULT)?)?;
                Self::indexed(lent, &pin)?;
                Self::linked(lent, object, Self::changed(&pin)?, into);
                Self::dated(lent, &dir)?;
            }
            C::Remove { .. } => {
                let (_, dir) = Self::folder(placed.first.ok_or(SERVERFAULT)?)?;
                Self::dated(lent, &dir)?;
            }
            C::Write { .. } | C::Setattr { .. } | C::Drop { .. } | C::Skipped {} => {}
        }
        Ok(None)
    }

    /// Take up the files an earlier instance kept for `owner`: their hidden
    /// names say whose they are and by which id.
    pub(crate) fn restore_kept(&self, owner: u128, made: &mut Made) -> Result<()> {
        let server = AsServer::server();
        let hidden = self.kept_folder()?;
        let prefix = format!("{owner:032x}-");
        for name in disk::entry::names(&server, &hidden)? {
            let id = name
                .strip_prefix(prefix.as_bytes())
                .and_then(|id| std::str::from_utf8(id).ok())
                .and_then(|id| u64::from_str_radix(id, 16).ok());
            if let Some(id) = id {
                let pin = disk::server::lookup(&server, &hidden, &name, None)?;
                made.kept(id, self.identify(pin)?.id);
            }
        }
        made.restored = true;
        Ok(())
    }

    /// The link count of `id` as a client is told it: the root's leaves out
    /// the kept folder, which no client is shown.
    pub(super) fn links_shown(&self, id: ObjectId, links: u64) -> Result<u64> {
        if self.is_plain_kept(id) {
            return Ok(links.saturating_sub(1));
        }
        // Two links are a folder with none under it, the kept one included.
        if id != self.root.id || links <= 2 {
            return Ok(links);
        }
        let name = kept_folder_name();
        match disk::server::lookup(&AsServer::server(), &self.root.file, &name, None) {
            Err(NOENT) => Ok(links),
            found => found.map(|_| links.saturating_sub(1)),
        }
    }

    /// Every hidden name an open file is kept under, with its owner.
    pub(crate) fn kept_names(&self) -> Result<Vec<(u128, Vec<u8>, ObjectId)>> {
        let server = AsServer::server();
        let hidden = match disk::server::lookup(&server, &self.root.file, &kept_folder_name(), None)
        {
            Err(NOENT) => return Ok(Vec::new()),
            found => found?,
        };
        let mut kept = Vec::new();
        for name in disk::entry::names(&server, &hidden)? {
            let owner = name
                .split(|byte| *byte == b'-')
                .next()
                .and_then(|owner| std::str::from_utf8(owner).ok())
                .and_then(|owner| u128::from_str_radix(owner, 16).ok());
            if let Some(owner) = owner {
                let pin = disk::server::lookup(&server, &hidden, &name, None)?;
                kept.push((owner, name, self.identify(pin)?.id));
            }
        }
        Ok(kept)
    }

    /// Whether a hidden name keeps the file of this inode.
    pub(super) fn is_kept(&self, inode: u64) -> Result<bool> {
        let server = AsServer::server();
        let hidden = match disk::server::lookup(&server, &self.root.file, &kept_folder_name(), None)
        {
            Err(NOENT) => return Ok(false),
            found => found?,
        };
        for name in disk::entry::names(&server, &hidden)? {
            match disk::server::stat(&server, &hidden, &name) {
                Ok(stat) if stat.st_ino == inode => return Ok(true),
                Ok(_) | Err(Errno::NOENT) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(false)
    }

    /// Before `name` goes from `dir`: a file a client has open is given a
    /// hidden name as well. Only a file with a name outlasts the instance, so
    /// without one a planned stop would take it from whoever has it open.
    /// [`Self::forget_unopened`] removes the name once nobody has. True if it
    /// was kept; where it cannot be, its name goes all the same.
    pub(super) fn keep_open(&self, core: &Core, dir: &File, name: &[u8]) -> bool {
        self.try_keep_open(core, dir, name)
            .unwrap_or_else(|status| {
                crate::report::report(format_args!("an open file was not kept: {}", status.0));
                false
            })
    }

    fn try_keep_open(&self, core: &Core, dir: &File, name: &[u8]) -> Result<bool> {
        let server = AsServer::server();
        let pin = match disk::server::lookup(&server, dir, name, None) {
            // The change itself says so.
            Err(NOENT) => return Ok(false),
            found => found?,
        };
        let metadata = Self::metadata(&pin)?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Ok(false);
        }
        let object = self.identify(pin.try_clone()?)?.id;
        if !core.is_open(object)? {
            return Ok(false);
        }
        let hidden = self.kept_folder()?;
        let _one = self.one_plain_name();
        match disk::entry::link(&server, &pin, &hidden, &kept_name(PLAIN, metadata.ino())) {
            // A change refused after this left it.
            Ok(()) | Err(EXIST) => {}
            Err(e) => return Err(e),
        }
        let mut kept = self.plain_kept();
        kept.insert(object, metadata.ino());
        self.plain_count.store(kept.len(), Ordering::Release);
        Ok(true)
    }

    /// Held while a file's hidden name is made or removed. Not the lock of
    /// [`Self::plain_kept`], which every GETATTR may take: removing the last
    /// name of a large file is slow.
    fn one_plain_name(&self) -> MutexGuard<'_, ()> {
        self.plain_names
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The files [`Self::keep_open`] keeps, by object: those an earlier
    /// instance left are read when first asked for. Locked for no I/O after.
    fn plain_kept(&self) -> MutexGuard<'_, HashMap<ObjectId, u64>> {
        self.plain_kept
            .get_or_init(|| {
                let found = self.kept_names().unwrap_or_else(|status| {
                    crate::report::report(format_args!("open files not read: {}", status.0));
                    Vec::new()
                });
                let kept: HashMap<ObjectId, u64> = found
                    .into_iter()
                    .filter(|(owner, ..)| *owner == PLAIN)
                    .filter_map(|(_, name, object)| Some((object, kept_id(&name)?)))
                    .collect();
                self.plain_count.store(kept.len(), Ordering::Release);
                Mutex::new(kept)
            })
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn is_plain_kept(&self, object: ObjectId) -> bool {
        // Read first where nothing was yet.
        if self.plain_kept.get().is_some() && self.plain_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.plain_kept().contains_key(&object)
    }

    /// Remove the name [`Self::keep_open`] gave `object`, if nobody has it
    /// open now.
    pub(crate) fn forget_unopened(&self, core: &Core, object: ObjectId) {
        if !self.is_plain_kept(object) {
            return;
        }
        let forgotten = (|| {
            let _one = self.one_plain_name();
            if core.is_open(object)? {
                return Ok(());
            }
            let Some(inode) = self.plain_kept().get(&object).copied() else {
                return Ok(());
            };
            let name = kept_name(PLAIN, inode);
            let hidden = self.kept_folder()?;
            // The one name left, and not one of two after a refused change.
            let last = match disk::server::stat(&AsServer::server(), &hidden, &name) {
                Ok(stat) => stat.st_nlink == 1,
                Err(Errno::NOENT) => false,
                Err(e) => return Err(e.into()),
            };
            self.forget_kept(&name)?;
            let mut kept = self.plain_kept();
            kept.remove(&object);
            self.plain_count.store(kept.len(), Ordering::Release);
            drop(kept);
            if last {
                core.name_gone(object);
            }
            Ok(())
        })();
        if let Err(status) = forgotten.map_err(|status: Status| status) {
            crate::report::report(format_args!("an open file was not forgotten: {}", status.0));
        }
    }

    /// Once a second, for what no CLOSE ended: a lease that ran out, and what
    /// an earlier instance left, once whoever had it open has had its grace to
    /// reclaim.
    pub(crate) fn sweep_opened(&self, core: &Core) {
        if self.plain_kept.get().is_some() && self.plain_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let kept: Vec<ObjectId> = self.plain_kept().keys().copied().collect();
        if kept.is_empty() || core.in_grace() {
            return;
        }
        for object in kept {
            self.forget_unopened(core, object);
        }
    }

    /// Remove a hidden name; its file goes with its last link.
    pub(crate) fn forget_kept(&self, name: &[u8]) -> Result<()> {
        let dir = self.kept_folder()?;
        match disk::server::unlink(&AsServer::server(), &dir, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// The object `object` names, if it lies under what was lent.
    fn placed(&self, lent: &Lent<'_>, object: wire::Object<'_>) -> Result<Located> {
        let id = match object {
            wire::Object::Held { handle } => object::parse(handle.0)?,
            wire::Object::Created { id } => match lent.made.get(id.0) {
                Some(object) => object,
                None => return Self::missing(lent, Some(id.0)),
            },
        };
        let owner = OwnerId(lent.owner);
        if let Some(pin) = lent.owners.kept(owner, lent.grant, id)? {
            return Ok(Located::At((id, pin)));
        }
        let pin = match self.pin_of(lent.core, id) {
            Ok(pin) => pin,
            Err(STALE) => return Self::missing(lent, None),
            Err(e) => return Err(e),
        };
        let metadata = Self::metadata(&pin)?;
        if metadata.is_dir() {
            if !is_covered(lent.folder, &self.climb_chain(&pin)?) {
                return Err(ACCESS);
            }
            lent.owners.keep(owner, lent.grant, id, &pin)?;
            return Ok(Located::At((id, pin)));
        }
        if lent.made.keeps(id) {
            return Ok(Located::At((id, pin)));
        }
        // A file has no `..`: a folder it was found in places it.
        let known = match lent.owners.parents.of(id) {
            Some(folder) => self.covers(lent, folder)?,
            None => None,
        };
        let mut seen = false;
        for folder in lent.owners.reached.of(owner, id, lent.grant) {
            seen |= self.covers(lent, folder)? == Some(true);
        }
        match reach(metadata.nlink(), known, seen) {
            Reach::Run => {
                lent.owners.keep(owner, lent.grant, id, &pin)?;
                Ok(Located::At((id, pin)))
            }
            Reach::Look => Ok(Located::Unplaced),
            Reach::Refuse => Err(ACCESS),
        }
    }

    /// Whether `folder` lies under what was lent; `None` when it has gone.
    fn covers(&self, lent: &Lent<'_>, folder: ObjectId) -> Result<Option<bool>> {
        match self.pin_of(lent.core, folder) {
            Ok(folder) => Ok(Some(is_covered(lent.folder, &self.climb_chain(&folder)?))),
            Err(STALE) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// An object that is not there: in a repeat, one a later change removed;
    /// else a failure, never a skip. `id` is the log's name for it, if that is
    /// how the change names it.
    fn missing(lent: &Lent<'_>, id: Option<u64>) -> Result<Located> {
        // What a handle names is gone only if a later change removed it: nothing
        // else reaches a lent folder.
        let removed = match lent.redo {
            wire::Redo::Run {} => false,
            wire::Redo::IfThere { gone } => id.is_none() || gone,
            wire::Redo::Skip {} | wire::Redo::Check { .. } => id.is_none(),
        };
        match found(false, removed) {
            Found::Skip => Ok(Located::Gone),
            Found::Use | Found::Fail => {
                // A holder can send the same change as often as it likes.
                UNPLACED.bump(
                    "owner_entry_unplaced",
                    &format_args!(
                        "owner {:032x}: entry {} names an object with no place and no removal",
                        lent.owner, lent.at
                    ),
                );
                Err(STALE)
            }
        }
    }

    fn folder((id, pin): Target) -> Result<Target> {
        if !Self::metadata(&pin)?.is_dir() {
            return Err(NOTDIR);
        }
        Ok((id, pin))
    }

    /// Make `new` complete, then give it `name`: a name implies a whole
    /// object.
    pub(super) fn create_whole(
        &self,
        (folder, dir): (ObjectId, &File),
        name: &[u8],
        new: wire::New<'_>,
        (mode, uid, gid): (u32, u32, u32),
        mark: &[u8],
    ) -> Result<File> {
        let server = AsServer::server();
        let what = match new {
            wire::New::File {} => {
                let file = disk::entry::unnamed(&server, dir)?;
                disk::entry::attribute(&server, &file, MADE, mark)?;
                disk::entry::owner(&server, &file, Some(uid), Some(gid))?;
                disk::entry::mode(&server, &file, mode)?;
                disk::entry::link(&server, &file, dir, name)?;
                return disk::server::lookup(&server, dir, name, None);
            }
            wire::New::Folder {} => Staged::Folder,
            wire::New::Symlink { target } => Staged::Symlink(target.0),
            wire::New::Fifo {} => Staged::Special(fs::FileType::Fifo),
            wire::New::Socket {} => Staged::Special(fs::FileType::Socket),
        };
        let staged = staged_name()?;
        self.staging(&server, folder, &staged)?;
        disk::entry::stage(&server, dir, &staged, &what).inspect_err(|_| self.unstaged(&staged))?;
        let publish = || {
            let pin = disk::server::lookup(&server, dir, &staged, None)?;
            if matches!(what, Staged::Folder) {
                let folder = disk::server::flushable(&server, &pin)?;
                disk::entry::attribute(&server, &folder, MADE, mark)?;
            }
            disk::entry::owner(&server, &pin, Some(uid), Some(gid))?;
            if !matches!(what, Staged::Symlink(_)) {
                disk::entry::mode(&server, &pin, mode)?;
            }
            durable::fault::hit(durable::fault::Point::Created)?;
            disk::entry::rename(&server, (dir, &staged), (dir, name), RenameFlags::NOREPLACE)?;
            self.unstaged(&staged);
            Ok(pin)
        };
        publish().inspect_err(|_| {
            let flags = match what {
                Staged::Folder => AtFlags::REMOVEDIR,
                Staged::Symlink(_) | Staged::Special(_) => AtFlags::empty(),
            };
            match disk::server::unlink(&server, dir, &staged, flags) {
                Ok(()) => self.unstaged(&staged),
                Err(e) => crate::report::report(format_args!("a staged object was left: {e}")),
            }
        })
    }

    /// The hidden folder, made when first needed.
    pub(super) fn kept_folder(&self) -> Result<File> {
        let server = AsServer::server();
        let name = kept_folder_name();
        match disk::server::lookup(&server, &self.root.file, &name, None) {
            Err(NOENT) => {
                disk::entry::stage(&server, &self.root.file, &name, &Staged::Folder)?;
                disk::server::lookup(&server, &self.root.file, &name, None)
            }
            found => found,
        }
    }

    /// Give what `name` shows in `dir` a hidden name, taking `name` if `take`.
    fn keep(
        &self,
        lent: &mut Lent<'_>,
        dir: &File,
        name: &[u8],
        id: u64,
        take: bool,
    ) -> Result<()> {
        let server = AsServer::server();
        lent.made.room_to_keep(id, lent.owners.kept_most)?;
        let pin = disk::server::lookup(&server, dir, name, None)?;
        let object = self.identify(pin.try_clone()?)?.id;
        let hidden = self.kept_folder()?;
        let kept = kept_name(lent.owner, id);
        if take {
            disk::entry::rename(
                &server,
                (dir, name),
                (&hidden, &kept),
                RenameFlags::NOREPLACE,
            )?;
        } else {
            // A repeat finds the link a crash left.
            match disk::entry::link(&server, &pin, &hidden, &kept) {
                Ok(()) => {}
                Err(EXIST)
                    if self
                        .identify(disk::server::lookup(&server, &hidden, &kept, None)?)?
                        .id
                        == object => {}
                Err(e) => return Err(e),
            }
        }
        lent.owners.parents.forget(object, Self::changed(&pin)?);
        lent.made.kept(id, object);
        Self::indexed(lent, &pin)?;
        Ok(())
    }
}

/// In place of an owner, in the name of a file kept for the opens of plain
/// clients.
pub(crate) const PLAIN: u128 = 0;

pub(super) fn kept_folder_name() -> Vec<u8> {
    let mut name = glidenfs_state::STAGED_PREFIX.to_vec();
    name.extend_from_slice(KEPT);
    name
}

/// The id of [`kept_name`].
fn kept_id(name: &[u8]) -> Option<u64> {
    let (_, id) = std::str::from_utf8(name).ok()?.split_once('-')?;
    u64::from_str_radix(id, 16).ok()
}

pub(super) fn kept_name(owner: u128, id: u64) -> Vec<u8> {
    format!("{owner:032x}-{id:016x}").into_bytes()
}

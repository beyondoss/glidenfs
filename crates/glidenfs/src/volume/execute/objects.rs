//! Objects: built where no name shows them, opened and given attributes.

use super::*;
use crate::status::{ACCESS, EXIST, INVAL};
use crate::volume::staged::{staged_name, unstage_flags};
use attributes::{Attributes, OWNERSHIP, SET_TIMES};
use creation::{Creation, Record};
use glidenfs_kernels::io_check::Access;
use glidenfs_state::Entry;
use rustix::io::Errno;

/// The owner's write permission bit.
const OWNER_WRITE: u32 = 0o200;
/// The mode of an object whose creator named none.
const DEFAULT_MODE: u32 = 0o700;
/// The mode of a file an OPEN made with none named.
const OWNER_ONLY: u32 = 0o600;

/// What CREATE makes.
#[derive(Clone, Copy)]
pub(crate) enum New<'a> {
    Directory,
    Link(&'a [u8]),
    Special(fs::FileType),
}

impl New<'_> {
    fn file_type(self) -> fs::FileType {
        match self {
            Self::Directory => fs::FileType::Directory,
            Self::Link(_) => fs::FileType::Symlink,
            Self::Special(kind) => kind,
        }
    }
}

/// CREATE's own arguments, and what it made.
pub(crate) struct Make<'r, 'a> {
    pub(crate) new: New<'a>,
    pub(crate) attrs: &'r Attributes,
}

/// OPEN's own arguments, and what its lookups settle.
pub(crate) struct Opening<'r> {
    pub(crate) create: &'r Creation,
    /// createattrs as sent.
    pub(crate) asked: &'r Attributes,
    /// The share access asked for.
    pub(crate) access: u32,
    /// Checks a reply carrying this attribute set fits, before anything is
    /// staged or changed.
    pub(crate) fits: &'r dyn Fn(u128) -> Result<()>,
    /// The open would write the client's recovery record before its disk
    /// work: check now what the disk would refuse.
    pub(crate) first: bool,
    /// The attributes that apply to what was found: the reply's attrset.
    pub(crate) attrset: u128,
}

impl Make<'_, '_> {
    /// Whether one call makes all the object is to be: a directory or a
    /// symlink with a mode or nothing. An owner or times would be set after
    /// its name shows, and a special file cannot be opened to be flushed
    /// where a default ACL has its mode set again.
    fn plain(&self) -> bool {
        !matches!(self.new, New::Special(_)) && self.attrs.bits & !Attribute::Mode.bit() == 0
    }
}

impl Opening<'_> {
    /// Whether one create call can make all the file is to be: a mode, a size
    /// of zero (what a new file has), or nothing, and no verifier to store
    /// first. A name that turns out to exist is not made plain by this: that
    /// open truncates under its own checks.
    fn plain(&self) -> bool {
        let made_so = Attribute::Mode.bit() | Attribute::Size.bit();
        matches!(self.create, Creation::Unchecked | Creation::Guarded)
            && self.asked.bits & !made_so == 0
            && self.asked.size.is_none_or(|size| size == 0)
    }

    /// Check what the name shows against the createhow (`found` is `None` for
    /// a file not there yet). `Some` is a refusal of this target.
    pub(super) fn look(
        &mut self,
        who: &AsCaller<'_>,
        dir: &File,
        found: Option<&Pinned>,
        volume: &Volume,
    ) -> Result<Option<glidenfs_state::Status>> {
        if self.first && found.is_none() && !matches!(self.create, Creation::Existing) {
            disk::caller::may_create_in(who, dir)?;
        }
        let mut attrset = self.asked.bits;
        if let Some(found) = found {
            // A retried exclusive create reads the file's verifier: not for a
            // user who may not use the file.
            if matches!(self.create, Creation::Exclusive(_)) && found.metadata.is_file() {
                volume.may_open(who, &found.file, self.access, true)?;
            }
            match self.create.existing(found, self.asked) {
                Ok(bits) => {
                    // Before State can take anything from another holder for
                    // this user.
                    if found.metadata.is_file() {
                        let retry = matches!(self.create, Creation::Exclusive(_));
                        volume.may_open(who, &found.file, self.access, retry)?;
                    } else if self.first {
                        drop(disk::caller::open(who, &found.file, self.access)?);
                    }
                    attrset = bits;
                }
                Err(EXIST) => return Ok(Some(glidenfs_state::Status::Exist)),
                Err(e) => return Err(e),
            }
        }
        if found.is_some() || !matches!(self.create, Creation::Existing) {
            (self.fits)(attrset)?;
            self.asked.check_size(volume.max_file_size)?;
        }
        self.attrset = attrset;
        Ok(None)
    }
}

/// SETATTR's arguments, and what took effect.
pub(crate) struct Setting<'r> {
    pub(crate) attrs: &'r Attributes,
    /// The bits of what was set.
    pub(crate) applied: u128,
    /// Why the rest was not.
    pub(crate) failed: Option<Status>,
}

/// The mode a create of any kind ends with: what was asked, set-ID bits and
/// all (RFC 8881 §6.2.4), or `unasked`. The host kernel's rules for them hold:
/// which the caller may set, and what a set-group-id folder passes on.
fn create_mode(asked: Option<u32>, unasked: u32) -> Mode {
    Mode::from_bits_truncate(asked.unwrap_or(unasked))
}

/// Make the object under `name`.
fn make(who: &AsCaller<'_>, dir: &File, new: New<'_>, name: &[u8], mode: Mode) -> Result<()> {
    match new {
        New::Directory => {
            disk::caller::mkdir(who, dir, name, mode)?;
        }
        New::Link(target) => disk::caller::symlink(who, dir, name, target)?,
        New::Special(kind) => disk::caller::mknod(who, dir, name, kind, mode)?,
    }
    Ok(())
}

/// Whether what was just made, which has the mode `has` and the group `group`,
/// is to be set to `mode`. Not where that would only cost it a setgid the
/// kernel gave it: a chmod by one outside the group drops the bit, so what the
/// kernel made (narrowed by a default ACL) stands, as after mkdir(2) or open(2).
fn to_remode(who: &AsCaller<'_>, has: Mode, mode: Mode, group: u32) -> Result<bool> {
    if has == mode {
        return Ok(false);
    }
    Ok(!(has & mode).contains(Mode::SGID) || who.chmod_keeps_setgid(group)?)
}

/// The mode a file with no name yet is made with: the one asked, so that the
/// kernel gives its set-ID bits, where that lets its owner go on building it.
fn unnamed_mode(asked: Option<u32>) -> Mode {
    let building = Mode::RUSR | Mode::WUSR;
    asked
        .map(|mode| create_mode(Some(mode), OWNER_ONLY))
        .filter(|mode| mode.contains(building))
        .unwrap_or(building)
}

/// Correct what a restrictive umask, a default ACL or a setgid parent left.
/// Whether the mode had to be set again.
fn settle(who: &AsCaller<'_>, pinned: &File, new: New<'_>, mode: Mode) -> Result<bool> {
    let made = fs::fstat(pinned)?;
    let actual = Mode::from_raw_mode(made.st_mode);
    let intended = match new {
        New::Link(_) => return Ok(false),
        // mkdir(2) takes no set-ID bit from the mode asked (`vfs_mkdir`), only
        // SGID from a setgid parent (`inode_init_owner`), and Linux nfsd sets
        // no mode after it. Even a redundant chmod can clear that SGID when
        // the caller is outside its group.
        New::Directory => mode.difference(Mode::SUID | Mode::SGID) | (actual & Mode::SGID),
        New::Special(_) => mode,
    };
    let remode = to_remode(who, actual, intended, made.st_gid)?;
    if remode {
        disk::caller::chmod(who, pinned, intended)?;
    }
    Ok(remode)
}

impl Volume {
    /// Nothing built here is flushed: the flush of the directory it is
    /// published in commits the object and its name in one journal
    /// transaction (ext4 `data=ordered`; a new file has no data yet).
    pub(super) fn build_object(
        &self,
        who: &AsCaller<'_>,
        (parent, dir): (ObjectId, &File),
        name: Option<&[u8]>,
        args: &mut Args<'_, '_>,
    ) -> Outcome {
        match args {
            Args::Create(request) => match name {
                Some(name) if request.plain() => self.make_plain(who, dir, name, request),
                _ => self.build_named(who, (parent, dir), request),
            },
            Args::Open(request) => match name {
                Some(name) if request.plain() => self.create_plain(who, dir, name, request),
                _ => self.build_file(who, dir, request),
            },
            _ => Err(SERVERFAULT.into()),
        }
    }

    fn build_named(
        &self,
        who: &AsCaller<'_>,
        (parent, dir): (ObjectId, &File),
        request: &mut Make<'_, '_>,
    ) -> Outcome {
        let Make { new, attrs, .. } = *request;
        let mode = create_mode(attrs.mode, DEFAULT_MODE);
        let name = staged_name()?;
        self.staging(who, parent, &name)?;
        make(who, dir, new, &name, mode).inspect_err(|_| self.unstaged(&name))?;
        let finished = durable::fault::hit(durable::fault::Point::Created)
            .map_err(Status::from)
            .and_then(|()| self.finish(who, dir, new, &name, attrs, mode));
        match finished {
            Ok((pinned, _)) => Ok(Done::Built {
                entry: pinned.entry(),
                staged: Some(name),
                data: None,
            }),
            Err(status) => {
                let flags = unstage_flags(matches!(new, New::Directory));
                match disk::server::unlink(&AsServer::server(), dir, &name, flags) {
                    Ok(()) => self.unstaged(&name),
                    Err(e) => crate::report::report(format_args!(
                        "a staged object was left for startup: {e}"
                    )),
                }
                Err(status.into())
            }
        }
    }

    fn finish(
        &self,
        who: &AsCaller<'_>,
        dir: &File,
        new: New<'_>,
        name: &[u8],
        attrs: &Attributes,
        mode: Mode,
    ) -> Result<(Pinned, bool)> {
        crate::seam::before_settle();
        let pinned = disk::caller::lookup(who, dir, name, None)?;
        // A process on the host can replace the name: what is fixed up below
        // must be what was asked for.
        if fs::FileType::from_raw_mode(fs::fstat(&pinned)?.st_mode) != new.file_type() {
            return Err(STALE);
        }
        // Before the mode: a chown clears set-ID bits.
        attrs.chown(who, &pinned)?;
        let remoded = settle(who, &pinned, new, mode)?;
        if let Some(times) = attrs
            .times
            .as_ref()
            .filter(|_| !matches!(new, New::Link(_)))
        {
            disk::caller::set_times(who, &pinned, times)?;
        }
        Ok((self.identify(pinned)?, remoded))
    }

    /// A plain CREATE of a directory or symlink: one call makes it under its
    /// name, as the caller and with its mode, so that a server killed here
    /// leaves nothing under another name. The flush of the folder commits
    /// both. What can fail after that takes the name back.
    fn make_plain(
        &self,
        who: &AsCaller<'_>,
        dir: &File,
        name: &[u8],
        request: &Make<'_, '_>,
    ) -> Outcome {
        let Make { new, attrs, .. } = *request;
        let mode = create_mode(attrs.mode, DEFAULT_MODE);
        let server = AsServer::server();
        let flushable = disk::server::flushable(&server, dir)?;
        match make(who, dir, new, name, mode) {
            Ok(()) => {}
            // Something that is not this server's request made the name.
            Err(EXIST) => return Ok(Done::Taken),
            Err(status) => return Err(status.into()),
        }
        let made = match disk::server::lookup(&server, dir, name, None) {
            Ok(made) => made,
            // A name that cannot be looked at cannot be taken back.
            Err(status) => {
                let lost = io::Error::other(format!("status {}", status.0));
                self.writeback.finish(Err(lost))?;
                return Err(status.into());
            }
        };
        let finished = durable::fault::hit(durable::fault::Point::Created)
            .map_err(Status::from)
            .and_then(|()| self.finish(who, dir, new, name, attrs, mode));
        match finished {
            Ok((pinned, remoded)) => {
                // As in `create_plain`: a mode set after the name was made
                // may be in a later transaction, which syncing the object it
                // was set on commits.
                if remoded {
                    self.writeback
                        .sync(&disk::server::flushable(&server, &pinned.file)?)?;
                } else {
                    self.writeback.sync(&flushable)?;
                }
                Ok(Done::Named {
                    entry: pinned.entry(),
                    data: None,
                })
            }
            Err(status) => {
                // A directory is still empty: the CREATE holds its parent
                // alone, so no listing gives out its handle, and a LOOKUP of
                // the name is told DELAY.
                let flags = unstage_flags(matches!(new, New::Directory));
                self.take_back(&flushable, name, &made, flags)?;
                Err(status.into())
            }
        }
    }

    fn build_file(&self, who: &AsCaller<'_>, dir: &File, request: &mut Opening<'_>) -> Outcome {
        let attrs = request.asked;
        let staged = disk::caller::tmpfile(who, dir, unnamed_mode(attrs.mode))?;
        durable::fault::hit(durable::fault::Point::Created)?;
        attrs.chown(who, &staged)?;
        if let Creation::Exclusive(verifier) = request.create {
            let record = Record {
                verifier: *verifier,
                bits: attrs.bits,
            };
            disk::caller::set_mark(who, &staged, &record.name())?;
        }
        if let Some(size) = attrs.size {
            staged.set_len(size)?;
        }
        // O_TMPFILE requires write access. Narrow the data descriptor
        // before applying a final mode that may disallow any later OPEN.
        let narrow = (request.access != 3)
            .then(|| disk::caller::reopen_for(who, &staged, request.access))
            .transpose()?;
        if attrs.mode.is_some() {
            let mode = create_mode(attrs.mode, OWNER_ONLY);
            let made = staged.metadata()?;
            if to_remode(who, Mode::from_raw_mode(made.mode()), mode, made.gid())? {
                disk::caller::fchmod(who, &staged, mode)?;
            }
        }
        if let Some(times) = &attrs.times {
            disk::caller::set_staged_times(who, &staged, times)?;
        }
        let pin = disk::caller::pin_staged(who, &staged)?;
        let pinned = self.identify(pin)?;
        let data = self.data_slots.retain_as(
            narrow.unwrap_or(staged),
            Key::from(&pinned.metadata),
            request.access,
            attrs.mode.is_some_and(|mode| mode & OWNER_WRITE == 0),
        )?;
        Ok(Done::Built {
            entry: pinned.entry(),
            staged: None,
            data: Some(data),
        })
    }

    /// A plain OPEN create: one call makes the file under its name, as the
    /// caller and with its mode, and the flush of the directory commits both.
    /// What can fail after that takes the name back.
    fn create_plain(
        &self,
        who: &AsCaller<'_>,
        dir: &File,
        name: &[u8],
        request: &mut Opening<'_>,
    ) -> Outcome {
        let flushable = disk::server::flushable(&AsServer::server(), dir)?;
        let mode = create_mode(request.asked.mode, OWNER_ONLY);
        crate::seam::before_settle();
        let file = match disk::caller::create_new(who, dir, name, mode, request.access) {
            Ok(file) => file,
            // Something that is not this server's request made the name.
            Err(Errno::EXIST) => return Ok(Done::Taken),
            Err(e) => return Err(e.into()),
        };
        match self.held(who, &file, mode, request) {
            Ok((entry, data, remoded)) => {
                // Syncing the folder commits the journal up to the change that
                // made the name. A mode set after that may be in a later
                // transaction; syncing the file commits up to its mode, and so
                // the name before it.
                self.writeback
                    .sync(if remoded { &file } else { &flushable })?;
                Ok(Done::Named {
                    entry,
                    data: Some(data),
                })
            }
            Err(status) => {
                self.take_back(&flushable, name, &file, AtFlags::empty())?;
                Err(status.into())
            }
        }
    }

    /// The pin and data descriptor of the file [`Self::create_plain`] made.
    fn held(
        &self,
        who: &AsCaller<'_>,
        file: &File,
        mode: Mode,
        request: &Opening<'_>,
    ) -> Result<(Entry<Server>, Arc<data::Descriptor>, bool)> {
        durable::fault::hit(durable::fault::Point::Created)?;
        let pinned = self.identify(disk::caller::pin_staged(who, file)?)?;
        // A directory's default ACL narrows the mode at creation.
        let has = Mode::from_raw_mode(pinned.metadata.mode());
        let remoded = to_remode(who, has, mode, pinned.metadata.gid())?;
        if remoded {
            disk::caller::fchmod(who, file, mode)?;
        }
        let data = self.data_slots.retain_as(
            file.try_clone()?,
            Key::from(&pinned.metadata),
            request.access,
            request.asked.mode.is_some_and(|m| m & OWNER_WRITE == 0),
        )?;
        Ok((pinned.entry(), data, remoded))
    }

    /// Remove `name` if it still shows `file`, so that a failed create leaves
    /// nothing. A name that cannot be taken back fences the export.
    fn take_back(
        &self,
        dir: &File,
        name: &[u8],
        file: &File,
        flags: AtFlags,
    ) -> std::result::Result<(), Failure> {
        let server = AsServer::server();
        let gone = (|| -> io::Result<bool> {
            let made = file.metadata()?;
            let shown = match disk::server::stat(&server, dir, name) {
                Ok(shown) => shown,
                Err(Errno::NOENT) => return Ok(false),
                Err(e) => return Err(e.into()),
            };
            if (shown.st_dev, shown.st_ino) != (made.dev(), made.ino()) {
                return Ok(false);
            }
            disk::server::unlink(&server, dir, name, flags)?;
            Ok(true)
        })();
        match gone {
            Ok(true) => self.writeback.sync(dir),
            Ok(false) => Ok(()),
            Err(e) => self.writeback.finish(Err(e)),
        }
    }

    /// An existing file for an OPEN by name. An exclusive create's replay
    /// makes its first try durable.
    pub(super) fn open_data(
        &self,
        who: &AsCaller<'_>,
        object: &File,
        parent: &File,
        access: u32,
        truncate: bool,
        args: &mut Args<'_, '_>,
    ) -> Outcome {
        let Args::Open(request) = args else {
            return Err(SERVERFAULT.into());
        };
        let metadata = object.metadata()?;
        if !metadata.is_file() {
            return Err(EXIST.into());
        }
        // The access asked for: truncating needs write access, and a client
        // that asked to read only leaves the bytes.
        if truncate && request.access & 2 == 0 {
            return Err(INVAL.into());
        }
        let retry = matches!(request.create, Creation::Exclusive(_));
        let fd = self.open_retained(who, object, access, retry)?;
        if retry {
            self.writeback
                .sync(&disk::server::flushable(&AsServer::server(), parent)?)?;
        }
        if truncate {
            who.run(|| fd.set_len(0))?;
            self.writeback.sync(&fd)?;
        }
        Ok(Done::Opened(fd))
    }

    /// The descriptor of an open made by handle.
    /// A reclaim has the owner's allowance, so a file made with a mode that
    /// admits no writer keeps its open across a restart. Any other open by
    /// handle is the kernel's alone, as an open by name is: the Linux client
    /// leaves open(2)'s permission check to the server.
    pub(super) fn open_file(
        &self,
        who: &AsCaller<'_>,
        pin: &File,
        access: u32,
        reclaim: bool,
    ) -> Outcome {
        Ok(Done::Opened(self.open_retained(who, pin, access, reclaim)?))
    }

    pub(super) fn set_attr(
        &self,
        who: &AsCaller<'_>,
        pin: &File,
        fd: Option<&data::Descriptor>,
        size: bool,
        args: &mut Args<'_, '_>,
    ) -> Outcome {
        let Args::SetAttr(request) = args else {
            return Err(SERVERFAULT.into());
        };
        let attrs = request.attrs;
        let kind = fs::FileType::from_raw_mode(pin.metadata()?.mode());
        let metadata_fd = metadata_descriptor(who, pin, kind, attrs)?;
        // The open's descriptor, or one of this request's own.
        let anonymous = match (size, fd) {
            (true, None) => {
                crate::seam::mid_anonymous_io();
                Some(self.open_for(who, pin, 2, true)?)
            }
            _ => None,
        };
        if let (true, Some(fd)) = (size, fd) {
            self.permit_io(who, pin, fd, Access::Write)?;
        }
        let data = fd.map(|fd| &**fd).or(anonymous.as_ref());
        crate::seam::under_setattr_lock();
        let mutation = apply(
            who,
            pin,
            attrs,
            data,
            metadata_fd.as_ref(),
            &mut request.applied,
        );
        // Flush any successful prefix even if a later attribute failed.
        if request.applied != 0 {
            let access = if attrs.mode.is_some_and(|m| m & 0o400 != 0) {
                1
            } else {
                2
            };
            if let Some(fd) = metadata_fd.as_ref().or(data) {
                self.writeback.sync(fd)?;
            } else if let Ok(fd) = disk::server::open_to_flush(&AsServer::server(), pin, access) {
                // Restoring access from mode 000 allows a file-local sync.
                self.writeback.sync(&fd)?;
            } else {
                // O_PATH has no fsync. The export cannot cross mounts.
                self.writeback.sync_filesystem(&self.root.file)?;
            }
        }
        match mutation {
            Ok(()) => Ok(Done::Ok),
            Err(status) if request.applied == 0 => Err(status.into()),
            Err(status) => {
                request.failed = Some(status);
                Ok(Done::Ok)
            }
        }
    }
}

/// The descriptor a mode or time change goes through; `None` when the object
/// is changed through its pin instead.
fn metadata_descriptor(
    who: &AsCaller<'_>,
    pin: &File,
    kind: fs::FileType,
    attrs: &Attributes,
) -> Result<Option<File>> {
    if attrs.mode.is_none() && attrs.times.is_none() && !attrs.sets_ownership() {
        return Ok(None);
    }
    Ok(match kind {
        fs::FileType::Directory => {
            // Opened to flush the change, and to change the mode through: the
            // change itself is checked against the caller.
            Some(disk::server::flushable(&AsServer::server(), pin)?)
        }
        fs::FileType::RegularFile => match disk::caller::reopen_for(who, pin, 1) {
            Ok(file) => Some(file),
            // An owner can restore permissions even after chmod 000.
            Err(ACCESS) => None,
            Err(e) => return Err(e),
        },
        fs::FileType::Symlink if attrs.mode.is_some() => return Err(crate::status::ATTRNOTSUPP),
        // Never opened: a device or FIFO open can block or act on the device.
        fs::FileType::Fifo
        | fs::FileType::Socket
        | fs::FileType::Symlink
        | fs::FileType::BlockDevice
        | fs::FileType::CharacterDevice => None,
        fs::FileType::Unknown => return Err(WRONG_TYPE),
    })
}

// RFC 8881 §18.30.3: attrsset names what "was successfully set". The kernel's
// rules are the export's: a setgid it drops for a non-member stays dropped.
fn apply_mode(who: &AsCaller<'_>, pin: &File, mode: u32, metadata_fd: Option<&File>) -> Result<()> {
    let bits = Mode::from_bits_truncate(mode);
    match metadata_fd {
        Some(fd) => disk::caller::fchmod(who, fd, bits)?,
        None => disk::caller::chmod(who, pin, bits)?,
    }
    Ok(())
}

/// Apply in order, recording each that took effect so a failure partway
/// reports the successful prefix (§18.30.3).
fn apply(
    who: &AsCaller<'_>,
    pin: &File,
    attrs: &Attributes,
    data: Option<&File>,
    metadata_fd: Option<&File>,
    applied: &mut u128,
) -> Result<()> {
    if let (Some(len), Some(fd)) = (attrs.size, data) {
        who.run(|| fd.set_len(len))?;
        *applied |= Attribute::Size.bit();
    }
    // Size, owner, mode, times: a chown clears set-ID bits the mode then sets.
    if attrs.sets_ownership() {
        attrs.chown(who, pin)?;
        *applied |= attrs.bits & OWNERSHIP;
    }
    if let Some(mode) = attrs.mode {
        apply_mode(who, pin, mode, metadata_fd)?;
        *applied |= Attribute::Mode.bit();
    }
    if let Some(times) = &attrs.times {
        // Truncation changes mtime, so apply explicit times last. The pinned
        // O_PATH descriptor also names the symlink itself.
        disk::caller::set_times(who, pin, times)?;
        *applied |= attrs.bits & SET_TIMES;
    }
    Ok(())
}

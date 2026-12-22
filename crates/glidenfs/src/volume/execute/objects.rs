//! Objects: built where no name shows them, opened and given attributes.

use super::*;
use crate::status::{ACCESS, EXIST, INVAL, PERM};
use attributes::{Attributes, SET_TIMES, check_directory_mode, chmod_pinned};
use creation::{Creation, Record};
use glidenfs_state::STAGED_PREFIX;

/// CREATE never grants set-ID bits; SETATTR does (`apply_mode`).
const CREATE_MODE_BITS: u32 = 0o1777;
/// The mode of an object whose creator named none.
const DEFAULT_MODE: u32 = 0o700;

/// What CREATE makes.
#[derive(Clone, Copy)]
pub(crate) enum New<'a> {
    Directory,
    Link(&'a [u8]),
    Special(fs::FileType),
}

/// CREATE's own arguments, and what it made.
pub(crate) struct Make<'r, 'a> {
    pub(crate) new: New<'a>,
    pub(crate) attrs: &'r Attributes,
    /// The object built, for its route.
    pub(crate) made: Option<(ObjectId, u64)>,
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
    pub(crate) made: Option<(ObjectId, u64)>,
}

impl Opening<'_> {
    /// Check what the name shows against the createhow (`found` is `None` for
    /// a file not there yet). `Some` is a refusal of this target.
    pub(super) fn look(
        &mut self,
        dir: &File,
        found: Option<&Pinned>,
        max_file_size: u64,
    ) -> Result<Option<glidenfs_state::Status>> {
        if self.first && found.is_none() && !matches!(self.create, Creation::Existing) {
            fs::accessat(
                dir,
                c".",
                fs::Access::WRITE_OK | fs::Access::EXEC_OK,
                AtFlags::EACCESS,
            )?;
        }
        let mut attrset = self.asked.bits;
        if let Some(found) = found {
            match self.create.existing(found, self.asked) {
                Ok(bits) => {
                    if self.first {
                        drop(regular(&found.file, self.access)?);
                    }
                    attrset = bits;
                }
                Err(EXIST) => return Ok(Some(glidenfs_state::Status::Exist)),
                Err(e) => return Err(e),
            }
        }
        if found.is_some() || !matches!(self.create, Creation::Existing) {
            (self.fits)(attrset)?;
            self.asked.check_size(max_file_size)?;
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

/// A directory opened so that it can be flushed: a pin cannot.
pub(crate) fn readable(dir: &File) -> Result<File> {
    Ok(File::from(fs::openat2(
        dir,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        RESOLVE,
    )?))
}

pub(super) fn unstage_flags(directory: bool) -> AtFlags {
    if directory {
        AtFlags::REMOVEDIR
    } else {
        AtFlags::empty()
    }
}

fn staged_name() -> Result<Vec<u8>> {
    let mut name = STAGED_PREFIX.to_vec();
    name.extend_from_slice(format!("{:016x}", u64::from_be_bytes(random()?)).as_bytes());
    Ok(name)
}

fn create_mode(asked: Option<u32>) -> Mode {
    Mode::from_bits_truncate(asked.unwrap_or(DEFAULT_MODE) & CREATE_MODE_BITS)
}

/// Make the object under its private name.
fn make(dir: &File, new: New<'_>, name: &[u8], mode: Mode) -> Result<()> {
    match new {
        New::Directory => {
            check_directory_mode(mode.bits())?;
            fs::mkdirat(dir, name, mode)?;
        }
        New::Link(target) => fs::symlinkat(target, dir, name)?,
        New::Special(kind) => fs::mknodat(dir, name, kind, mode, 0)?,
    }
    Ok(())
}

/// What a restrictive umask or a setgid parent left to correct.
fn settle(pinned: &File, new: New<'_>, mode: Mode) -> Result<()> {
    let actual = Mode::from_raw_mode(fs::fstat(pinned)?.st_mode);
    match new {
        New::Link(_) => {}
        // mkdir inherits SGID. Even a redundant chmod can clear it when the
        // caller is outside that group.
        New::Directory => {
            let intended = mode | (actual & Mode::SGID);
            if actual != intended {
                chmod_pinned(pinned, intended)?;
            }
        }
        New::Special(_) => {
            if actual != mode {
                chmod_pinned(pinned, mode)?;
            }
        }
    }
    Ok(())
}

impl Volume {
    /// Nothing built here is flushed: the flush of the directory it is
    /// published in commits the object and its name in one journal
    /// transaction (ext4 `data=ordered`; a new file has no data yet).
    pub(super) fn build_object(&self, dir: &File, args: &mut Args<'_, '_>) -> Outcome {
        match args {
            Args::Create(request) => self.build_named(dir, request),
            Args::Open(request) => self.build_file(dir, request),
            _ => Err(SERVERFAULT.into()),
        }
    }

    fn build_named(&self, dir: &File, request: &mut Make<'_, '_>) -> Outcome {
        let Make { new, attrs, .. } = *request;
        attrs.check_parent(dir)?;
        let mode = create_mode(attrs.mode);
        let name = staged_name()?;
        make(dir, new, &name, mode)?;
        let finished = durable::fault::hit(durable::fault::Point::Created)
            .map_err(Status::from)
            .and_then(|()| self.finish(dir, new, &name, attrs, mode));
        match finished {
            Ok(pinned) => {
                request.made = Some((pinned.id, pinned.metadata.ino()));
                Ok(Done::Built {
                    entry: pinned.entry(),
                    staged: Some(name),
                    data: None,
                })
            }
            Err(status) => {
                let flags = unstage_flags(matches!(new, New::Directory));
                if let Err(e) = fs::unlinkat(dir, &name[..], flags) {
                    crate::report::report(format_args!(
                        "a staged object was left for startup: {e}"
                    ));
                }
                Err(status.into())
            }
        }
    }

    fn finish(
        &self,
        dir: &File,
        new: New<'_>,
        name: &[u8],
        attrs: &Attributes,
        mode: Mode,
    ) -> Result<Pinned> {
        #[cfg(test)]
        crate::nfs::seam::before_settle();
        let pinned = Self::child_descriptor(dir, name, None)?;
        attrs.check_ownership(&pinned)?;
        if let New::Special(kind) = new
            && fs::FileType::from_raw_mode(fs::fstat(&pinned)?.st_mode) != kind
        {
            return Err(STALE);
        }
        settle(&pinned, new, mode)?;
        if let Some(times) = attrs
            .times
            .as_ref()
            .filter(|_| !matches!(new, New::Link(_)))
        {
            fs::utimensat(
                &pinned,
                c"",
                times,
                AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
            )?;
        }
        self.identify(pinned)
    }

    fn build_file(&self, dir: &File, request: &mut Opening<'_>) -> Outcome {
        let attrs = request.asked;
        let staged = File::from(fs::openat2(
            dir,
            c".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
            RESOLVE,
        )?);
        durable::fault::hit(durable::fault::Point::Created)?;
        attrs.check_ownership(&staged)?;
        if let Creation::Exclusive(verifier) = request.create {
            let record = Record {
                verifier: *verifier,
                bits: attrs.bits,
            };
            fs::fsetxattr(&staged, record.name(), &[], fs::XattrFlags::CREATE)?;
        }
        if let Some(size) = attrs.size {
            staged.set_len(size)?;
        }
        // O_TMPFILE requires write access. Narrow the data descriptor
        // before applying a final mode that may disallow any later OPEN.
        let narrow = (request.access != 3)
            .then(|| reopen_file(&staged, request.access))
            .transpose()?;
        if let Some(mode) = attrs.mode {
            fs::fchmod(&staged, Mode::from_bits_truncate(mode))?;
        }
        if let Some(times) = &attrs.times {
            fs::futimens(&staged, times)?;
        }
        let pin = File::from(fs::openat(
            fs::CWD,
            format!("/proc/self/fd/{}", staged.as_raw_fd()),
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let pinned = self.identify(pin)?;
        request.made = Some((pinned.id, pinned.metadata.ino()));
        let data = self.data_slots.retain(
            narrow.unwrap_or(staged),
            Key::from(&pinned.metadata),
            request.access,
        )?;
        Ok(Done::Built {
            entry: pinned.entry(),
            staged: None,
            data: Some(data),
        })
    }

    /// An existing file for an OPEN by name. An exclusive create's replay
    /// makes its first try durable.
    pub(super) fn open_data(
        &self,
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
        let file = regular(object, access)?;
        let fd = self.data_slots.retain(file, Key::from(&metadata), access)?;
        if matches!(request.create, Creation::Exclusive(_)) {
            self.writeback.sync(&readable(parent)?)?;
        }
        if truncate {
            fd.set_len(0)?;
            self.writeback.sync(&fd)?;
        }
        Ok(Done::Opened(fd))
    }

    /// The descriptor of an open made by handle.
    pub(super) fn open_file(&self, pin: &File, access: u32) -> Outcome {
        let metadata = pin.metadata()?;
        let file = regular(pin, access)?;
        let fd = self.data_slots.retain(file, Key::from(&metadata), access)?;
        Ok(Done::Opened(fd))
    }

    pub(super) fn set_attr(
        &self,
        pin: &File,
        fd: Option<&data::Descriptor>,
        size: bool,
        args: &mut Args<'_, '_>,
    ) -> Outcome {
        let Args::SetAttr(request) = args else {
            return Err(SERVERFAULT.into());
        };
        let attrs = request.attrs;
        attrs.check_ownership(pin)?;
        let kind = fs::FileType::from_raw_mode(pin.metadata()?.mode());
        let metadata_fd = metadata_descriptor(pin, kind, attrs)?;
        // The open's descriptor, or one of this request's own.
        let anonymous = match (size, fd) {
            (true, None) => {
                #[cfg(test)]
                crate::nfs::seam::mid_anonymous_io();
                Some(regular(pin, 2)?)
            }
            _ => None,
        };
        let data = fd.map(|fd| &**fd).or(anonymous.as_ref());
        #[cfg(test)]
        crate::nfs::seam::under_setattr_lock();
        let mutation = apply(pin, attrs, data, metadata_fd.as_ref(), &mut request.applied);
        // Flush any successful prefix even if a later attribute failed.
        if request.applied != 0 {
            let access = if attrs.mode.is_some_and(|m| m & 0o400 != 0) {
                1
            } else {
                2
            };
            if let Some(fd) = metadata_fd.as_ref().or(data) {
                self.writeback.sync(fd)?;
            } else if let Ok(fd) = regular(pin, access) {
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
fn metadata_descriptor(pin: &File, kind: fs::FileType, attrs: &Attributes) -> Result<Option<File>> {
    if attrs.mode.is_none() && attrs.times.is_none() {
        return Ok(None);
    }
    Ok(match kind {
        fs::FileType::Directory => {
            if let Some(mode) = attrs.mode {
                check_directory_mode(mode)?;
            }
            Some(readable(pin)?)
        }
        fs::FileType::RegularFile => match reopen_file(pin, 1) {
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

// RFC 8881 §18.30.3: attrsset names what "was successfully set". The host can
// drop set-ID bits (a non-member of the group loses setgid) or refuse them, so
// the mode is read back; anything but the requested value restores the old mode
// and answers PERM (§6.2.4 MODE4_SUID/SGID), which keeps SETATTR atomic and
// never lists a mode that was not set.
fn apply_mode(pin: &File, mode: u32, metadata_fd: Option<&File>) -> Result<bool> {
    /// The permission, set-ID and sticky bits of st_mode (RFC 8881 §6.2.4).
    const MODE_BITS: u32 = 0o7777;
    let chmod = |bits: u32| -> Result<()> {
        let bits = Mode::from_bits_truncate(bits);
        match metadata_fd {
            Some(fd) => fs::fchmod(fd, bits)?,
            None => chmod_pinned(pin, bits)?,
        }
        Ok(())
    };
    let read = || -> Result<u32> {
        let stat = fs::fstat(metadata_fd.unwrap_or(pin))?;
        Ok(stat.st_mode & MODE_BITS)
    };
    let old = read()?;
    chmod(mode)?;
    if read()? == mode {
        return Ok(true);
    }
    chmod(old)?;
    Ok(false)
}

/// Apply in order, recording each that took effect so a failure partway
/// reports the successful prefix (§18.30.3).
fn apply(
    pin: &File,
    attrs: &Attributes,
    data: Option<&File>,
    metadata_fd: Option<&File>,
    applied: &mut u128,
) -> Result<()> {
    if let (Some(len), Some(fd)) = (attrs.size, data) {
        fd.set_len(len)?;
        *applied |= Attribute::Size.bit();
    }
    if let Some(mode) = attrs.mode {
        if !apply_mode(pin, mode, metadata_fd)? {
            return Err(PERM);
        }
        *applied |= Attribute::Mode.bit();
    }
    if let Some(times) = &attrs.times {
        // Truncation changes mtime, so apply explicit times last. The pinned
        // O_PATH descriptor also names the symlink itself.
        fs::utimensat(
            pin,
            c"",
            times,
            AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
        )?;
        *applied |= attrs.bits & SET_TIMES;
    }
    Ok(())
}

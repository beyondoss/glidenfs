//! Directory mutations. Take both directory locks in handle order for rename.
use super::*;
use crate::nfs::Budget;
use crate::status::{
    ACCESS, ATTRNOTSUPP, BADOWNER, BADTYPE, FBIG, INVAL, ISDIR, NO_FH, NOENT, NOTDIR, NOTSUPP,
    PERM, ROFS, STALE, WRONG_TYPE, XDEV,
};

/// Largest linktext this server decodes for CREATE of a symlink.
pub(super) const LINK_LIMIT: usize = 4096;

enum Create<'a> {
    Directory,
    Link(&'a [u8]),
    Special(fs::FileType),
}

// Both startup scans need to list and traverse every directory as its owner.
/// The permission, set-ID and sticky bits of st_mode (RFC 8881 §6.2.4).
const MODE_BITS: u32 = 0o7777;

fn check_directory_mode(mode: u32) -> Result<()> {
    if mode & 0o500 != 0o500 {
        return Err(ACCESS);
    }
    Ok(())
}

// Only for pinned non-symlinks. O_PATH cannot be passed to fchmod, and
// opening a FIFO or socket for data is never part of a metadata update.
fn chmod_pinned(file: &File, mode: Mode) -> io::Result<()> {
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    fs::chmodat(fs::CWD, path, mode, AtFlags::empty()).map_err(Into::into)
}

#[derive(Default, Clone)]
pub(super) struct Attributes {
    pub(super) mode: Option<u32>,
    pub size: Option<u64>,
    pub bits: u128,
    owner: Option<u32>,
    group: Option<u32>,
    pub(super) times: Option<fs::Timestamps>,
}

const SET_TIMES: u128 = (1 << 48) | (1 << 54);
const OMIT: fs::Timespec = fs::Timespec {
    tv_sec: 0,
    tv_nsec: fs::UTIME_OMIT,
};

// RFC 8881 §§3.3.1–3.3.3. Only the server may supply utimensat sentinels.
fn set_time(x: &mut Input<'_>) -> Result<fs::Timespec> {
    match x.word()? {
        0 => Ok(fs::Timespec {
            tv_sec: 0,
            tv_nsec: fs::UTIME_NOW,
        }),
        1 => {
            let tv_sec = i64::from_be_bytes(x.fixed()?);
            let nanos = x.word()?;
            if nanos >= 1_000_000_000 {
                return Err(INVAL);
            }
            Ok(fs::Timespec {
                tv_sec,
                tv_nsec: i64::from(nanos),
            })
        }
        _ => Err(BAD_XDR),
    }
}

// RFC 8881 §5.9. Use canonical decimal and exclude the POSIX
// "leave unchanged" sentinel.
fn local_id(name: &[u8]) -> Result<u32> {
    std::str::from_utf8(name)
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&id| id != u32::MAX && rustix::path::DecInt::new(id).as_bytes() == name)
        .ok_or(BADOWNER) // BADOWNER
}

impl Attributes {
    // The export permits keeping assigned identities, never transferring
    // ownership. Check the pinned inode before any size or mode mutation.
    pub(super) fn check_ownership(&self, file: &File) -> Result<()> {
        if self.owner.is_none() && self.group.is_none() {
            return Ok(());
        }
        // RFC 8881 §18.30.4: succeed when the value equals the current one.
        let m = file.metadata()?;
        if self.owner.is_some_and(|id| id != m.uid()) || self.group.is_some_and(|id| id != m.gid())
        {
            return Err(PERM); // PERM
        }
        Ok(())
    }

    // CREATE publishes immediately. Reject unauthorized requests first.
    // A setgid directory passes its group to newly created children.
    fn check_parent(&self, dir: &File) -> Result<()> {
        if self
            .owner
            .is_some_and(|id| id != rustix::process::geteuid().as_raw())
        {
            return Err(PERM);
        }
        if let Some(group) = self.group {
            let m = dir.metadata()?;
            let inherited = if m.mode() & 0o2000 != 0 {
                m.gid()
            } else {
                rustix::process::getegid().as_raw()
            };
            if group != inherited {
                return Err(PERM);
            }
        }
        Ok(())
    }

    pub(super) fn check_size(&self, maximum: u64) -> Result<()> {
        if self.size.is_some_and(|len| len > maximum) {
            return Err(FBIG); // NFS4ERR_FBIG
        }
        Ok(())
    }

    pub(super) fn for_create(x: &mut Input<'_>) -> Result<Self> {
        let bits = attrs::mask(x)?;
        // RFC 8881 §18.4.3: createattrs may carry any writable attribute, and
        // time_access_set/time_modify_set are writable (Table 5). Only
        // mode_set_masked (§5.8.2.46 / 6.2.5) is SETATTR-only.
        if bits & (1 << 74) != 0 {
            return Err(INVAL);
        }
        Self::parse(bits, x)
    }

    pub(super) fn for_setattr(x: &mut Input<'_>) -> Result<Self> {
        let bits = attrs::mask(x)?;
        if bits & (1 << 74) != 0 && bits & (1 << 33) != 0 {
            return Err(INVAL);
        }
        Self::parse(bits, x)
    }

    pub(super) fn parse(bits: u128, x: &mut Input<'_>) -> Result<Self> {
        let mut a = Input(x.opaque(4096)?);
        let mut result = Self {
            bits,
            ..Default::default()
        };
        let mut left = bits;
        while left != 0 {
            let bit = left.trailing_zeros();
            left &= left - 1;
            match bit {
                // RFC 8881 §§5.5-5.7. A get-only attribute is invalid even
                // when this export does not advertise the attribute.
                0..=3
                | 5..=11
                | 13
                | 15..=24
                | 26..=31
                | 34
                | 35
                | 38..=45
                | 47
                | 51..=53
                | 55..=57
                | 60..=62
                | 64..=69
                | 71
                | 75
                | 76 => return Err(INVAL),
                4 => result.size = Some(a.quad()?),
                33 => {
                    let mode = a.word()?;
                    if mode & !0o7777 != 0 {
                        return Err(INVAL);
                    }
                    // RFC 8881 §6.2.4 defines MODE4_SUID and MODE4_SGID; the apply
                    // step reads the mode back (see `apply_mode`).
                    result.mode = Some(mode);
                }
                36 => result.owner = Some(local_id(a.opaque(usize::MAX)?)?),
                37 => result.group = Some(local_id(a.opaque(usize::MAX)?)?),
                48 | 54 => {
                    let times = result.times.get_or_insert(fs::Timestamps {
                        last_access: OMIT,
                        last_modification: OMIT,
                    });
                    if bit == 48 {
                        times.last_access = set_time(&mut a)?;
                    } else {
                        times.last_modification = set_time(&mut a)?;
                    }
                }
                74 => {
                    // Validate both words even where the mask selects no bits.
                    let value = a.word()?;
                    let mask = a.word()?;
                    if (value | mask) & !0o7777 != 0 {
                        return Err(INVAL);
                    }
                    return Err(ATTRNOTSUPP); // valid but not advertised
                }
                _ => {
                    #[cfg(debug_assertions)]
                    crate::server::report(format_args!("unsupported attribute {bit}"));
                    return Err(ATTRNOTSUPP);
                }
            }
        }
        a.end()?;
        Ok(result)
    }
}
impl Files<'_> {
    // The descriptor a mode or time change goes through; None when the node
    // is changed through its pinned O_PATH handle instead.
    fn metadata_fd(node: &Arc<Node>, a: &Attributes) -> Result<Option<File>> {
        Ok(if a.mode.is_some() || a.times.is_some() {
            match node.kind {
                fs::FileType::Directory => {
                    if let Some(mode) = a.mode {
                        check_directory_mode(mode)?;
                    }
                    Some(node.directory()?)
                }
                fs::FileType::RegularFile => match reopen(node, 1) {
                    Ok(file) => Some(file),
                    // An owner can restore permissions even after chmod 000.
                    Err(ACCESS) => None,
                    Err(e) => return Err(e),
                },
                fs::FileType::Symlink if a.mode.is_some() => return Err(ATTRNOTSUPP),
                fs::FileType::Fifo | fs::FileType::Socket | fs::FileType::Symlink => None,
                fs::FileType::BlockDevice | fs::FileType::CharacterDevice if a.mode.is_none() => {
                    None
                }
                _ => return Err(WRONG_TYPE),
            }
        } else {
            None
        })
    }

    // RFC 8881 §18.30.3: attrsset names what "was successfully set". The host
    // can drop set-ID bits (a non-member of the group loses setgid) or refuse
    // them, so the mode is read back; anything but the requested value
    // restores the old mode and answers PERM (§6.2.4 MODE4_SUID/SGID), which
    // keeps SETATTR atomic and never lists a mode that was not set.
    fn apply_mode(node: &Node, mode: u32, metadata_fd: Option<&File>) -> io::Result<bool> {
        let chmod = |bits: u32| -> io::Result<()> {
            let bits = Mode::from_bits_truncate(bits);
            match metadata_fd {
                Some(fd) => fs::fchmod(fd, bits).map_err(Into::into),
                None => chmod_pinned(&node.file, bits),
            }
        };
        let read = || -> io::Result<u32> {
            let stat = match metadata_fd {
                Some(fd) => fs::fstat(fd)?,
                None => fs::fstat(&node.file)?,
            };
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

    // Apply the attributes in order, recording each one that took effect so a
    // failure partway reports the successful prefix (RFC 8881 18.30.3).
    fn apply_setattrs(
        node: &Arc<Node>,
        a: &Attributes,
        data_fd: Option<&File>,
        metadata_fd: Option<&File>,
        applied: &mut u128,
    ) -> Result<()> {
        if let (Some(len), Some(fd)) = (a.size, data_fd) {
            node.modify(|| fd.set_len(len))?;
            *applied |= 1 << 4;
        }
        if let Some(mode) = a.mode {
            let mut honoured = false;
            node.modify(|| {
                honoured = Self::apply_mode(node, mode, metadata_fd)?;
                Ok(())
            })?;
            if !honoured {
                return Err(PERM);
            }
            *applied |= 1 << 33;
        }
        if let Some(times) = &a.times {
            // Truncation changes mtime, so apply explicit times last.
            // The pinned O_PATH descriptor also names the symlink itself.
            node.modify(|| {
                fs::utimensat(
                    &node.file,
                    c"",
                    times,
                    AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
                )
                .map_err(Into::into)
            })?;
            *applied |= a.bits & SET_TIMES;
        }
        Ok(())
    }

    pub(super) fn setattrs(
        &self,
        args: &args::SetattrArgs,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let node = self.node()?;
        let a = args.attrs.as_ref().map_err(|e| *e)?;
        budget.setattr(a.bits)?;
        // Validate before any mode change. SETATTR's error set includes
        // WRONG_TYPE, but neither ISDIR nor SYMLINK (RFC 8881 §15.2).
        if a.size.is_some() && node.kind != fs::FileType::RegularFile {
            return Err(WRONG_TYPE);
        }
        a.check_size(self.volume.max_file_size)?;
        let _guard = lock(&node.namespace)?;
        a.check_ownership(&node.file)?;
        let mut applied = 0;
        let metadata_fd = Self::metadata_fd(&node, a)?;
        let data_fd = a.size.map(|_| self.fd(args.stateid, 2)).transpose()?;
        let _barrier = node.barrier(&self.volume.writeback)?;
        let mutation = Self::apply_setattrs(
            &node,
            a,
            data_fd.as_deref(),
            metadata_fd.as_ref(),
            &mut applied,
        );
        attrs::bitmap(out, if mutation.is_ok() { a.bits } else { applied })?;
        // Sync any successful prefix even if a subsequent attribute failed.
        if applied != 0 {
            let access = if a.mode.is_some_and(|m| m & 0o400 != 0) {
                1
            } else {
                2
            };
            if let Some(fd) = metadata_fd.as_ref().or(data_fd.as_deref()) {
                self.volume.writeback.sync(fd)?;
            } else if node.kind == fs::FileType::RegularFile
                && let Ok(fd) = reopen(&node, access)
            {
                // Restoring access from mode 000 allows a file-local sync.
                self.volume.writeback.sync(&fd)?;
            } else {
                // O_PATH has no fsync. The export cannot cross mounts.
                self.volume
                    .writeback
                    .sync_filesystem(&self.volume.root.file)?;
            }
        }
        mutation
    }
    // Make a freshly created object match what was asked, then make that durable:
    // mkdir inherits SGID, and a restrictive umask can mask requested bits.
    fn settle_created(
        &self,
        target: &Create<'_>,
        dir: &Arc<Node>,
        name: &[u8],
        child: &File,
        parent: &File,
        mode: Mode,
    ) -> Result<()> {
        if matches!(target, Create::Directory) {
            let fd = fs::openat2(
                &dir.file,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
                RESOLVE,
            )?;
            // mkdir inherits SGID from a setgid parent. Even a redundant
            // chmod can clear it when the caller is outside that group.
            let actual = Mode::from_raw_mode(fs::fstat(&fd)?.st_mode);
            let intended = mode | (actual & Mode::SGID);
            if actual != intended {
                fs::fchmod(&fd, intended)?;
            }
            self.volume.writeback.sync(&File::from(fd))?;
        } else if let Create::Special(kind) = *target {
            let stat = fs::fstat(child)?;
            if fs::FileType::from_raw_mode(stat.st_mode) != kind {
                return Err(STALE);
            }
            if Mode::from_raw_mode(stat.st_mode) != mode {
                // A restrictive umask can mask requested bits. Correct the
                // pinned inode without opening a FIFO or socket for I/O.
                chmod_pinned(child, mode)?;
                // O_PATH cannot be fsynced. The chmod can be in a later
                // transaction than the directory entry.
                self.volume.writeback.sync_filesystem(parent)?;
            }
        }
        Ok(())
    }

    pub(super) fn create(
        &mut self,
        args: &args::CreateArgs<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let target = match args.kind {
            2 => Create::Directory,
            5 => Create::Link(args.link),
            6 => Create::Special(fs::FileType::Socket),
            7 => Create::Special(fs::FileType::Fifo),
            _ => return Err(BADTYPE), // NFS4ERR_BADTYPE, including devices
        };
        let name = component(args.name)?;
        let a = args.attrs.as_ref().map_err(|e| *e)?;
        if a.size.is_some() {
            return Err(INVAL);
        }
        let applied = if matches!(target, Create::Link(_)) {
            0
        } else {
            a.bits
        };
        budget.create(applied)?;
        let dir = self.node()?;
        let _guard = lock(&dir.namespace)?;
        let before = dir.change()?;
        let parent = dir.directory()?;
        a.check_parent(&parent)?;
        let slot = self.volume.reserve_slot()?;
        // CREATE never grants set-ID privileges; SETATTR does (`apply_mode`).
        let mode = Mode::from_bits_truncate(a.mode.unwrap_or(0o700) & 0o1777);
        self.volume.publish(&dir, name, || {
            mutate_namespace([&dir], || {
                match target {
                    Create::Link(target) => fs::symlinkat(target, &dir.file, name)?,
                    Create::Directory => {
                        check_directory_mode(mode.bits())?;
                        fs::mkdirat(&dir.file, name, mode)?;
                    }
                    Create::Special(kind) => fs::mknodat(&dir.file, name, kind, mode, 0)?,
                }
                Ok(())
            })
        })?;
        let child = Volume::child_descriptor(&dir, name)?;
        a.check_ownership(&child)?;
        if let Some(times) = a.times.as_ref().filter(|_| applied != 0) {
            fs::utimensat(
                &child,
                c"",
                times,
                AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
            )?;
        }
        self.settle_created(&target, &dir, name, &child, &parent, mode)?;
        self.volume.writeback.sync(&parent)?;
        self.set(Handle::Real(
            self.volume
                .pin(child, cache::Source::Created(&dir, name, slot))?,
        ));
        change_info(out, before, dir.change()?);
        attrs::bitmap(out, applied)
    }
    // LINK and RENAME require both handles to be in the same filesystem
    // (RFC 8881 §§18.9.4, 18.26.4). The pseudoroot has its own fsid.
    fn namespace_pair(&self) -> Result<(Arc<Node>, Arc<Node>)> {
        let (saved, _) = self.saved.as_ref().ok_or(NO_FH)?;
        match (saved, self.handle()?) {
            (Handle::Real(source), Handle::Real(target)) => Ok((source.clone(), target.clone())),
            (Handle::Pseudo, Handle::Pseudo) => Err(ROFS),
            _ => Err(XDEV),
        }
    }
    pub(super) fn remove(&mut self, name: &[u8], out: &mut Output, budget: Budget) -> Result<()> {
        let name = component(name)?;
        budget.check(20)?;
        let dir = self.node()?;
        let _guard = lock(&dir.namespace)?;
        let before = dir.change()?;
        let child = self.volume.open_child(&dir, name)?;
        let parent = dir.directory()?;
        let barrier = child.barrier(&self.volume.writeback)?;
        mutate_namespace([&dir, &child], || {
            child.remove_link(|directory| {
                let flags = if directory {
                    AtFlags::REMOVEDIR
                } else {
                    AtFlags::empty()
                };
                fs::unlinkat(&dir.file, name, flags)
            })?;
            self.volume.after_effect("REMOVE", [&*child], || {
                durable::fault::hit(durable::fault::Point::Unlinked)?;
                lock(&self.volume.handles)?
                    .catalog
                    .unlink(&child, &dir, name)
            });
            Ok(())
        })?;
        drop(barrier);
        self.volume.retire(&child)?;
        self.volume.writeback.sync(&parent)?;
        change_info(out, before, dir.change()?);
        Ok(())
    }
    pub(super) fn rename(
        &self,
        (old, new): (&[u8], &[u8]),
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let old = component(old)?;
        let new = component(new)?;
        budget.check(40)?;
        let (source, dest) = self.namespace_pair()?;
        let (first, second) = if source.id < dest.id {
            (&source, &dest)
        } else {
            (&dest, &source)
        };
        let _first = lock(&first.namespace)?;
        let _second = if Arc::ptr_eq(first, second) {
            None
        } else {
            Some(lock(&second.namespace)?)
        };
        let a = source.change()?;
        let b = dest.change()?;
        let replaced = match self.volume.open_child(&dest, new) {
            Ok(node) => Some(node),
            Err(NOENT) => None,
            Err(e) => return Err(e),
        };
        let to = dest.directory()?;
        let from = if Arc::ptr_eq(&source, &dest) {
            None
        } else {
            Some(source.directory()?)
        };
        let moved = self.volume.open_child(&source, old)?;
        if replaced
            .as_ref()
            .is_some_and(|node| Arc::ptr_eq(node, &moved))
        {
            // POSIX rename of two names for the same inode is a no-op.
            fs::renameat(&source.file, old, &dest.file, new)?;
        } else {
            let target = replaced.as_ref().unwrap_or(&moved);
            let barrier = replaced
                .as_ref()
                .map(|victim| victim.barrier(&self.volume.writeback))
                .transpose()?;
            mutate_namespace([&source, &dest, &moved, target], || {
                // Both parent handles are directories and each name is a
                // single component. These errors describe an incompatible
                // replacement, which RFC 8881 §18.26.3 maps to EXIST.
                let rename = || {
                    use rustix::io::Errno;
                    fs::renameat(&source.file, old, &dest.file, new).map_err(|e| match e {
                        Errno::ISDIR | Errno::NOTDIR | Errno::NOTEMPTY => Errno::EXIST,
                        other => other,
                    })
                };
                match &replaced {
                    Some(victim) => victim.remove_link(|_| rename())?,
                    None => rename()?,
                }
                self.volume.after_effect(
                    "RENAME",
                    [&*moved].into_iter().chain(replaced.as_deref()),
                    || {
                        durable::fault::hit(durable::fault::Point::Renamed)?;
                        let mut handles = lock(&self.volume.handles)?;
                        if let Some(victim) = &replaced {
                            handles.catalog.unlink(victim, &dest, new)?;
                        }
                        handles.catalog.unlink(&moved, &source, old)?;
                        handles.catalog.remember(
                            &moved.id,
                            moved.key.1,
                            cache::Route::new(&dest.id, new),
                        )
                    },
                );
                Ok(())
            })?;
            drop(barrier);
            if let Some(node) = replaced {
                self.volume.retire(&node)?;
            }
        }
        self.volume.writeback.sync(&to)?;
        if let Some(from) = from {
            self.volume.writeback.sync(&from)?;
        }
        change_info(out, a, source.change()?);
        change_info(out, b, dest.change()?);
        Ok(())
    }
    pub(super) fn link(&self, name: &[u8], out: &mut Output, budget: Budget) -> Result<()> {
        let name = component(name)?;
        budget.check(20)?;
        let (file, dir) = self.namespace_pair()?;
        dir.directory_or(NOTDIR)?;
        if file.kind == fs::FileType::Directory {
            return Err(ISDIR);
        }
        // linkat through the pinned descriptor follows a symlink, so a link to
        // the symlink itself cannot be made without CAP_DAC_READ_SEARCH.
        if file.kind == fs::FileType::Symlink {
            return Err(NOTSUPP);
        }
        let _guard = lock(&dir.namespace)?;
        let before = dir.change()?;
        let path = format!("/proc/self/fd/{}", file.file.as_raw_fd());
        let parent = dir.directory()?;
        self.volume.publish(&dir, name, || {
            mutate_namespace([&dir, &file], || {
                // The source is held, so ENOENT here means its last name is gone:
                // the object no longer exists (RFC 8881 §15.1.2.7).
                fs::linkat(fs::CWD, path, &dir.file, name, AtFlags::SYMLINK_FOLLOW).map_err(
                    |e| {
                        if e == rustix::io::Errno::NOENT {
                            STALE
                        } else {
                            Status::from(e)
                        }
                    },
                )?;
                self.volume.after_effect("LINK", [&*file], || {
                    durable::fault::hit(durable::fault::Point::Linked)?;
                    self.volume.remember(&file, &dir, name)
                });
                Ok(())
            })
        })?;
        self.volume.writeback.sync(&parent)?;
        change_info(out, before, dir.change()?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{ATTRNOTSUPP, BADOWNER, FBIG, INVAL, NO_FH, PERM, ROFS};

    // Linux ext4 and tmpfs validate SEEK_SET against the regular file
    // offset limit without growing the inode or allocating any data.
    // RFC 8881 §18.30.4: SETATTR owner equal to the current owner SHOULD
    // succeed even when the server does not own the file; a change is PERM.
    #[test]
    fn setting_the_current_owner_on_a_foreign_file_is_a_no_op() -> Result<()> {
        let dir =
            std::env::temp_dir().join(format!("glidenfs-own-{:x}", u64::from_be_bytes(random()?)));
        std::fs::create_dir(&dir)?;
        let run = || -> Result<()> {
            let path = dir.join("f");
            let file = File::create_new(&path)?;
            let foreign = if rustix::process::geteuid().is_root() {
                fs::fchown(
                    &file,
                    Some(rustix::process::Uid::from_raw(1111)),
                    Some(rustix::process::Gid::from_raw(37)),
                )?;
                file
            } else {
                File::open("/")? // owned by root, never by this process
            };
            let m = foreign.metadata()?;
            let same = Attributes {
                owner: Some(m.uid()),
                group: Some(m.gid()),
                ..Attributes::default()
            };
            same.check_ownership(&foreign)?;
            let other = Attributes {
                owner: Some(m.uid().wrapping_add(1)),
                ..Attributes::default()
            };
            assert_eq!(other.check_ownership(&foreign), Err(PERM));
            Ok(())
        };
        let result = run();
        std::fs::remove_dir_all(dir)?;
        result
    }

    #[test]
    fn maximum_matches_backing_offset_limit() -> Result<()> {
        let dir = File::open(std::env::temp_dir())?;
        let max = attrs::max_file_size(&dir)?;
        let file = fs::openat(
            &dir,
            c".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        assert_eq!(fs::seek(&file, fs::SeekFrom::Start(max))?, max);
        assert_eq!(
            fs::seek(&file, fs::SeekFrom::Start(max + 1)),
            Err(rustix::io::Errno::INVAL)
        );
        assert_eq!(fs::fstat(&file)?.st_size, 0);
        let mut attrs = Attributes {
            size: Some(max),
            ..Attributes::default()
        };
        attrs.check_size(max)?;
        for len in [max + 1, u64::MAX] {
            attrs.size = Some(len);
            assert_eq!(attrs.check_size(max), Err(FBIG));
        }
        Ok(())
    }

    #[test]
    fn missing_handles_and_read_only_pseudoroot() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("glidenfs-pair-{:x}", u64::from_be_bytes(random()?)));
        std::fs::create_dir(&root)?;
        let volume = Volume::new(&root)?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Pseudo);
        assert!(matches!(ops.namespace_pair(), Err(NO_FH)));
        ops.saved = Some((Handle::Pseudo, None));
        assert!(matches!(ops.namespace_pair(), Err(ROFS)));
        ops.current = None;
        assert!(matches!(ops.namespace_pair(), Err(NO_FH)));
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn numeric_ids_round_trip_and_reject_noncanonical_names() {
        for id in [0, 37, 1000, 123456, u32::MAX - 1] {
            assert_eq!(local_id(id.to_string().as_bytes()), Ok(id));
        }
        for name in [
            "",
            "00",
            "01000",
            "+1",
            "-1",
            "1 ",
            "4294967295",
            "4294967296",
            "alice@example.org",
        ] {
            assert_eq!(local_id(name.as_bytes()), Err(BADOWNER));
        }
        assert_eq!(local_id(&[0xff]), Err(BADOWNER));
    }

    #[test]
    fn mode_keeps_every_defined_bit_and_rejects_undefined_bits() {
        let parse = |mode| {
            let mut args = Output::default();
            args.words(&[2, 0, 2, 4, mode]);
            Attributes::for_setattr(&mut Input(&args.0)).map(|attrs| attrs.mode)
        };
        for mode in 0..=0o7777 {
            assert_eq!(parse(mode), Ok(Some(mode)));
        }
        for bit in 12..32 {
            assert_eq!(parse(0o1700 | (1 << bit)), Err(INVAL));
        }
    }

    #[test]
    fn settime_requires_valid_client_nanoseconds_and_setattr() -> Result<()> {
        for bit in [16, 22] {
            let mut args = Output::default();
            args.words(&[2, 0, 1 << bit, 4, 0]);
            // §18.4.3: writable attributes are valid in createattrs.
            assert!(Attributes::for_create(&mut Input(&args.0)).is_ok());
            let times = Attributes::for_setattr(&mut Input(&args.0))?
                .times
                .ok_or(INVAL)?;
            assert_eq!(
                times.last_access.tv_nsec,
                if bit == 16 {
                    fs::UTIME_NOW
                } else {
                    fs::UTIME_OMIT
                }
            );
            assert_eq!(
                times.last_modification.tv_nsec,
                if bit == 22 {
                    fs::UTIME_NOW
                } else {
                    fs::UTIME_OMIT
                }
            );
        }
        for nanos in [1_000_000_000, 0x3fff_fffe, 0x3fff_ffff, u32::MAX] {
            let mut args = Output::default();
            args.words(&[1, 0, 0, nanos]);
            assert_eq!(set_time(&mut Input(&args.0)).err(), Some(INVAL));
        }
        Ok(())
    }

    #[test]
    fn masked_mode_validity_precedes_support() {
        let set = |value, mask| {
            let mut args = Output::default();
            args.words(&[3, 0, 0, 1024, 8, value, mask]);
            assert_eq!(
                Attributes::for_create(&mut Input(&args.0)).err(),
                Some(INVAL)
            );
            Attributes::for_setattr(&mut Input(&args.0)).err()
        };
        for bit in 0..32 {
            let expected = Some(if bit < 12 { ATTRNOTSUPP } else { INVAL });
            assert_eq!(set(1 << bit, 0), expected);
            assert_eq!(set(0, 1 << bit), expected);
        }
        let mut args = Output::default();
        args.words(&[3, 0, 2, 1024, 12, 0o700, 0, 0]);
        assert_eq!(
            Attributes::for_setattr(&mut Input(&args.0)).err(),
            Some(INVAL)
        );
        let mut short = Output::default();
        short.words(&[3, 0, 0, 1024, 4, 0]);
        assert_eq!(
            Attributes::for_setattr(&mut Input(&short.0)).err(),
            Some(BAD_XDR)
        );
    }
}

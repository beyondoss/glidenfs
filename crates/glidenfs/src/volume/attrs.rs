//! NFS attribute bitmaps, fattr4 and directory enumeration.
use super::*;
use crate::status::{ATTRNOTSUPP, INVAL, NOT_SAME, NOTSUPP, SAME, WRONG_TYPE};
use attribute_table::{EXCLUSIVE_ATTRS, Get, SET_ONLY, SUPPORTED, Space, Wire};
use glidenfs_kernels::ownership::room::BLOCK;
use stat::Stat;

// Linux ext4_max_size on the extent + huge_file format used by the
// export images. One logical block number is reserved. Cache per mount.
pub(super) fn max_file_size(root: &File) -> io::Result<u64> {
    let stat = fs::fstatfs(root)?;
    if stat.f_type == 0xef53 {
        let block = u64::try_from(stat.f_bsize).map_err(io::Error::other)?;
        return block
            .checked_mul(u64::from(u32::MAX))
            .ok_or_else(|| io::Error::other("invalid ext4 block size"));
    }
    Ok(i64::MAX.unsigned_abs())
}

// RFC 8881 §5.8.1.2. GETATTR, VERIFY and READDIR use this same mapping.
fn nfs_type(kind: fs::FileType) -> Result<u32> {
    match kind {
        fs::FileType::RegularFile => Ok(1),
        fs::FileType::Directory => Ok(2),
        fs::FileType::BlockDevice => Ok(3),
        fs::FileType::CharacterDevice => Ok(4),
        fs::FileType::Symlink => Ok(5),
        fs::FileType::Socket => Ok(6),
        fs::FileType::Fifo => Ok(7),
        fs::FileType::Unknown => Err(WRONG_TYPE),
    }
}

// bitmap4 is unbounded on the wire. Only GETATTR and READDIR may
// discard unknown requested bits. Never truncate an update or comparison.
#[derive(Clone, Copy)]
pub(crate) struct Bitmap<'a> {
    bits: u128,
    extra: &'a [u8],
}

impl<'a> Bitmap<'a> {
    pub(crate) fn read(x: &mut Input<'a>) -> Result<Self> {
        let n = x.word()?;
        let mut bits = 0;
        for i in 0..n.min(4) {
            let word = u128::from(x.word()?);
            bits |= word.checked_shl(i.saturating_mul(32)).unwrap_or(0);
        }
        // discard: TryFromIntError carries no information; the size is the caller's
        let words = usize::try_from(n.saturating_sub(4)).map_err(|_| BAD_XDR)?;
        let extra = x.take(words.checked_mul(4).ok_or(BAD_XDR)?)?;
        Ok(Self { bits, extra })
    }

    pub(super) fn exact(self) -> Option<u128> {
        self.extra.iter().all(|&b| b == 0).then_some(self.bits)
    }

    pub(super) fn readable(self) -> Result<u128> {
        if self.bits & SET_ONLY != 0 {
            return Err(INVAL);
        }
        Ok(self.bits)
    }
}

pub(super) fn mask(x: &mut Input<'_>) -> Result<u128> {
    Bitmap::read(x)?.exact().ok_or(ATTRNOTSUPP)
}

// RFC 8881 §18.16.3. Any bit outside suppattr_exclcreat is INVAL,
// including a nonzero word beyond the local representation.
pub(super) fn exclusive_mask(x: &mut Input<'_>) -> Result<u128> {
    Bitmap::read(x)?
        .exact()
        .filter(|bits| bits & !EXCLUSIVE_ATTRS == 0)
        .ok_or(INVAL)
}
pub(super) fn bitmap(out: &mut Output, mut bits: u128) -> Result<()> {
    let n = 128u32
        .saturating_sub(bits.leading_zeros())
        .div_ceil(32)
        .max(1);
    out.word(n);
    for _ in 0..n {
        // discard: TryFromIntError carries no information; the size is the caller's
        out.word(u32::try_from(bits & 0xffff_ffff).map_err(|_| BAD_XDR)?);
        bits >>= 32;
    }
    Ok(())
}
// RFC 8881 §4.2. Only a recovery export reproduces every handle after a
// restart (§4.2.2). A default export draws a fresh identity key per boot, and
// its cache may evict a handle, so a handle can stop resolving at any time.
pub(super) const RDATTR_ERROR: u128 = Attribute::RdattrError.bit();

// RFC 8881 §5.8.2.7: the fileid of the pseudo-fs root directory.
const PSEUDO_FILEID: u64 = 1;
// RFC 8881 §5.8.2.29: maxlink, the most names one object can have (ext4).
const MAX_LINK: u32 = 65000;
pub(super) const fn fh_expire_type(recovery: bool) -> u32 {
    if recovery {
        0 // FH4_PERSISTENT
    } else {
        2 // FH4_VOLATILE_ANY
    }
}
fn time(out: &mut Output, secs: i64, nanos: i64) -> Result<()> {
    out.0.extend_from_slice(&secs.to_be_bytes());
    // discard: TryFromIntError carries no information; the size is the caller's
    out.word(u32::try_from(nanos).map_err(|_| BAD_XDR)?);
    Ok(())
}
// Compare the values in fattr4 order. Both lists must be consumed even if
// an earlier value differed, so an invalid mode cannot authorize NVERIFY.
fn equal_value(wire: Wire, a: &mut Input<'_>, b: &mut Input<'_>) -> Result<bool> {
    Ok(match wire {
        Wire::Bitmap => Some(mask(a)?) == Bitmap::read(b)?.exact(),
        Wire::Bool => a.boolean()? == b.boolean()?,
        Wire::Word => a.word()? == b.word()?,
        Wire::Quad => a.quad()? == b.quad()?,
        Wire::Fsid => a.take(16)? == b.take(16)?,
        Wire::Handle => a.opaque(128)? == b.opaque(128)?,
        Wire::Mode => {
            let mode = b.word()?;
            if mode & !0o7777 != 0 {
                return Err(INVAL);
            }
            a.word()? == mode
        }
        Wire::Text => a.opaque(usize::MAX)? == b.opaque(usize::MAX)?,
        Wire::Time => {
            let seconds = b.quad()?;
            let nanos = b.word()?;
            if nanos >= 1_000_000_000 {
                return Err(INVAL);
            }
            (a.quad()?, a.word()?) == (seconds, nanos)
        }
    })
}
fn equal(mut bits: u128, current: &[u8], expected: &[u8]) -> Result<bool> {
    let mut a = Input(current);
    let mut b = Input(expected);
    let mut same = true;
    while bits != 0 {
        let attr = bits.trailing_zeros();
        bits &= bits.wrapping_sub(1);
        let (_, wire) = Attribute::from_number(attr)
            .and_then(Attribute::get)
            .ok_or(ATTRNOTSUPP)?;
        same &= equal_value(wire, &mut a, &mut b)?;
    }
    a.end()?;
    b.end()?;
    Ok(same)
}

impl Files<'_> {
    pub(super) fn verify(&self, args: &args::VerifyArgs<'_>, out: &mut Output) -> Result<()> {
        let bits = args.mask.exact().ok_or(ATTRNOTSUPP)?;
        let expected = args.expected;
        let handle = *self.handle()?;
        if bits & (RDATTR_ERROR | SET_ONLY) != 0 {
            return Err(INVAL);
        }
        if bits & !SUPPORTED != 0 {
            return Err(ATTRNOTSUPP);
        }
        // Reuse GETATTR's snapshot and the connection buffer. No attribute
        // bytes are part of either operation's result.
        let start = out.0.len();
        let result = (|| {
            self.encode(handle, bits, out)?;
            let mut current = Input(out.0.get(start..).ok_or(BAD_XDR)?);
            mask(&mut current)?;
            equal(bits, current.opaque(usize::MAX)?, expected)
        })();
        out.0.truncate(start);
        match (args.op, result?) {
            (OpCode::Nverify, true) => Err(SAME),
            (OpCode::Verify, false) => Err(NOT_SAME),
            _ => Ok(()),
        }
    }
    pub(super) fn attrs(&self, requested: Bitmap<'_>, out: &mut Output) -> Result<()> {
        let requested = requested.readable()?;
        self.encode(*self.handle()?, requested, out)
    }
    pub(super) fn encode(&self, h: Handle, requested: u128, out: &mut Output) -> Result<()> {
        let (pseudo, object) = match h {
            Handle::Pseudo => (true, self.volume.root.id),
            Handle::Real(id) => (false, id),
        };
        let view;
        let file = if object == self.volume.root.id {
            &self.volume.root.file
        } else {
            view = self.view(object)?;
            &view.pin
        };
        let (change, metadata) = self.core.settled(object, || Volume::metadata(file))?;
        let id: &[u8] = if pseudo { &self.volume.pseudo } else { &object };
        let mut stat = Stat::from(&metadata);
        stat.nlink = self.volume.links_shown(object, stat.nlink)?;
        self.encode_metadata((stat, change), pseudo, Some(id), requested, out)
            .map(drop)
    }
    /// The file system's space and file counts (RFC 8881 §5.8.2.12-14,
    /// §5.8.2.30-32). One `statvfs` serves every such attribute of a reply.
    fn encode_space(
        &self,
        which: Space,
        stats: &mut Option<fs::StatVfs>,
        out: &mut Output,
    ) -> Result<()> {
        if stats.is_none() {
            durable::fault::hit(durable::fault::Point::StatVfs)?;
            *stats = Some(fs::fstatvfs(&self.volume.root.file)?)
        }
        let st = stats.as_ref().ok_or(BAD_XDR)?;
        // What is kept for another's grant counts as used.
        let kept = self
            .owners
            .map(|owners| owners.promised_from(self.running.client()))
            .unwrap_or_default();
        out.quad(match which {
            Space::FilesAvailable => st.f_favail.saturating_sub(kept.inodes),
            Space::FilesFree => st.f_ffree.saturating_sub(kept.inodes),
            Space::FilesTotal => st.f_files,
            Space::Available => st
                .f_bavail
                .saturating_mul(st.f_frsize)
                .saturating_sub(kept.blocks.saturating_mul(BLOCK)),
            Space::Free => st
                .f_bfree
                .saturating_mul(st.f_frsize)
                .saturating_sub(kept.blocks.saturating_mul(BLOCK)),
            Space::Total => st.f_blocks.saturating_mul(st.f_frsize),
        });
        Ok(())
    }
    pub(super) fn encode_metadata(
        &self,
        (m, generation): (Stat, u64),
        pseudo: bool,
        id: Option<&[u8]>,
        requested: u128,
        out: &mut Output,
    ) -> Result<Option<std::ops::Range<usize>>> {
        let mut deferred = None;
        let mut bits = SUPPORTED & requested;
        bitmap(out, bits)?;
        let size = out.0.len();
        out.word(0);
        let mut stats = None;
        while bits != 0 {
            let attr = bits.trailing_zeros();
            bits &= bits.wrapping_sub(1);
            let (get, _) = Attribute::from_number(attr)
                .and_then(Attribute::get)
                .ok_or(NOTSUPP)?;
            match get {
                Get::Supported => bitmap(out, SUPPORTED)?,
                Get::Type => out.word(nfs_type(fs::FileType::from_raw_mode(m.mode))?),
                Get::FhExpireType => out.word(fh_expire_type(self.volume.recovery.is_some())),
                Get::Change => out.quad(generation),
                Get::Size => out.quad(m.len),
                Get::True => out.word(1),
                Get::False | Get::NoError => out.word(0),
                Get::Fsid => {
                    out.quad(u64::from(!pseudo));
                    out.quad(0);
                }
                Get::LeaseTime => out.word(crate::lease::told_seconds()),
                Get::Filehandle => match id {
                    Some(id) => out.opaque(id)?,
                    None => {
                        out.opaque(&[0; object::HANDLE_BYTES])?;
                        let from = out.0.len().saturating_sub(object::HANDLE_BYTES);
                        deferred = Some(from..out.0.len());
                    }
                },
                Get::Fileid => out.quad(if pseudo { PSEUDO_FILEID } else { m.ino }),
                // RFC 8881 §5.8.2.23: the root of a file system reports the
                // fileid of the directory it is mounted on, which for the
                // export root is the pseudo-fs directory that names it.
                Get::MountedOnFileid => {
                    out.quad(if pseudo || id == Some(&self.volume.root.id[..]) {
                        PSEUDO_FILEID
                    } else {
                        m.ino
                    })
                }
                Get::Space(which) => self.encode_space(which, &mut stats, out)?,
                Get::MaxFileSize => out.quad(self.volume.max_file_size),
                Get::MaxLink => out.word(MAX_LINK),
                Get::MaxName => out.word(MAX_NAME),
                Get::MaxTransfer => out.quad(u64::from(self.volume.max_transfer)),
                Get::Mode => out.word(if pseudo { 0o555 } else { m.mode & 0o7777 }),
                Get::NumLinks => out.word(u32::try_from(m.nlink).unwrap_or(u32::MAX)),
                // RFC 8881 §5.9. Report the same numeric IDs used by the
                // filesystem for permission checks, including foreign inodes.
                Get::Owner => out.opaque(rustix::path::DecInt::new(m.uid).as_bytes())?,
                Get::OwnerGroup => out.opaque(rustix::path::DecInt::new(m.gid).as_bytes())?,
                Get::RawDevice => out.words(&[m.rdev.0, m.rdev.1]),
                Get::SpaceUsed => out.quad(m.blocks.saturating_mul(512)),
                Get::TimeAccess => time(out, m.atime.0, m.atime.1)?,
                Get::TimeDelta => time(out, 0, 1)?,
                Get::TimeMetadata => time(out, m.ctime.0, m.ctime.1)?,
                Get::TimeModify => time(out, m.mtime.0, m.mtime.1)?,
                Get::ExclusiveCreate => bitmap(out, EXCLUSIVE_ATTRS)?,
                // §14.4: names are bytes; FSCHARSET_CAP4_CONTAINS_NON_UTF8.
                Get::Charset => out.word(1),
            }
        }
        let length = out.0.len().checked_sub(size.saturating_add(4));
        let length = length.and_then(|length| u32::try_from(length).ok());
        out.patch(size, length.ok_or(BAD_XDR)?)?;
        Ok(deferred)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{ATTRNOTSUPP, BADTYPE, EXIST, INVAL, WRONG_TYPE};
    use crate::{ids::ClientId, volume::tests::Served};

    fn check(bits: u128, left: &[u32], right: &[u32]) -> Result<bool> {
        let mut a = Output::default();
        let mut b = Output::default();
        a.words(left);
        b.words(right);
        equal(bits, &a.0, &b.0)
    }

    #[test]
    fn validate_all_fields_even_after_a_difference() {
        let fields = (1 << 1) | (1 << 33);
        assert_eq!(check(fields, &[1, 0o644], &[2, 0o10000]), Err(INVAL));
        assert_eq!(check(fields, &[1, 0o644], &[2]), Err(BAD_XDR));
        assert_eq!(check(fields, &[1, 0o644], &[1, 0o644, 0]), Err(BAD_XDR));
        assert_eq!(check(fields, &[1, 0o644], &[1, 0o444]), Ok(false));
    }

    #[test]
    fn special_type_values_are_distinct_from_regular_files() {
        for (mode, kind) in [(0o060600, 3), (0o020600, 4), (0o140600, 6), (0o010600, 7)] {
            assert_eq!(nfs_type(fs::FileType::from_raw_mode(mode)), Ok(kind));
        }
        assert_eq!(nfs_type(fs::FileType::Unknown), Err(WRONG_TYPE));
    }

    #[test]
    fn create_sets_special_type_mode_and_current_handle() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "glidenfs-create-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&root)?;
        let volume = Served::new(&root)?;
        let mut ops = volume.compound(ClientId(1));
        let create = |ops: &mut Files<'_>, kind, name: &[u8]| -> Result<()> {
            ops.set(Handle::Real(volume.root_id()));
            let mut arg = Output::default();
            arg.word(kind);
            if matches!(kind, 3 | 4) {
                arg.words(&[1, 2]);
            }
            arg.opaque(name)?;
            arg.words(&[2, 0, 2, 4, 0o666]);
            let mut out = Output::default();
            ops.operation(6, &mut Input(&arg.0), &mut out, Budget::UNLIMITED)?;
            let mut reply = Input(&out.0);
            reply.take(20)?;
            assert_eq!(mask(&mut reply)?, 1 << 33);
            Ok(reply.end()?)
        };
        for kind in [1, 3, 4, 8, 9] {
            assert_eq!(create(&mut ops, kind, b"other"), Err(BADTYPE));
        }
        assert_eq!(std::fs::read_dir(&root)?.count(), 0);
        for (name, kind) in [(b"pipe", 7), (b"sock", 6)] {
            create(&mut ops, kind, name)?;
            let id = ops.object()?;
            assert_eq!(id, volume.child(volume.root_id(), name)?);
            let pin = ops.view(id)?.pin;
            assert_eq!(pin.metadata()?.mode() & 0o7777, 0o666);
            assert_eq!(
                nfs_type(fs::FileType::from_raw_mode(pin.metadata()?.mode()))?,
                kind
            );
            assert_eq!(
                disk::caller::open(&AsCaller::caller(volume.own()), &pin, 1).err(),
                Some(WRONG_TYPE)
            );
            assert_eq!(
                disk::caller::open(&AsCaller::caller(volume.own()), &pin, 2).err(),
                Some(WRONG_TYPE)
            );
            assert_eq!(create(&mut ops, kind, name), Err(EXIST));
        }
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn special_handles_carry_metadata_without_reopening_for_data() -> Result<()> {
        // Use named objects on the export filesystem so the same native
        // identity checks run as in LOOKUP.
        let root = std::env::temp_dir().join(format!(
            "glidenfs-special-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&root)?;
        let volume = Served::new(&root)?;
        fs::mknodat(
            &volume.export.volume.root.file,
            "pipe",
            fs::FileType::Fifo,
            Mode::from_bits_truncate(0o600),
            0,
        )?;
        let _listener = std::os::unix::net::UnixListener::bind(root.join("sock"))?;
        let mut ops = volume.compound(ClientId(1));
        for (name, kind) in [(b"pipe", 7), (b"sock", 6)] {
            let id = volume.child(volume.root_id(), name)?;
            let pin = ops.view(id)?.pin;
            assert_eq!(
                disk::caller::open(&AsCaller::caller(volume.own()), &pin, 1).err(),
                Some(WRONG_TYPE)
            );
            assert_eq!(
                disk::caller::open(&AsCaller::caller(volume.own()), &pin, 2).err(),
                Some(WRONG_TYPE)
            );
            ops.set(Handle::Real(id));
            let run = |ops: &mut Files<'_>, op, words: &[u32]| -> Result<Vec<u8>> {
                let mut request = Output::default();
                request.words(words);
                let mut out = Output::default();
                ops.operation(op, &mut Input(&request.0), &mut out, Budget::UNLIMITED)?;
                Ok(out.0)
            };
            let attrs = run(&mut ops, 9, &[2, 2, 512])?;
            let mut reply = Input(&attrs);
            assert_eq!(mask(&mut reply)?, 2 | (1 << 41));
            let mut fields = Input(reply.opaque(12)?);
            assert_eq!(fields.word()?, kind);
            assert_eq!(fields.quad()?, 0);
            fields.end()?;
            reply.end()?;
            assert_eq!(run(&mut ops, 3, &[63])?, [0; 8]);
            for mode in [0, 0o640] {
                let before = volume.change(id);
                let set = run(&mut ops, 34, &[0, 0, 0, 0, 2, 0, 2, 4, mode])?;
                let mut result = Input(&set);
                assert_eq!(mask(&mut result)?, 1 << 33);
                result.end()?;
                assert_eq!(pin.metadata()?.mode() & 0o7777, mode);
                assert_ne!(volume.change(id), before);
            }
            let before = volume.change(id);
            assert_eq!(
                run(&mut ops, 34, &[0, 0, 0, 0, 2, 16, 2, 12, 0, 1, 0o600]),
                Err(WRONG_TYPE)
            );
            assert_eq!(volume.change(id), before);
            assert_eq!(pin.metadata()?.mode() & 0o7777, 0o640);
            assert_eq!(run(&mut ops, 25, &[0, 0, 0, 0, 0, 0, 1]), Err(WRONG_TYPE));
        }
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn attribute_directions_reject_read_only_sets() -> Result<()> {
        for bit in [
            0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 26, 27,
            28, 29, 30, 31, 34, 35, 38, 39, 40, 41, 42, 43, 44, 45, 47, 51, 52, 53, 55, 56, 57, 60,
            61, 62, 64, 65, 66, 67, 68, 69, 71, 75, 76,
        ] {
            let mut arg = Output::default();
            bitmap(&mut arg, 1u128 << bit)?;
            arg.words(&[4, 1]);
            assert_eq!(
                attributes::Attributes::for_setattr(&mut Input(&arg.0)).err(),
                Some(INVAL),
                "bit {bit}"
            );
        }
        Ok(())
    }

    #[test]
    fn extended_attribute_masks_preserve_unsupported_bits() {
        assert_eq!(check(1, &[1, 7], &[5, 7, 0, 0, 0, 0]), Ok(true));
        assert_eq!(check(1, &[1, 7], &[5, 7, 0, 0, 0, 1]), Ok(false));
        assert_eq!(check(1, &[1, 7], &[5, 7, 0, 0, 0]), Err(BAD_XDR));
        let mut arg = Output::default();
        arg.words(&[5, 0, 2, 0, 0, 1, 4, 0o700]);
        assert_eq!(
            attributes::Attributes::for_setattr(&mut Input(&arg.0)).err(),
            Some(ATTRNOTSUPP)
        );
    }

    #[test]
    fn compare_sets_independently_of_bitmap_padding() {
        assert_eq!(check(1, &[1, 7], &[3, 7, 0, 0]), Ok(true));
        assert_eq!(check(1 << 75, &[1, 0], &[0]), Ok(true));
        assert_eq!(check(1, &[1, 7], &[2, 7, 1]), Ok(false));
    }
}

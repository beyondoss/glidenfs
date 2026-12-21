//! OPEN creates on the dedicated Linux filesystem. The verifier travels
//! with the inode, independently of the volatile session reply cache.
use super::*;
use crate::status::{EXIST, INVAL, IO};
use namespace::Attributes;

pub(super) const EXCLUSIVE_ATTRS: u128 = (1 << 4) | (1 << 33) | (1 << 36) | (1 << 37);
const VERIFIER: &str = "user.glidenfs.create_verifier";

// Reading a user xattr value requires file read permission. The supported
// Linux exports can enumerate names even on write-only files. Keep the
// immutable creation record in one name, separate from access decisions.
struct Record {
    verifier: [u8; 8],
    bits: u128,
}

impl Record {
    fn name(&self) -> String {
        format!(
            "{VERIFIER}.v1.{:016x}.{:032x}",
            u64::from_be_bytes(self.verifier),
            self.bits
        )
    }

    fn read(file: &File) -> Result<Self> {
        let path = format!("/proc/self/fd/{}", file.as_raw_fd());
        let mut small = [0; 256];
        let mut large;
        let names = match fs::listxattr(&path, &mut small[..]) {
            Ok(n) => small.get(..n),
            Err(rustix::io::Errno::RANGE) => {
                // Linux caps the list at 64 KiB. Do not loop on a changing list.
                large = vec![0; 65536];
                let n = fs::listxattr(&path, &mut large[..])?;
                large.get(..n)
            }
            Err(e) => return Err(e.into()),
        }
        .ok_or(IO)?;
        let mut records = names
            .split(|&b| b == 0)
            .filter_map(|name| name.strip_prefix(VERIFIER.as_bytes()))
            .filter(|suffix| suffix.is_empty() || suffix.starts_with(b"."));
        let suffix = records.next().ok_or(EXIST)?;
        if records.next().is_some() {
            return Err(IO);
        }
        let record = if suffix.is_empty() {
            // Legacy records have a 24-byte value. Never change permissions
            // to recover an unreadable one.
            let mut bytes = [0; 24];
            if fs::getxattr(path, VERIFIER, &mut bytes[..])? != bytes.len() {
                return Err(IO);
            }
            let mut fields = Input(&bytes);
            Self {
                verifier: fields.fixed()?,
                bits: u128::from_be_bytes(fields.fixed()?),
            }
        } else {
            Self::decode(suffix)?
        };
        if record.bits & !EXCLUSIVE_ATTRS != 0 {
            return Err(IO);
        }
        Ok(record)
    }

    fn decode(suffix: &[u8]) -> Result<Self> {
        let fields = suffix.strip_prefix(b".v1.").ok_or(IO)?;
        let (id, tail) = fields.split_at_checked(16).ok_or(IO)?;
        let mask = tail.strip_prefix(b".").ok_or(IO)?;
        if mask.len() != 32
            || !id
                .iter()
                .chain(mask)
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(IO);
        }
        // discard: hex digits were validated above, so no error is reachable
        let id = std::str::from_utf8(id).map_err(|_| IO)?;
        // discard: hex digits were validated above, so no error is reachable
        let mask = std::str::from_utf8(mask).map_err(|_| IO)?;
        Ok(Self {
            // discard: hex digits were validated above, so no error is reachable
            verifier: u64::from_str_radix(id, 16).map_err(|_| IO)?.to_be_bytes(),
            // discard: hex digits were validated above, so no error is reachable
            bits: u128::from_str_radix(mask, 16).map_err(|_| IO)?,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) enum Creation {
    Existing,
    Unchecked,
    Guarded,
    Exclusive([u8; 8]),
}

impl Creation {
    pub(super) fn decode(x: &mut Input<'_>) -> Result<(Self, Attributes)> {
        if !x.boolean()? {
            return Ok((Self::Existing, Attributes::default()));
        }
        let how = x.word()?;
        let mode = match how {
            0 => Self::Unchecked,
            1 => Self::Guarded,
            2 => return Ok((Self::Exclusive(x.fixed()?), Attributes::default())),
            3 => {
                let verifier = x.fixed()?;
                let bits = attrs::exclusive_mask(x)?;
                return Ok((Self::Exclusive(verifier), Attributes::parse(bits, x)?));
            }
            _ => return Err(INVAL),
        };
        Ok((mode, Attributes::for_create(x)?))
    }

    pub(super) fn existing(&self, node: &Node, a: &mut Attributes) -> Result<()> {
        match self {
            Self::Existing => {}
            Self::Guarded => return Err(EXIST),
            Self::Unchecked => {
                let truncate = a.size == Some(0);
                *a = Attributes::default();
                if truncate {
                    a.bits = 1 << 4;
                    a.size = Some(0);
                }
            }
            Self::Exclusive(verifier) => {
                if !node.file.metadata()?.is_file() {
                    return Err(EXIST);
                }
                let record = Record::read(&node.file)?;
                if record.verifier != *verifier {
                    return Err(EXIST);
                }
                *a = Attributes::default();
                a.bits = record.bits;
            }
        }
        Ok(())
    }

    pub(super) fn stage(
        &self,
        parent: &Node,
        a: &Attributes,
        access: u32,
        export: &writeback::Writeback,
    ) -> Result<File> {
        let staged = File::from(fs::openat2(
            &parent.file,
            c".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
            RESOLVE,
        )?);
        a.check_ownership(&staged)?;
        if let Self::Exclusive(verifier) = self {
            let record = Record {
                verifier: *verifier,
                bits: a.bits,
            };
            fs::fsetxattr(&staged, record.name(), &[], fs::XattrFlags::CREATE)?;
        }
        if let Some(size) = a.size {
            staged.set_len(size)?;
        }
        // O_TMPFILE requires write access. Narrow the data descriptor
        // before applying a final mode that may disallow any later OPEN.
        let narrow = (access != 3)
            .then(|| reopen_file(&staged, access))
            .transpose()?;
        if let Some(mode) = a.mode {
            fs::fchmod(&staged, Mode::from_bits_truncate(mode))?;
        }
        if let Some(times) = &a.times {
            fs::futimens(&staged, times)?;
        }
        export.sync(&staged)?;
        Ok(narrow.unwrap_or(staged))
    }
}

impl Node {
    pub(super) fn directory(&self) -> Result<File> {
        // Child handles can be O_PATH, which cannot be synced directly.
        Ok(File::from(fs::openat2(
            &self.file,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE,
        )?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{ATTRNOTSUPP, EXIST, INVAL, IO};

    fn temporary_inode() -> Result<File> {
        let dir = File::open(std::env::temp_dir())?;
        Ok(File::from(fs::openat(
            &dir,
            c".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?))
    }

    #[test]
    fn exclusive_record_survives_a_large_attribute_list() -> Result<()> {
        let file = temporary_inode()?;
        let record = Record {
            verifier: [0, 1, 0xff, 3, 0x80, 5, 6, 7],
            bits: EXCLUSIVE_ATTRS,
        };
        fs::fsetxattr(&file, record.name(), &[], fs::XattrFlags::CREATE)?;
        fs::fsetxattr(&file, c"user.unrelated.\xff", &[], fs::XattrFlags::CREATE)?;
        let padding = format!("user.{}", "z".repeat(200));
        fs::fsetxattr(&file, padding, &[], fs::XattrFlags::CREATE)?;
        assert!(fs::flistxattr_query(&file)? > 256);
        fs::fchmod(&file, Mode::empty())?;
        let decoded = Record::read(&file)?;
        assert_eq!(decoded.verifier, record.verifier);
        assert_eq!(decoded.bits, record.bits);
        Ok(())
    }

    #[test]
    fn exclusive_legacy_and_ambiguous_records() -> Result<()> {
        let file = temporary_inode()?;
        assert_eq!(Record::read(&file).err(), Some(EXIST));
        let mut legacy = Vec::from(88u64.to_be_bytes());
        legacy.extend_from_slice(&EXCLUSIVE_ATTRS.to_be_bytes());
        fs::fsetxattr(&file, VERIFIER, &legacy, fs::XattrFlags::CREATE)?;
        let record = Record::read(&file)?;
        assert_eq!(
            (record.verifier, record.bits),
            (88u64.to_be_bytes(), EXCLUSIVE_ATTRS)
        );
        fs::fsetxattr(&file, record.name(), &[], fs::XattrFlags::CREATE)?;
        assert_eq!(Record::read(&file).err(), Some(IO));
        fs::fremovexattr(&file, VERIFIER)?;
        let other = Record { bits: 0, ..record };
        fs::fsetxattr(&file, other.name(), &[], fs::XattrFlags::CREATE)?;
        assert_eq!(Record::read(&file).err(), Some(IO));
        Ok(())
    }

    #[test]
    fn exclusive_corrupt_records_fail_closed() -> Result<()> {
        let file = temporary_inode()?;
        for suffix in [
            ".v1.00",
            ".v2.0000000000000001.00000000000000000000000000000000",
            ".v1.+000000000000001.00000000000000000000000000000000",
            ".v1.0000000000000001.00000000000000000000000000000001",
        ] {
            let name = format!("{VERIFIER}{suffix}");
            fs::fsetxattr(&file, &name, &[], fs::XattrFlags::CREATE)?;
            assert_eq!(Record::read(&file).err(), Some(IO));
            fs::fremovexattr(&file, &name)?;
        }
        fs::fsetxattr(&file, VERIFIER, &[0; 23], fs::XattrFlags::CREATE)?;
        assert_eq!(Record::read(&file).err(), Some(IO));
        Ok(())
    }

    #[test]
    fn exclusive_mask_accepts_zero_extension_only() -> Result<()> {
        let decode = |extra: u32, how: u32| {
            let mut args = Output::default();
            args.words(&[1, how]);
            if how == 3 {
                args.quad(88);
            }
            args.words(&[5, 0, 2, 0, 0, extra, 4, 0o640]);
            Creation::decode(&mut Input(&args.0)).map(|(_, a)| (a.bits, a.mode))
        };
        assert_eq!(decode(0, 3)?, (1 << 33, Some(0o640)));
        for extra in [1, 1 << 31, u32::MAX] {
            assert_eq!(decode(extra, 3), Err(INVAL));
            assert_eq!(decode(extra, 1), Err(ATTRNOTSUPP));
        }
        let mut short = Output::default();
        short.words(&[1, 3, 0, 88, 5, 0, 2, 0, 0]);
        assert_eq!(Creation::decode(&mut Input(&short.0)).err(), Some(BAD_XDR));
        Ok(())
    }
}

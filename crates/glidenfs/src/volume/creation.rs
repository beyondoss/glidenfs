//! OPEN creates on the dedicated Linux filesystem. The verifier travels
//! with the inode, independently of the volatile session reply cache.
use super::*;
use namespace::Attributes;

pub(super) const EXCLUSIVE_ATTRS: u128 = (1 << 4) | (1 << 33) | (1 << 36) | (1 << 37);
const VERIFIER: &str = "user.glidenfs.create_verifier";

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
                if attrs::mask(&mut Input(x.0))? & !EXCLUSIVE_ATTRS != 0 {
                    return Err(INVAL);
                }
                Self::Exclusive(verifier)
            }
            _ => return Err(INVAL),
        };
        Ok((mode, Attributes::for_create(x)?))
    }

    pub(super) fn existing(&self, node: &Node, a: &mut Attributes) -> Result<()> {
        match self {
            Self::Existing => {}
            Self::Guarded => return Err(Status(17)),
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
                    return Err(Status(17));
                }
                let mut record = [0; 24];
                let path = format!("/proc/self/fd/{}", node.file.as_raw_fd());
                match fs::getxattr(path, VERIFIER, &mut record[..]) {
                    Err(rustix::io::Errno::NODATA) => return Err(Status(17)),
                    Err(e) => return Err(e.into()),
                    Ok(24) => {}
                    Ok(_) => return Err(Status(5)),
                }
                let mut fields = Input(&record);
                if fields.fixed::<8>()? != *verifier {
                    return Err(Status(17));
                }
                *a = Attributes::default();
                a.bits = u128::from_be_bytes(fields.fixed()?);
                if a.bits & !EXCLUSIVE_ATTRS != 0 {
                    return Err(Status(5));
                }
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
            let mut record = Output::default();
            record.0.extend_from_slice(verifier);
            record.0.extend_from_slice(&a.bits.to_be_bytes());
            fs::fsetxattr(&staged, VERIFIER, &record.0, fs::XattrFlags::CREATE)?;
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

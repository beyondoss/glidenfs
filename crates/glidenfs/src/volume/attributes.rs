//! The settable attributes of createattrs and obj_attributes (RFC 8881 §§5,
//! 18.30), and what the export refuses of them.
use super::*;
use crate::status::{ACCESS, ATTRNOTSUPP, BADOWNER, FBIG, INVAL, PERM};
use attribute_table::{SETATTR_ONLY, Set};
// Without real owners both startup scans list and traverse every directory as
// its owner. With them the server's scans override the mode.
pub(super) fn check_directory_mode(mode: u32) -> Result<()> {
    if super::disk::identity::owned().is_none() && mode & 0o500 != 0o500 {
        return Err(ACCESS);
    }
    Ok(())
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

pub(super) const OWNERSHIP: u128 = Attribute::Owner.bit() | Attribute::OwnerGroup.bit();
pub(super) const SET_TIMES: u128 = Attribute::TimeAccessSet.bit() | Attribute::TimeModifySet.bit();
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
    pub(super) fn sets_ownership(&self) -> bool {
        self.owner.is_some() || self.group.is_some()
    }

    /// Change what `pin` names to the owner and group asked, as the caller:
    /// the kernel decides who may.
    pub(super) fn chown(&self, who: &AsCaller<'_>, pin: &File) -> Result<()> {
        if !self.sets_ownership() {
            return Ok(());
        }
        match disk::caller::chown(who, pin, self.owner, self.group) {
            // RFC 8881 §18.30.4: succeed when the value equals the current
            // one, which the kernel refuses a user who owns neither.
            Err(rustix::io::Errno::PERM) => Ok(self.check_ownership(pin)?),
            done => Ok(done?),
        }
    }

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
    pub(super) fn check_parent(&self, dir: &File) -> Result<()> {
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
        if bits & SETATTR_ONLY != 0 {
            return Err(INVAL);
        }
        Self::parse(bits, x)
    }

    pub(super) fn for_setattr(x: &mut Input<'_>) -> Result<Self> {
        let bits = attrs::mask(x)?;
        let both = Attribute::ModeSetMasked.bit() | Attribute::Mode.bit();
        if bits & both == both {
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
        for bit in set_bits(bits) {
            let attr = Attribute::from_number(bit);
            // RFC 8881 §§5.5-5.7. A get-only attribute is invalid even
            // when this export does not advertise the attribute.
            if attr.is_some_and(Attribute::get_only) {
                return Err(INVAL);
            }
            let Some((decoder, _)) = attr.and_then(Attribute::set) else {
                #[cfg(debug_assertions)]
                crate::report::report(format_args!("unsupported attribute {bit}"));
                return Err(ATTRNOTSUPP);
            };
            result.decode(decoder, &mut a)?;
        }
        a.end()?;
        Ok(result)
    }

    fn decode(&mut self, decoder: Set, a: &mut Input<'_>) -> Result<()> {
        match decoder {
            Set::Size => self.size = Some(a.quad()?),
            Set::Mode => {
                let mode = a.word()?;
                if mode & !0o7777 != 0 {
                    return Err(INVAL);
                }
                // RFC 8881 §6.2.4 defines MODE4_SUID and MODE4_SGID; the apply
                // step reads the mode back (see `apply_mode`).
                self.mode = Some(mode);
            }
            Set::Owner => self.owner = Some(local_id(a.opaque(usize::MAX)?)?),
            Set::OwnerGroup => self.group = Some(local_id(a.opaque(usize::MAX)?)?),
            Set::TimeAccess => self.times().last_access = set_time(a)?,
            Set::TimeModify => self.times().last_modification = set_time(a)?,
            Set::ModeSetMasked => {
                // Validate both words even where the mask selects no bits.
                let value = a.word()?;
                let mask = a.word()?;
                if (value | mask) & !0o7777 != 0 {
                    return Err(INVAL);
                }
                return Err(ATTRNOTSUPP); // valid but not advertised
            }
        }
        Ok(())
    }

    fn times(&mut self) -> &mut fs::Timestamps {
        self.times.get_or_insert(fs::Timestamps {
            last_access: OMIT,
            last_modification: OMIT,
        })
    }
}

/// The attribute numbers a bitmap names, ascending.
fn set_bits(mut bits: u128) -> impl Iterator<Item = u32> {
    std::iter::from_fn(move || {
        let bit = (bits != 0).then(|| bits.trailing_zeros())?;
        bits &= bits - 1;
        Some(bit)
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{ATTRNOTSUPP, BADOWNER, FBIG, INVAL};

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

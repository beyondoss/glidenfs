//! The export's single recovery writer replaces the entire eligibility set.
//! Only the committed name is authoritative, even after an interrupted rename.
use rustix::fs::{self, AtFlags, Mode, OFlags, ResolveFlags};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

const FILE: &str = ".glidenfs-clients";
const TEMP: &str = ".glidenfs-clients.tmp";
const VERSION: &[u8; 8] = b"GNFSCL01";
const LIMIT: usize = 1024;
const MAX_BYTES: usize = VERSION.len() + LIMIT * 32 + blake3::OUT_LEN;
type Records = BTreeSet<[u8; 32]>;

pub(super) struct Snapshot {
    dir: File,
    key: [u8; 32],
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid recovery client snapshot",
    )
}

fn private(file: &File) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.mode() & 0o7777 != 0o600
        || m.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(invalid());
    }
    Ok(())
}

// The first 24 bytes identify the owner. Exactly one incarnation per owner.
fn validate<'a>(records: impl Iterator<Item = &'a [u8; 32]>) -> io::Result<()> {
    if !records.is_sorted_by(|a, b| a.first_chunk::<24>() < b.first_chunk::<24>()) {
        return Err(invalid());
    }
    Ok(())
}

impl Snapshot {
    fn existing(&self, name: &str, flags: OFlags) -> io::Result<Option<File>> {
        let file = match fs::openat2(
            &self.dir,
            name,
            flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        private(&file)?;
        Ok(Some(file))
    }

    pub(super) fn load(root: &Path, key: &[u8; 32]) -> io::Result<(Self, Records)> {
        let dir = File::from(fs::openat2(
            fs::CWD,
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?);
        let snapshot = Self { dir, key: *key };
        let Some(file) = snapshot.existing(FILE, OFlags::RDONLY | OFlags::NONBLOCK)? else {
            return Ok((snapshot, Records::new()));
        };
        let mut bytes = Vec::new();
        file.take(u64::try_from(MAX_BYTES + 1).map_err(io::Error::other)?)
            .read_to_end(&mut bytes)?;
        let (body, tag) = bytes.split_last_chunk::<32>().ok_or_else(invalid)?;
        if bytes.len() > MAX_BYTES || blake3::keyed_hash(key, body) != *tag {
            return Err(invalid());
        }
        let (records, tail) = body
            .strip_prefix(VERSION)
            .ok_or_else(invalid)?
            .as_chunks::<32>();
        if !tail.is_empty() {
            return Err(invalid());
        }
        validate(records.iter())?;
        Ok((snapshot, records.iter().copied().collect()))
    }

    pub(super) fn store(&self, records: &Records) -> io::Result<()> {
        if records.len() > LIMIT {
            return Err(invalid());
        }
        validate(records.iter())?;
        let mut bytes = Vec::with_capacity(VERSION.len() + records.len() * 32 + blake3::OUT_LEN);
        bytes.extend_from_slice(VERSION);
        for record in records {
            bytes.extend_from_slice(record);
        }
        bytes.extend_from_slice(blake3::keyed_hash(&self.key, &bytes).as_bytes());

        self.existing(FILE, OFlags::PATH)?;
        if self.existing(TEMP, OFlags::PATH)?.is_some() {
            // A previous process stopped before publishing its snapshot.
            fs::unlinkat(&self.dir, TEMP, AtFlags::empty())?;
        }
        let mut file = File::from(fs::openat(
            &self.dir,
            TEMP,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?);
        private(&file)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::renameat(&self.dir, TEMP, &self.dir, FILE)?;
        self.dir.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::{self, DirBuilder, OpenOptions},
        io::Write,
        os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, symlink},
    };

    const KEY: [u8; 32] = [42; 32];

    fn fixture(test: impl FnOnce(&Path, Snapshot) -> io::Result<()>) -> io::Result<()> {
        let id = getrandom::u64().map_err(io::Error::other)?;
        let path = std::env::temp_dir().join(format!("glidenfs-clients-{id:x}"));
        DirBuilder::new().mode(0o700).create(&path)?;
        let (snapshot, records) = Snapshot::load(&path, &KEY)?;
        assert!(records.is_empty());
        let result = test(&path, snapshot);
        fs::remove_dir_all(path)?;
        result
    }

    fn record(i: usize) -> [u8; 32] {
        *blake3::hash(&i.to_be_bytes()).as_bytes()
    }

    #[test]
    fn restart_after_interrupted_replacement_and_removal() -> io::Result<()> {
        fixture(|root, snapshot| {
            let records = Records::from([record(3), record(1)]);
            snapshot.store(&records)?;
            let path = root.join(FILE);
            let old = fs::metadata(&path)?;
            assert_eq!(old.mode() & 0o7777, 0o600);
            OpenOptions::new()
                .create_new(true)
                .mode(0o600)
                .write(true)
                .open(root.join(TEMP))?
                .write_all(b"incomplete")?;
            let (restarted, restored) = Snapshot::load(root, &KEY)?;
            assert_eq!(restored, records);
            restarted.store(&Records::new())?;
            assert_ne!(fs::metadata(path)?.ino(), old.ino());
            assert!(Snapshot::load(root, &KEY)?.1.is_empty());
            Ok(())
        })
    }

    #[test]
    fn reject_wrong_identity_damage_and_truncation() -> io::Result<()> {
        fixture(|root, snapshot| {
            snapshot.store(&Records::from([record(1)]))?;
            assert!(Snapshot::load(root, &[1; 32]).is_err());
            let path = root.join(FILE);
            let mut bytes = fs::read(&path)?;
            let last = bytes.last_mut().ok_or(io::ErrorKind::UnexpectedEof)?;
            *last ^= 1;
            fs::write(&path, bytes)?;
            assert!(Snapshot::load(root, &KEY).is_err());
            fs::write(path, [])?;
            assert!(Snapshot::load(root, &KEY).is_err());
            Ok(())
        })
    }

    #[test]
    fn reject_overflow_and_duplicate_incarnations_before_replacing() -> io::Result<()> {
        fixture(|root, snapshot| {
            let records: Records = (0..LIMIT).map(record).collect();
            snapshot.store(&records)?;
            let mut excess = records.clone();
            excess.insert(record(LIMIT));
            assert!(snapshot.store(&excess).is_err());
            let mut other = record(0);
            let verifier = other.last_mut().ok_or(io::ErrorKind::UnexpectedEof)?;
            *verifier ^= 1;
            assert!(snapshot.store(&Records::from([record(0), other])).is_err());
            assert_eq!(Snapshot::load(root, &KEY)?.1, records);
            Ok(())
        })
    }

    #[test]
    fn reject_noncanonical_snapshots_even_with_valid_tag() -> io::Result<()> {
        fixture(|root, snapshot| {
            snapshot.store(&Records::new())?;
            let oversized: Records = (0..=LIMIT).map(record).collect();
            for mut body in [
                b"GNFSCL00".to_vec(),
                [VERSION.as_slice(), &[1]].concat(),
                [VERSION.as_slice(), &[1; 32], &[1; 32]].concat(),
                [VERSION.as_slice(), &[2; 32], &[1; 32]].concat(),
                VERSION
                    .iter()
                    .copied()
                    .chain(oversized.into_iter().flatten())
                    .collect(),
            ] {
                body.extend_from_slice(blake3::keyed_hash(&KEY, &body).as_bytes());
                fs::write(root.join(FILE), body)?;
                assert!(Snapshot::load(root, &KEY).is_err());
            }
            Ok(())
        })
    }

    #[test]
    fn refuse_links_at_snapshot_and_staging_names() -> io::Result<()> {
        fixture(|root, snapshot| {
            let target = root.join("sentinel");
            fs::write(&target, b"original")?;
            for name in [FILE, TEMP] {
                symlink(&target, root.join(name))?;
                assert!(snapshot.store(&Records::new()).is_err());
                if name == FILE {
                    assert!(Snapshot::load(root, &KEY).is_err());
                }
                assert_eq!(fs::read(&target)?, b"original");
                fs::remove_file(root.join(name))?;
            }
            Ok(())
        })
    }
}

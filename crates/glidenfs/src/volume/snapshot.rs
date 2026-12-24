//! The export's single recovery writer replaces the entire client map.
//! Only the committed name is authoritative, even after an interrupted rename.
use super::durable::{Directory, NONE};
use rustix::fs::OFlags;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
};

const FILE: &str = ".glidenfs-clients";
const TEMP: &str = ".glidenfs-clients.tmp";
const LEGACY: &[u8; 8] = b"GNFSCL01";
const PREVIOUS: &[u8; 8] = b"GNFSCL02";
const UNGRANTED: &[u8; 8] = b"GNFSCL03";
const VERSION: &[u8; 8] = b"GNFSCL04";
const WIDTH: usize = 33;
pub(crate) const LIMIT: usize = glidenfs_state::RECORDS;
const MAX_BYTES: usize = VERSION.len() + 32 + LIMIT * WIDTH + 8 + blake3::OUT_LEN;
pub(crate) type Records = BTreeMap<[u8; 32], Kind>;

pub(crate) use glidenfs_kernels::grace::Kind;

/// `loaded` is the epoch of the instance that wrote the snapshot read at
/// startup. `epoch::bind` refuses one older than the floor the previous
/// instance recorded, so a partially restored volume is detected.
pub(crate) struct Snapshot {
    dir: Directory,
    key: [u8; 32],
    loaded: Option<u64>,
    epoch: u64,
    /// Digest of the grant the records were made under: of the file's at load
    /// (zero for one that names none), of this instance's in later stores.
    grant: [u8; 32],
}

const BAD_SNAPSHOT: &str = "invalid recovery client snapshot";

// The first 24 bytes identify the owner. Exactly one incarnation per owner.
fn validate<'a>(records: impl Iterator<Item = &'a [u8]>) -> io::Result<()> {
    if !records.is_sorted_by(|a, b| a.first_chunk::<24>() < b.first_chunk::<24>()) {
        return Err(crate::invalid(BAD_SNAPSHOT));
    }
    Ok(())
}

/// Make the record's two files, if a volume does not have them yet.
pub(super) fn provision(private: &File) -> io::Result<()> {
    Directory::of(private)?.provision(FILE, TEMP)
}

/// Remove the client records of a folder that is a restored copy, durably:
/// nobody then reclaims what it says they held.
pub(crate) fn discard(private: &File) -> io::Result<()> {
    let dir = Directory::of(private)?;
    dir.remove(TEMP)?;
    dir.remove(FILE)
}

impl Snapshot {
    /// The epoch stamp of the snapshot read at startup: 0 for a legacy file,
    /// None when there is no file.
    pub(crate) fn loaded(&self) -> Option<u64> {
        self.loaded
    }

    /// Stamp later stores with this instance's epoch.
    pub(crate) fn stamp_with(&mut self, epoch: u64) {
        self.epoch = epoch;
    }

    /// Whether the file read at startup was written under another grant.
    /// Later stores name `grant`.
    pub(crate) fn regrant(&mut self, grant: [u8; 32]) -> bool {
        let other = self.loaded.is_some() && self.grant != grant;
        self.grant = grant;
        other
    }

    pub(crate) fn load(private: &File, key: &[u8; 32]) -> io::Result<(Self, Records)> {
        let dir = Directory::of(private)?;
        let mut snapshot = Self {
            dir,
            key: *key,
            loaded: None,
            epoch: 0,
            grant: [0; 32],
        };
        let Some(file) = snapshot
            .dir
            .existing(FILE, OFlags::RDONLY | OFlags::NONBLOCK)?
        else {
            return Ok((snapshot, Records::new()));
        };
        let mut bytes = Vec::new();
        file.take(u64::try_from(MAX_BYTES + 1).map_err(io::Error::other)?)
            .read_to_end(&mut bytes)?;
        if bytes == NONE {
            return Ok((snapshot, Records::new()));
        }
        snapshot.loaded = Some(0);
        let (body, tag) = bytes
            .split_last_chunk::<32>()
            .ok_or_else(|| crate::invalid(BAD_SNAPSHOT))?;
        if bytes.len() > MAX_BYTES || blake3::keyed_hash(key, body) != *tag {
            return Err(crate::invalid(BAD_SNAPSHOT));
        }
        let granted = body.strip_prefix(VERSION);
        let (payload, width) = if let Some(bytes) = granted.or(body.strip_prefix(UNGRANTED)) {
            let bytes = match granted {
                Some(_) => {
                    let (grant, rest) = bytes
                        .split_first_chunk::<32>()
                        .ok_or_else(|| crate::invalid(BAD_SNAPSHOT))?;
                    snapshot.grant = *grant;
                    rest
                }
                None => bytes,
            };
            let (payload, stamp) = bytes
                .split_last_chunk::<8>()
                .ok_or_else(|| crate::invalid(BAD_SNAPSHOT))?;
            snapshot.loaded = Some(u64::from_be_bytes(*stamp));
            (payload, WIDTH)
        } else if let Some(bytes) = body.strip_prefix(PREVIOUS) {
            (bytes, WIDTH)
        } else {
            (
                body.strip_prefix(LEGACY)
                    .ok_or_else(|| crate::invalid(BAD_SNAPSHOT))?,
                32,
            )
        };
        let chunks = payload.chunks_exact(width);
        if !chunks.remainder().is_empty() || chunks.len() > LIMIT {
            return Err(crate::invalid(BAD_SNAPSHOT));
        }
        // Check order and duplicates before collection can normalize them.
        validate(chunks.clone())?;
        let mut records = Records::new();
        for chunk in chunks {
            let (record, tag) = chunk
                .split_first_chunk::<32>()
                .ok_or_else(|| crate::invalid(BAD_SNAPSHOT))?;
            let kind = match tag {
                [] | [1] => Kind::Eligible,
                [0] => Kind::Participant,
                _ => return Err(crate::invalid(BAD_SNAPSHOT)),
            };
            records.insert(*record, kind);
        }
        Ok((snapshot, records))
    }

    pub(crate) fn store(&self, records: &Records) -> io::Result<()> {
        if records.len() > LIMIT {
            return Err(crate::invalid(BAD_SNAPSHOT));
        }
        validate(records.keys().map(<[u8; 32]>::as_slice))?;
        let mut bytes =
            Vec::with_capacity(VERSION.len() + 32 + records.len() * WIDTH + 8 + blake3::OUT_LEN);
        bytes.extend_from_slice(VERSION);
        bytes.extend_from_slice(&self.grant);
        for (record, kind) in records {
            bytes.extend_from_slice(record);
            bytes.push(*kind as u8);
        }
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        bytes.extend_from_slice(blake3::keyed_hash(&self.key, &bytes).as_bytes());

        self.dir.replace(FILE, TEMP, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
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
        let (snapshot, records) = Snapshot::load(&File::open(&path)?, &KEY)?;
        assert!(records.is_empty());
        let result = test(&path, snapshot);
        fs::remove_dir_all(path)?;
        result
    }

    fn record(i: usize) -> [u8; 32] {
        *blake3::hash(&i.to_be_bytes()).as_bytes()
    }

    fn tagged(mut body: Vec<u8>) -> Vec<u8> {
        body.extend_from_slice(blake3::keyed_hash(&KEY, &body).as_bytes());
        body
    }

    #[test]
    fn legacy_clients_stay_eligible_and_upgrade_only_on_store() -> io::Result<()> {
        fixture(|root, snapshot| {
            snapshot.store(&Records::new())?;
            let path = root.join(FILE);
            let legacy = tagged([b"GNFSCL01".as_slice(), &[1; 32], &[2; 32]].concat());
            fs::write(&path, &legacy)?;
            let (restarted, records) = Snapshot::load(&File::open(root)?, &KEY)?;
            assert_eq!(records.len(), 2);
            assert_eq!(fs::read(&path)?, legacy);
            restarted.store(&records)?;
            assert_eq!(
                fs::read(path)?,
                tagged(
                    [
                        b"GNFSCL04".as_slice(),
                        &[0; 32],
                        &[1; 32],
                        &[1],
                        &[2; 32],
                        &[1],
                        &[0; 8]
                    ]
                    .concat()
                )
            );
            Ok(())
        })
    }

    #[test]
    fn restart_after_interrupted_replacement_and_removal() -> io::Result<()> {
        fixture(|root, snapshot| {
            let records = Records::from([([2; 32], Kind::Participant), ([1; 32], Kind::Eligible)]);
            snapshot.store(&records)?;
            let path = root.join(FILE);
            assert_eq!(
                fs::read(&path)?,
                tagged(
                    [
                        b"GNFSCL04".as_slice(),
                        &[0; 32],
                        &[1; 32],
                        &[1],
                        &[2; 32],
                        &[0],
                        &[0; 8]
                    ]
                    .concat()
                )
            );
            let old = fs::metadata(&path)?;
            assert_eq!(old.mode() & 0o7777, 0o600);
            OpenOptions::new()
                .create_new(true)
                .mode(0o600)
                .write(true)
                .open(root.join(TEMP))?
                .write_all(b"incomplete")?;
            let (restarted, restored) = Snapshot::load(&File::open(root)?, &KEY)?;
            assert_eq!(restored, records);
            restarted.store(&Records::new())?;
            assert_ne!(fs::metadata(path)?.ino(), old.ino());
            assert!(Snapshot::load(&File::open(root)?, &KEY)?.1.is_empty());
            Ok(())
        })
    }

    #[test]
    fn reject_wrong_identity_damage_and_truncation() -> io::Result<()> {
        fixture(|root, snapshot| {
            snapshot.store(&Records::from([(record(1), Kind::Eligible)]))?;
            assert!(Snapshot::load(&File::open(root)?, &[1; 32]).is_err());
            let path = root.join(FILE);
            let mut bytes = fs::read(&path)?;
            let last = bytes.last_mut().ok_or(io::ErrorKind::UnexpectedEof)?;
            *last ^= 1;
            fs::write(&path, bytes)?;
            assert!(Snapshot::load(&File::open(root)?, &KEY).is_err());
            fs::write(path, [])?;
            assert!(Snapshot::load(&File::open(root)?, &KEY).is_err());
            Ok(())
        })
    }

    #[test]
    fn reject_overflow_and_duplicate_incarnations_before_replacing() -> io::Result<()> {
        fixture(|root, snapshot| {
            let records: Records = (0..LIMIT).map(|i| (record(i), Kind::Eligible)).collect();
            snapshot.store(&records)?;
            let mut excess = records.clone();
            excess.insert(record(LIMIT), Kind::Participant);
            assert!(snapshot.store(&excess).is_err());
            let mut other = record(0);
            let verifier = other.last_mut().ok_or(io::ErrorKind::UnexpectedEof)?;
            *verifier ^= 1;
            let duplicate =
                Records::from([(record(0), Kind::Eligible), (other, Kind::Participant)]);
            assert!(snapshot.store(&duplicate).is_err());
            assert_eq!(Snapshot::load(&File::open(root)?, &KEY)?.1, records);
            Ok(())
        })
    }

    #[test]
    fn reject_noncanonical_snapshots_even_with_valid_tag() -> io::Result<()> {
        fixture(|root, snapshot| {
            snapshot.store(&Records::new())?;
            let oversized: std::collections::BTreeSet<_> = (0..=LIMIT).map(record).collect();
            let mut other = [1; 32];
            *other.last_mut().ok_or(io::ErrorKind::UnexpectedEof)? = 2;
            for body in [
                b"GNFSCL00".to_vec(),
                [LEGACY.as_slice(), &[1]].concat(),
                [LEGACY.as_slice(), &[1; 32], &[1; 32]].concat(),
                [LEGACY.as_slice(), &[1; 32], &other].concat(),
                [LEGACY.as_slice(), &[2; 32], &[1; 32]].concat(),
                [VERSION.as_slice(), &[0; 32], &[1], &[0; 8]].concat(),
                [VERSION.as_slice(), &[0; 32], &[1; 32], &[0; 8]].concat(),
                [VERSION.as_slice(), &[0; 32], &[1; 32], &[2], &[0; 8]].concat(),
                [VERSION.as_slice(), &[0; 32], &[1; 32], &[0], &[1; 32], &[1], &[0; 8]].concat(),
                [VERSION.as_slice(), &[1; 32], &[1], &other, &[0], &[0; 8]].concat(),
                [VERSION.as_slice(), &[2; 32], &[0], &[1; 32], &[1], &[0; 8]].concat(),
                LEGACY
                    .iter()
                    .copied()
                    .chain(oversized.iter().flatten().copied())
                    .collect(),
                VERSION
                    .iter()
                    .copied()
                    .chain(oversized.into_iter().flat_map(|r| r.into_iter().chain([1])))
                    .chain([0; 8])
                    .collect(),
            ] {
                fs::write(root.join(FILE), tagged(body))?;
                assert!(Snapshot::load(&File::open(root)?, &KEY).is_err());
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
                    assert!(Snapshot::load(&File::open(root)?, &KEY).is_err());
                }
                assert_eq!(fs::read(&target)?, b"original");
                fs::remove_file(root.join(name))?;
            }
            Ok(())
        })
    }
}

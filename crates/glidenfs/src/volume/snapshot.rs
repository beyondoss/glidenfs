//! The export's single recovery writer replaces the entire client map.
//! Only the committed name is authoritative, even after an interrupted rename.
//!
//! `magic ‖ terms[32] ‖ (id[32] ‖ kind ‖ who[32])* ‖ epoch[8] ‖ tag[32]`: an id
//! is the owner's hash and verifier, `who` the hash of its principal, and
//! `terms` the hash of how the export acts for callers. The tag is keyed by
//! the volume alone, so the grant may change between two starts. At
//! [`LIMIT`] records the file is [`MAX_BYTES`].
use super::durable::{Directory, NONE};
use rustix::fs::OFlags;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
};

const FILE: &str = ".glidenfs-clients";
const TEMP: &str = ".glidenfs-clients.tmp";
/// Older forms, which do not say who a record's client is.
const OLDER: [&[u8; 8]; 3] = [b"GNFSCL01", b"GNFSCL02", b"GNFSCL03"];
const VERSION: &[u8; 8] = b"GNFSCL04";
const WIDTH: usize = 32 + 1 + 32;
pub(crate) const LIMIT: usize = glidenfs_state::RECORDS;
pub(crate) const MAX_BYTES: usize = VERSION.len() + 32 + LIMIT * WIDTH + 8 + blake3::OUT_LEN;

/// One record's value: what its client may do, and the hash of its principal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Entry {
    pub(crate) kind: Kind,
    pub(crate) who: [u8; 32],
}
pub(crate) type Records = BTreeMap<[u8; 32], Entry>;

pub(crate) use glidenfs_kernels::grace::Kind;

/// `loaded` is the epoch of the instance that wrote the snapshot read at
/// startup. `epoch::bind` refuses one older than the floor the previous
/// instance recorded, so a partially restored volume is detected.
pub(crate) struct Snapshot {
    dir: Directory,
    key: [u8; 32],
    /// The terms of this instance, which every store says.
    terms: [u8; 32],
    loaded: Option<u64>,
    epoch: u64,
}

const BAD_SNAPSHOT: &str = "invalid recovery client snapshot";
/// A file of an older server: no migration, so the operator removes it.
const OLD_SNAPSHOT: &str = "client records of an older server; remove private/.glidenfs-clients";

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
    /// The epoch stamp of the snapshot read at startup, None when there is
    /// no file.
    pub(crate) fn loaded(&self) -> Option<u64> {
        self.loaded
    }

    /// Stamp later stores with this instance's epoch.
    pub(crate) fn stamp_with(&mut self, epoch: u64) {
        self.epoch = epoch;
    }

    /// The snapshot in `private`, and whether its records were written under
    /// `terms`. No file holds no records, under any terms.
    pub(crate) fn load(
        private: &File,
        key: &[u8; 32],
        terms: &[u8; 32],
    ) -> io::Result<(Self, Records, bool)> {
        let dir = Directory::of(private)?;
        let mut snapshot = Self {
            dir,
            key: *key,
            terms: *terms,
            loaded: None,
            epoch: 0,
        };
        let Some(file) = snapshot
            .dir
            .existing(FILE, OFlags::RDONLY | OFlags::NONBLOCK)?
        else {
            return Ok((snapshot, Records::new(), true));
        };
        let mut bytes = Vec::new();
        file.take(u64::try_from(MAX_BYTES + 1).map_err(io::Error::other)?)
            .read_to_end(&mut bytes)?;
        if bytes == NONE {
            return Ok((snapshot, Records::new(), true));
        }
        // Read before the tag: an older server's tag was keyed by its grant.
        if OLDER.iter().any(|old| bytes.starts_with(*old)) {
            return Err(crate::invalid(OLD_SNAPSHOT));
        }
        let bad = || crate::invalid(BAD_SNAPSHOT);
        let (body, tag) = bytes.split_last_chunk::<32>().ok_or_else(bad)?;
        if bytes.len() > MAX_BYTES || blake3::keyed_hash(key, body) != *tag {
            return Err(bad());
        }
        let (written, rest) = body
            .strip_prefix(VERSION)
            .and_then(|rest| rest.split_first_chunk::<32>())
            .ok_or_else(bad)?;
        let (payload, stamp) = rest.split_last_chunk::<8>().ok_or_else(bad)?;
        snapshot.loaded = Some(u64::from_be_bytes(*stamp));
        let chunks = payload.chunks_exact(WIDTH);
        if !chunks.remainder().is_empty() || chunks.len() > LIMIT {
            return Err(bad());
        }
        // Check order and duplicates before collection can normalize them.
        validate(chunks.clone())?;
        let mut records = Records::new();
        for chunk in chunks {
            let (id, rest) = chunk.split_first_chunk::<32>().ok_or_else(bad)?;
            let (kind, who) = rest.split_first().ok_or_else(bad)?;
            let kind = match kind {
                1 => Kind::Eligible,
                0 => Kind::Participant,
                _ => return Err(bad()),
            };
            let who = *who.first_chunk::<32>().ok_or_else(bad)?;
            records.insert(*id, Entry { kind, who });
        }
        Ok((snapshot, records, written == terms))
    }

    pub(crate) fn store(&self, records: &Records) -> io::Result<()> {
        if records.len() > LIMIT {
            return Err(crate::invalid(BAD_SNAPSHOT));
        }
        validate(records.keys().map(<[u8; 32]>::as_slice))?;
        let mut bytes = Vec::with_capacity(
            records
                .len()
                .saturating_mul(WIDTH)
                .saturating_add(VERSION.len())
                .saturating_add(32 + 8 + blake3::OUT_LEN),
        );
        bytes.extend_from_slice(VERSION);
        bytes.extend_from_slice(&self.terms);
        for (id, entry) in records {
            bytes.extend_from_slice(id);
            bytes.push(entry.kind as u8);
            bytes.extend_from_slice(&entry.who);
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
    const TERMS: [u8; 32] = [7; 32];

    fn entry(kind: Kind) -> Entry {
        Entry { kind, who: [9; 32] }
    }

    fn row(id: &[u8; 32], kind: u8) -> Vec<u8> {
        [id.as_slice(), &[kind], &[9; 32]].concat()
    }

    fn form(rows: &[Vec<u8>]) -> Vec<u8> {
        [VERSION.as_slice(), &TERMS, &rows.concat(), &[0; 8]].concat()
    }

    fn fixture(test: impl FnOnce(&Path, Snapshot) -> io::Result<()>) -> io::Result<()> {
        let id = getrandom::u64().map_err(io::Error::other)?;
        let path = std::env::temp_dir().join(format!("glidenfs-clients-{id:x}"));
        DirBuilder::new().mode(0o700).create(&path)?;
        let (snapshot, records, _) = Snapshot::load(&File::open(&path)?, &KEY, &TERMS)?;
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

    /// A unit test: only an older server writes these files.
    #[test]
    fn a_file_of_an_older_server_is_refused_by_name() -> io::Result<()> {
        fixture(|root, snapshot| {
            snapshot.store(&Records::new())?;
            for old in OLDER {
                // Its tag was keyed otherwise: the form is judged first.
                fs::write(root.join(FILE), [old.as_slice(), &[0; 40]].concat())?;
                let said = Snapshot::load(&File::open(root)?, &KEY, &TERMS)
                    .err()
                    .map(|e| e.to_string());
                assert_eq!(said.as_deref(), Some(OLD_SNAPSHOT));
            }
            Ok(())
        })
    }

    #[test]
    fn restart_after_interrupted_replacement_and_removal() -> io::Result<()> {
        fixture(|root, snapshot| {
            let records = Records::from([
                ([2; 32], entry(Kind::Participant)),
                ([1; 32], entry(Kind::Eligible)),
            ]);
            snapshot.store(&records)?;
            let path = root.join(FILE);
            assert_eq!(
                fs::read(&path)?,
                tagged(form(&[row(&[1; 32], 1), row(&[2; 32], 0)]))
            );
            let old = fs::metadata(&path)?;
            assert_eq!(old.mode() & 0o7777, 0o600);
            OpenOptions::new()
                .create_new(true)
                .mode(0o600)
                .write(true)
                .open(root.join(TEMP))?
                .write_all(b"incomplete")?;
            let (restarted, restored, same) = Snapshot::load(&File::open(root)?, &KEY, &TERMS)?;
            assert_eq!(restored, records);
            assert!(same);
            assert!(!Snapshot::load(&File::open(root)?, &KEY, &[8; 32])?.2);
            restarted.store(&Records::new())?;
            assert_ne!(fs::metadata(path)?.ino(), old.ino());
            assert!(
                Snapshot::load(&File::open(root)?, &KEY, &TERMS)?
                    .1
                    .is_empty()
            );
            Ok(())
        })
    }

    #[test]
    fn reject_wrong_identity_damage_and_truncation() -> io::Result<()> {
        fixture(|root, snapshot| {
            snapshot.store(&Records::from([(record(1), entry(Kind::Eligible))]))?;
            assert!(Snapshot::load(&File::open(root)?, &[1; 32], &TERMS).is_err());
            let path = root.join(FILE);
            let mut bytes = fs::read(&path)?;
            let last = bytes.last_mut().ok_or(io::ErrorKind::UnexpectedEof)?;
            *last ^= 1;
            fs::write(&path, bytes)?;
            assert!(Snapshot::load(&File::open(root)?, &KEY, &TERMS).is_err());
            fs::write(path, [])?;
            assert!(Snapshot::load(&File::open(root)?, &KEY, &TERMS).is_err());
            Ok(())
        })
    }

    #[test]
    fn reject_overflow_and_duplicate_incarnations_before_replacing() -> io::Result<()> {
        fixture(|root, snapshot| {
            let records: Records = (0..LIMIT)
                .map(|i| (record(i), entry(Kind::Eligible)))
                .collect();
            snapshot.store(&records)?;
            let mut excess = records.clone();
            excess.insert(record(LIMIT), entry(Kind::Participant));
            assert!(snapshot.store(&excess).is_err());
            let mut other = record(0);
            let verifier = other.last_mut().ok_or(io::ErrorKind::UnexpectedEof)?;
            *verifier ^= 1;
            let duplicate = Records::from([
                (record(0), entry(Kind::Eligible)),
                (other, entry(Kind::Participant)),
            ]);
            assert!(snapshot.store(&duplicate).is_err());
            assert_eq!(Snapshot::load(&File::open(root)?, &KEY, &TERMS)?.1, records);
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
                [VERSION.as_slice(), &[1]].concat(),
                form(&[vec![1]]),
                form(&[vec![1; 32]]),
                form(&[row(&[1; 32], 2)]),
                form(&[row(&[1; 32], 0), row(&[1; 32], 1)]),
                form(&[row(&[1; 32], 1), row(&other, 0)]),
                form(&[row(&[2; 32], 0), row(&[1; 32], 1)]),
                form(&oversized.iter().map(|id| row(id, 1)).collect::<Vec<_>>()),
            ] {
                fs::write(root.join(FILE), tagged(body))?;
                assert!(Snapshot::load(&File::open(root)?, &KEY, &TERMS).is_err());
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
                    assert!(Snapshot::load(&File::open(root)?, &KEY, &TERMS).is_err());
                }
                assert_eq!(fs::read(&target)?, b"original");
                fs::remove_file(root.join(name))?;
            }
            Ok(())
        })
    }
}

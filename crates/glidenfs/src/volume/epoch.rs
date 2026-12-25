//! A recovery export holds its root lock from before reservation until
//! the last worker exits. Only the launcher provisions a new lineage.
//!
//! The counter lives in the volume, so a volume started from an older copy
//! counts the same values again. Each start therefore also draws a nonce,
//! which the write verifier and the change values carry beside the counter.
use super::durable::Directory;
use glidenfs_kernels::{
    change::seed,
    commit::{encode_epoch, next_epoch},
};
use rustix::fs::OFlags;
use std::{
    fs::File,
    io::{self, Read},
};

const FILE: &str = ".glidenfs-epoch";
pub(super) const TEMP: &str = ".glidenfs-epoch.tmp";
const NEW: &[u8; 8] = b"GNFSNEW1";
const PREVIOUS: &[u8; 8] = b"GNFSEP01";
const VERSION: &[u8; 8] = b"GNFSEP02";
const WIDTH: usize = 24 + blake3::OUT_LEN;
const OLD_WIDTH: usize = 16 + blake3::OUT_LEN;

const BAD_EPOCH: &str = "invalid write verifier epoch";

/// The client snapshot is older than the one an earlier instance loaded, or
/// newer than this instance's counter: part of the volume was restored.
/// The record is authentic, so this is operator action, not damage.
#[derive(Debug)]
pub(super) struct Rollback {
    pub(super) stamp: u64,
    pub(super) floor: u64,
    pub(super) epoch: u64,
}

impl std::fmt::Display for Rollback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "client snapshot from epoch {} is outside [{}, {}]: the volume was partially restored",
            self.stamp, self.floor, self.epoch
        )
    }
}

impl std::error::Error for Rollback {}

/// The counter and the oldest snapshot stamp this instance may load.
/// A new marker or a `GNFSEP01` record has no floor yet.
fn previous(bytes: &[u8], binding: &[u8; 32]) -> io::Result<(u64, u64)> {
    if bytes == NEW {
        return Ok((0, 0));
    }
    let (body, tag) = bytes
        .split_last_chunk::<32>()
        .ok_or_else(|| crate::invalid(BAD_EPOCH))?;
    if blake3::keyed_hash(binding, body) != *tag {
        return Err(crate::invalid(BAD_EPOCH));
    }
    let (value, floor) = match (body.strip_prefix(VERSION), body.strip_prefix(PREVIOUS)) {
        (Some(value), _) if bytes.len() == WIDTH => {
            let (epoch, floor) = value
                .split_first_chunk::<8>()
                .ok_or_else(|| crate::invalid(BAD_EPOCH))?;
            (
                *epoch,
                // discard: a slice of the wrong length: the length is the whole cause
                u64::from_be_bytes(floor.try_into().map_err(|_| crate::invalid(BAD_EPOCH))?),
            )
        }
        (_, Some(value)) if bytes.len() == OLD_WIDTH => {
            // discard: a slice of the wrong length: the length is the whole cause
            (value.try_into().map_err(|_| crate::invalid(BAD_EPOCH))?, 0)
        }
        _ => return Err(crate::invalid(BAD_EPOCH)),
    };
    let epoch = u64::from_be_bytes(value);
    if epoch == 0 || floor >= epoch {
        return Err(crate::invalid(BAD_EPOCH));
    }
    Ok((epoch, floor))
}

fn record(epoch: u64, floor: u64, binding: &[u8; 32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(WIDTH);
    bytes.extend_from_slice(VERSION);
    bytes.extend_from_slice(&epoch.to_be_bytes());
    bytes.extend_from_slice(&floor.to_be_bytes());
    bytes.extend_from_slice(blake3::keyed_hash(binding, &bytes).as_bytes());
    bytes
}

fn read(dir: &Directory, key: &[u8; 32], handle: &[u8]) -> io::Result<(u64, u64, blake3::Hash)> {
    let file = dir
        .existing(FILE, OFlags::RDONLY | OFlags::NONBLOCK)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing write verifier epoch"))?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(WIDTH + 1).map_err(io::Error::other)?)
        .read_to_end(&mut bytes)?;
    let binding = blake3::Hasher::new_keyed(key)
        .update(b"glidenfs/write-epoch/v1")
        .update(handle)
        .finalize();
    let (epoch, floor) = previous(&bytes, binding.as_bytes())?;
    Ok((epoch, floor, binding))
}

/// Check the loaded client snapshot against the counter and raise the
/// floor to its stamp. Returns this instance's epoch, the stamp for every
/// later snapshot. A snapshot older than the one the previous instance
/// loaded, or not older than this instance, is a partial restore.
/// Restoring the whole directory (snapshot, counter and key together) is
/// invisible here, and its client records may name clients that have since
/// lost their state: whoever restores removes the snapshot.
pub(super) fn bind(
    private: &File,
    key: &[u8; 32],
    handle: &[u8],
    stamp: Option<u64>,
) -> io::Result<u64> {
    let dir = Directory::of(private)?;
    let (epoch, floor, binding) = read(&dir, key, handle)?;
    // A missing snapshot authorizes no reclaim: the safe direction.
    let Some(stamp) = stamp else {
        return Ok(epoch);
    };
    if stamp < floor || stamp >= epoch {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            Rollback {
                stamp,
                floor,
                epoch,
            },
        ));
    }
    if stamp > floor {
        dir.replace(FILE, TEMP, &record(epoch, stamp, binding.as_bytes()))?;
    }
    Ok(epoch)
}

pub(super) fn reserve(
    private: &File,
    key: &[u8; 32],
    handle: &[u8],
    nonce: u64,
) -> io::Result<[u8; 8]> {
    let dir = Directory::of(private)?;
    let (last, floor, binding) = read(&dir, key, handle)?;
    //= rfc8881.txt#section-18.3.3
    //# The server returns a write verifier upon successful completion of the
    //# COMMIT.  The write verifier is used by the client to determine if the
    //# server has restarted between the initial WRITE operations and the
    //# COMMIT.  The client does this by comparing the write verifier
    //# returned from the initial WRITE operations and the verifier returned
    //# by the COMMIT operation.  The server must vary the value of the write
    //# verifier at each server event or instantiation that may lead to a
    //# loss of uncommitted data.  Most commonly this occurs when the server
    //# is restarted; however, other events at the server may result in
    //# uncommitted data loss as well.
    let Some((next, start)) = next_epoch(last).and_then(|next| Some((next, seed(next, nonce)?)))
    else {
        return Err(io::Error::other("write verifier epoch exhausted"));
    };
    // A crash can skip an unused epoch. Publish only after both syncs.
    //= rfc8881.txt#section-18.32.3
    //# The only
    //# guarantees made by the server are that it will not destroy any data
    //# without changing the value of writeverf and that it will not commit
    //# the data and metadata at a level less than that requested by the
    //# client.
    dir.replace(FILE, TEMP, &record(next, floor, binding.as_bytes()))?;
    Ok(encode_epoch(start, mask(key)).to_be_bytes())
}

fn mask(key: &[u8; 32]) -> u64 {
    let mut mask = [0; 8];
    blake3::Hasher::new_keyed(key)
        .update(b"glidenfs/write-mask/v1")
        .finalize_xof()
        .fill(&mut mask);
    u64::from_be_bytes(mask)
}

/// The first change value of the instance, which its verifier from `reserve`
/// carries under the mask (`glidenfs_kernels::change`).
pub(super) fn first_change(verifier: [u8; 8], key: &[u8; 32]) -> u64 {
    u64::from_be_bytes(verifier) ^ mask(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use glidenfs_kernels::change::MAX_EPOCH;
    use std::path::Path;
    use std::{
        fs::{self, DirBuilder, OpenOptions},
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    };

    const KEY: [u8; 32] = [37; 32];
    const ROOT: &[u8] = b"root identity";

    fn fixture(test: impl FnOnce(&Path) -> io::Result<()>) -> io::Result<()> {
        let id = getrandom::u64().map_err(io::Error::other)?;
        let dir = std::env::temp_dir().join(format!("glidenfs-epoch-{id:x}"));
        DirBuilder::new().mode(0o700).create(&dir)?;
        let result = test(&dir);
        fs::remove_dir_all(dir)?;
        result
    }

    fn create(path: &Path, bytes: &[u8]) -> io::Result<()> {
        OpenOptions::new()
            .create_new(true)
            .mode(0o600)
            .write(true)
            .open(path)?
            .write_all(bytes)
    }

    // One instance is one attachment of an export (`Volume::new`), the only
    // production path being server startup. Each recovery-mode attachment
    // reserves exactly one epoch, published durably before the first request.
    // The verifier is epoch ^ mask, so n attachments give n distinct,
    // decodable verifiers.
    // Kept: reserve() on an epoch file with a chosen key and root; the wire sees only one verifier per restart, not the file's counter or per-identity isolation.
    #[test]
    fn every_attachment_reserves_a_distinct_decodable_verifier() -> io::Result<()> {
        fixture(|dir| {
            create(&dir.join(FILE), NEW)?;
            let first = u64::from_be_bytes(reserve(&File::open(dir)?, &KEY, ROOT, 0)?);
            let mask = first ^ (1 << 40);
            let mut seen = std::collections::HashSet::from([first]);
            for epoch in 2..=64u64 {
                let verifier = u64::from_be_bytes(reserve(&File::open(dir)?, &KEY, ROOT, 0)?);
                assert_eq!(verifier ^ mask, epoch << 40);
                assert!(seen.insert(verifier));
            }
            // A different export identity has its own counter, never this one.
            let other = dir.join("other");
            DirBuilder::new().mode(0o700).create(&other)?;
            create(&other.join(FILE), NEW)?;
            let theirs = u64::from_be_bytes(reserve(&File::open(other)?, &KEY, b"other root", 0)?);
            assert_eq!(theirs ^ mask, 1 << 40);
            Ok(())
        })
    }

    // Kept: the epoch file's on-disk format and startup refusals; no wire path writes or damages that file.
    #[test]
    fn successive_reservations_survive_interrupted_staging() -> io::Result<()> {
        fixture(|dir| {
            let file = dir.join(FILE);
            create(&file, NEW)?;
            let first = u64::from_be_bytes(reserve(&File::open(dir)?, &KEY, ROOT, 0)?);
            let before = fs::read(&file)?;
            assert_eq!(before.len(), WIDTH);
            let temp = dir.join(TEMP);
            fs::remove_file(&temp)?;
            fs::create_dir(&temp)?;
            assert!(reserve(&File::open(dir)?, &KEY, ROOT, 0).is_err());
            assert_eq!(fs::read(&file)?, before);
            fs::remove_dir(&temp)?;
            create(&temp, b"interrupted")?;
            let second = u64::from_be_bytes(reserve(&File::open(dir)?, &KEY, ROOT, 0)?);
            //= rfc8881.txt#section-18.3.3
            //= type=test
            //# The server returns a write verifier upon successful completion of the
            //# COMMIT.  The write verifier is used by the client to determine if the
            //# server has restarted between the initial WRITE operations and the
            //# COMMIT.  The client does this by comparing the write verifier
            //# returned from the initial WRITE operations and the verifier returned
            //# by the COMMIT operation.  The server must vary the value of the write
            //# verifier at each server event or instantiation that may lead to a
            //# loss of uncommitted data.  Most commonly this occurs when the server
            //# is restarted; however, other events at the server may result in
            //# uncommitted data loss as well.
            assert_eq!(first ^ second, (1 ^ 2) << 40);
            // The record the second replaced is kept, to be written over.
            assert_eq!(fs::read(&temp)?, before);
            let third = u64::from_be_bytes(reserve(&File::open(dir)?, &KEY, ROOT, 0)?);
            //= rfc8881.txt#section-18.32.3
            //= type=test
            //# The only
            //# guarantees made by the server are that it will not destroy any data
            //# without changing the value of writeverf and that it will not commit
            //# the data and metadata at a level less than that requested by the
            //# client.
            assert_eq!(second ^ third, (2 ^ 3) << 40);
            assert_ne!(third, first);
            assert_eq!(fs::metadata(file)?.permissions().mode() & 0o7777, 0o600);
            Ok(())
        })
    }

    // Kept: the epoch file's on-disk format and startup refusals; no wire path writes or damages that file.
    #[test]
    fn missing_damaged_foreign_and_exhausted_epochs_stop_startup() -> io::Result<()> {
        fixture(|dir| {
            let file = dir.join(FILE);
            let attempt = || reserve(&File::open(dir)?, &KEY, ROOT, 0);
            assert!(attempt().is_err());
            create(&file, NEW)?;
            attempt()?;
            let good = fs::read(&file)?;
            assert!(reserve(&File::open(dir)?, &[42; 32], ROOT, 0).is_err());
            assert!(reserve(&File::open(dir)?, &KEY, b"replacement", 0).is_err());
            assert_eq!(fs::read(&file)?, good);
            for len in 0..WIDTH {
                fs::write(
                    &file,
                    good.get(..len).ok_or_else(|| crate::invalid(BAD_EPOCH))?,
                )?;
                assert!(attempt().is_err());
            }
            for i in 0..WIDTH {
                let mut damaged = good.clone();
                *damaged
                    .get_mut(i)
                    .ok_or_else(|| crate::invalid(BAD_EPOCH))? ^= 1;
                fs::write(&file, damaged)?;
                assert!(attempt().is_err());
            }
            fs::write(&file, [good.as_slice(), b"x"].concat())?;
            assert!(attempt().is_err());
            let binding = blake3::Hasher::new_keyed(&KEY)
                .update(b"glidenfs/write-epoch/v1")
                .update(ROOT)
                .finalize();
            // RFC 8881 §18.32.3: the counter only grows. A record whose counter
            // is zero, or not above its own floor, is not one this server wrote.
            for (epoch, floor) in [(0, 0), (5, 5), (5, 9)] {
                fs::write(&file, record(epoch, floor, binding.as_bytes()))?;
                assert!(attempt().is_err(), "epoch {epoch} floor {floor}");
            }
            fs::write(&file, record(MAX_EPOCH - 1, 0, binding.as_bytes()))?;
            attempt()?;
            assert!(attempt().is_err());
            assert_eq!(fs::read(&file)?, record(MAX_EPOCH, 0, binding.as_bytes()));
            Ok(())
        })
    }

    fn rolled_back(result: io::Result<u64>) -> Option<(u64, u64, u64)> {
        let error = result.err()?;
        let r = error.get_ref()?.downcast_ref::<Rollback>()?;
        Some((r.stamp, r.floor, r.epoch))
    }

    // Restoring one file of the volume against the other is refused with
    // a typed error. The floor is the stamp the previous instance loaded.
    // Kept: the epoch file's on-disk format and startup refusals; no wire path writes or damages that file.
    #[test]
    fn a_snapshot_older_than_the_counters_floor_is_refused() -> io::Result<()> {
        fixture(|dir| {
            create(&dir.join(FILE), NEW)?;
            // Boot 1 (epoch 1): no snapshot yet.
            reserve(&File::open(dir)?, &KEY, ROOT, 0)?;
            assert_eq!(bind(&File::open(dir)?, &KEY, ROOT, None)?, 1);
            // Boot 2 (epoch 2): the snapshot written in boot 1 is stamp 1.
            reserve(&File::open(dir)?, &KEY, ROOT, 0)?;
            assert_eq!(bind(&File::open(dir)?, &KEY, ROOT, Some(1))?, 2);
            // Boot 3 loads a snapshot rewritten in boot 2 (stamp 2).
            reserve(&File::open(dir)?, &KEY, ROOT, 0)?;
            assert_eq!(bind(&File::open(dir)?, &KEY, ROOT, Some(2))?, 3);
            // Boot 4: an operator restored the stamp-1 snapshot with the
            // newer counter. Floor is 2.
            reserve(&File::open(dir)?, &KEY, ROOT, 0)?;
            let before = fs::read(dir.join(FILE))?;
            assert_eq!(
                rolled_back(bind(&File::open(dir)?, &KEY, ROOT, Some(1))),
                Some((1, 2, 4))
            );
            assert_eq!(fs::read(dir.join(FILE))?, before);
            // A legacy snapshot (stamp 0) is older still.
            assert_eq!(
                rolled_back(bind(&File::open(dir)?, &KEY, ROOT, Some(0))),
                Some((0, 2, 4))
            );
            // A snapshot from this or a later epoch means the counter was
            // restored instead.
            assert_eq!(
                rolled_back(bind(&File::open(dir)?, &KEY, ROOT, Some(4))),
                Some((4, 2, 4))
            );
            assert_eq!(
                rolled_back(bind(&File::open(dir)?, &KEY, ROOT, Some(9))),
                Some((9, 2, 4))
            );
            // The current one, and a missing snapshot, load.
            assert_eq!(bind(&File::open(dir)?, &KEY, ROOT, Some(2))?, 4);
            assert_eq!(bind(&File::open(dir)?, &KEY, ROOT, None)?, 4);
            assert_eq!(bind(&File::open(dir)?, &KEY, ROOT, Some(3))?, 4);
            // The floor moved to 3 and a reservation keeps it.
            assert_eq!(
                rolled_back(bind(&File::open(dir)?, &KEY, ROOT, Some(2))),
                Some((2, 3, 4))
            );
            reserve(&File::open(dir)?, &KEY, ROOT, 0)?;
            assert_eq!(
                rolled_back(bind(&File::open(dir)?, &KEY, ROOT, Some(2))),
                Some((2, 3, 5))
            );
            Ok(())
        })
    }

    // B-8: an older valid snapshot file restored next to a newer counter
    // does not load. Each boot is reserve, load, bind, then stores.
    // Kept: the epoch file's on-disk format and startup refusals; no wire path writes or damages that file.
    #[test]
    fn a_restored_older_snapshot_file_is_refused_at_startup() -> io::Result<()> {
        use super::super::snapshot::{Entry, Kind, Records, Snapshot};
        fixture(|dir| {
            create(&dir.join(FILE), NEW)?;
            let boot = || -> io::Result<(Snapshot, Records)> {
                reserve(&File::open(dir)?, &KEY, ROOT, 0)?;
                let (mut snapshot, records, _) = Snapshot::load(&File::open(dir)?, &KEY, &KEY)?;
                let epoch = bind(&File::open(dir)?, &KEY, ROOT, snapshot.loaded())?;
                snapshot.stamp_with(epoch);
                Ok((snapshot, records))
            };
            let held = |kind| Entry { kind, who: [9; 32] };
            let a = Records::from([([1; 32], held(Kind::Eligible))]);
            let b = Records::from([
                ([1; 32], held(Kind::Eligible)),
                ([2; 32], held(Kind::Participant)),
            ]);
            let (snapshot, _) = boot()?;
            snapshot.store(&a)?;
            let first = fs::read(dir.join(".glidenfs-clients"))?;
            let (snapshot, records) = boot()?;
            assert_eq!(records, a);
            snapshot.store(&b)?;
            let (_, records) = boot()?;
            assert_eq!(records, b);
            // The operator restores the first snapshot, nothing else.
            let path = dir.join(".glidenfs-clients");
            fs::write(&path, first)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            let error = boot().err().ok_or_else(|| crate::invalid(BAD_EPOCH))?;
            let rollback = error.get_ref().and_then(|e| e.downcast_ref::<Rollback>());
            assert!(rollback.is_some_and(|r| (r.stamp, r.floor) == (1, 2)));
            Ok(())
        })
    }

    // Kept: the epoch file's on-disk format and startup refusals; no wire path writes or damages that file.
    #[test]
    fn epoch_records_without_a_floor_load_with_floor_zero() -> io::Result<()> {
        fixture(|dir| {
            let binding = blake3::Hasher::new_keyed(&KEY)
                .update(b"glidenfs/write-epoch/v1")
                .update(ROOT)
                .finalize();
            let mut old = [PREVIOUS.as_slice(), &7_u64.to_be_bytes()].concat();
            old.extend_from_slice(blake3::keyed_hash(binding.as_bytes(), &old).as_bytes());
            fs::write(dir.join(FILE), &old)?;
            create_private(dir)?;
            assert_eq!(bind(&File::open(dir)?, &KEY, ROOT, Some(0))?, 7);
            Ok(())
        })
    }

    fn create_private(dir: &Path) -> io::Result<()> {
        fs::set_permissions(dir.join(FILE), fs::Permissions::from_mode(0o600))
    }

    // Kept: the epoch file's on-disk format and startup refusals; no wire path writes or damages that file.
    #[test]
    fn reservation_requires_private_state() -> io::Result<()> {
        fixture(|dir| {
            let other = dir.join("private");
            create(&other, NEW)?;
            for name in [FILE, TEMP] {
                if name == TEMP {
                    create(&dir.join(FILE), NEW)?;
                }
                let path = dir.join(name);
                symlink(&other, &path)?;
                assert!(reserve(&File::open(dir)?, &KEY, ROOT, 0).is_err());
                fs::remove_file(&path)?;
                fs::hard_link(&other, &path)?;
                assert!(reserve(&File::open(dir)?, &KEY, ROOT, 0).is_err());
                fs::remove_file(&path)?;
                create(&path, NEW)?;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
                assert!(reserve(&File::open(dir)?, &KEY, ROOT, 0).is_err());
                fs::remove_file(path)?;
            }
            assert_eq!(fs::read(other)?, NEW);
            Ok(())
        })
    }

    // A power loss between staging and publication (a recorded cascade
    // point). The child dies at the seam; the published epoch is unchanged,
    // a later instance still gets a verifier no earlier one had.
    #[cfg(feature = "fixture")]
    const DIR: &str = "GLIDENFS_FAULT_DIR";

    #[cfg(feature = "fixture")]
    fn child(dir: &Path, plan: &str) -> io::Result<std::process::Child> {
        std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "volume::epoch::tests::staging_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(DIR, dir)
            .env("GLIDENFS_FAULT", plan)
            .spawn()
    }

    #[cfg(feature = "fixture")]
    #[test]
    fn staging_child() -> io::Result<()> {
        let Some(dir) = std::env::var_os(DIR) else {
            return Ok(());
        };
        reserve(&File::open(Path::new(&dir))?, &KEY, ROOT, 0)?;
        Err(io::Error::other("the fault did not fire"))
    }

    #[cfg(feature = "fixture")]
    // Kept: the epoch file's on-disk format and startup refusals; no wire path writes or damages that file.
    #[test]
    fn a_kill_between_staging_and_publication_never_repeats_a_verifier() -> io::Result<()> {
        use std::os::unix::process::ExitStatusExt;
        fixture(|dir| {
            create(&dir.join(FILE), NEW)?;
            let first = reserve(&File::open(dir)?, &KEY, ROOT, 0)?;
            let before = fs::read(dir.join(FILE))?;
            let status = child(dir, "epoch-staged=kill")?.wait()?;
            assert_eq!(status.signal(), Some(9));
            // Staged, not published.
            assert_eq!(fs::read(dir.join(FILE))?, before);
            assert_ne!(fs::read(dir.join(TEMP))?, before);
            // A second cut while stalled at the same point.
            let ready = dir.join("ready");
            let mut stalled = child(dir, &format!("epoch-staged=stall:{}", ready.display()))?;
            while !ready.exists() {
                assert!(stalled.try_wait()?.is_none(), "child ended before the seam");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            stalled.kill()?;
            assert_eq!(stalled.wait()?.signal(), Some(9));
            assert_eq!(fs::read(dir.join(FILE))?, before);
            // Recovery: the next instance publishes, and differs from every earlier one.
            let next = reserve(&File::open(dir)?, &KEY, ROOT, 0)?;
            assert_ne!(next, first);
            assert_ne!(fs::read(dir.join(FILE))?, before);
            Ok(())
        })
    }
}

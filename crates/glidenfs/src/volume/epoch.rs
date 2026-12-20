//! A recovery export holds its root lock from before reservation until
//! the last worker exits. Only the launcher provisions a new lineage.
use super::durable::Directory;
use glidenfs_kernels::commit::{encode_epoch, next_epoch};
use rustix::fs::OFlags;
use std::{
    io::{self, Read},
    path::Path,
};

const FILE: &str = ".glidenfs-epoch";
const TEMP: &str = ".glidenfs-epoch.tmp";
const NEW: &[u8; 8] = b"GNFSNEW1";
const VERSION: &[u8; 8] = b"GNFSEP01";
const WIDTH: usize = 16 + blake3::OUT_LEN;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid write verifier epoch")
}

fn previous(bytes: &[u8], binding: &[u8; 32]) -> io::Result<u64> {
    if bytes == NEW {
        return Ok(0);
    }
    let (body, tag) = bytes.split_last_chunk::<32>().ok_or_else(invalid)?;
    if bytes.len() != WIDTH || blake3::keyed_hash(binding, body) != *tag {
        return Err(invalid());
    }
    let value = body.strip_prefix(VERSION).ok_or_else(invalid)?;
    let epoch = u64::from_be_bytes(value.try_into().map_err(|_| invalid())?);
    if epoch == 0 {
        return Err(invalid());
    }
    Ok(epoch)
}

fn record(epoch: u64, binding: &[u8; 32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(WIDTH);
    bytes.extend_from_slice(VERSION);
    bytes.extend_from_slice(&epoch.to_be_bytes());
    bytes.extend_from_slice(blake3::keyed_hash(binding, &bytes).as_bytes());
    bytes
}

pub(super) fn reserve(root: &Path, key: &[u8; 32], handle: &[u8]) -> io::Result<[u8; 8]> {
    let dir = Directory::open(root)?;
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
    let last = previous(&bytes, binding.as_bytes())?;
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
    let Some(next) = next_epoch(last) else {
        return Err(io::Error::other("write verifier epoch exhausted"));
    };
    // A crash can skip an unused epoch. Publish only after both syncs.
    //= rfc8881.txt#section-18.32.3
    //# The only
    //# guarantees made by the server are that it will not destroy any data
    //# without changing the value of writeverf and that it will not commit
    //# the data and metadata at a level less than that requested by the
    //# client.
    dir.replace(FILE, TEMP, &record(next, binding.as_bytes()))?;
    let mut mask = [0; 8];
    blake3::Hasher::new_keyed(key)
        .update(b"glidenfs/write-mask/v1")
        .finalize_xof()
        .fill(&mut mask);
    Ok(encode_epoch(next, u64::from_be_bytes(mask)).to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn successive_reservations_survive_interrupted_staging() -> io::Result<()> {
        fixture(|dir| {
            let file = dir.join(FILE);
            create(&file, NEW)?;
            let first = u64::from_be_bytes(reserve(dir, &KEY, ROOT)?);
            let before = fs::read(&file)?;
            assert_eq!(before.len(), WIDTH);
            let temp = dir.join(TEMP);
            fs::create_dir(&temp)?;
            assert!(reserve(dir, &KEY, ROOT).is_err());
            assert_eq!(fs::read(&file)?, before);
            fs::remove_dir(&temp)?;
            create(&temp, b"interrupted")?;
            let second = u64::from_be_bytes(reserve(dir, &KEY, ROOT)?);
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
            assert_eq!(first ^ second, 1 ^ 2);
            assert!(!temp.try_exists()?);
            let third = u64::from_be_bytes(reserve(dir, &KEY, ROOT)?);
            //= rfc8881.txt#section-18.32.3
            //= type=test
            //# The only
            //# guarantees made by the server are that it will not destroy any data
            //# without changing the value of writeverf and that it will not commit
            //# the data and metadata at a level less than that requested by the
            //# client.
            assert_eq!(second ^ third, 2 ^ 3);
            assert_ne!(third, first);
            assert_eq!(fs::metadata(file)?.permissions().mode() & 0o7777, 0o600);
            Ok(())
        })
    }

    #[test]
    fn missing_damaged_foreign_and_exhausted_epochs_stop_startup() -> io::Result<()> {
        fixture(|dir| {
            let file = dir.join(FILE);
            let attempt = || reserve(dir, &KEY, ROOT);
            assert!(attempt().is_err());
            create(&file, NEW)?;
            attempt()?;
            let good = fs::read(&file)?;
            assert!(reserve(dir, &[42; 32], ROOT).is_err());
            assert!(reserve(dir, &KEY, b"replacement").is_err());
            assert_eq!(fs::read(&file)?, good);
            for len in 0..WIDTH {
                fs::write(&file, good.get(..len).ok_or_else(invalid)?)?;
                assert!(attempt().is_err());
            }
            for i in 0..WIDTH {
                let mut damaged = good.clone();
                *damaged.get_mut(i).ok_or_else(invalid)? ^= 1;
                fs::write(&file, damaged)?;
                assert!(attempt().is_err());
            }
            fs::write(&file, [good.as_slice(), b"x"].concat())?;
            assert!(attempt().is_err());
            let binding = blake3::Hasher::new_keyed(&KEY)
                .update(b"glidenfs/write-epoch/v1")
                .update(ROOT)
                .finalize();
            fs::write(&file, record(0, binding.as_bytes()))?;
            assert!(attempt().is_err());
            fs::write(&file, record(u64::MAX - 1, binding.as_bytes()))?;
            attempt()?;
            assert!(attempt().is_err());
            assert_eq!(fs::read(&file)?, record(u64::MAX, binding.as_bytes()));
            Ok(())
        })
    }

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
                assert!(reserve(dir, &KEY, ROOT).is_err());
                fs::remove_file(&path)?;
                fs::hard_link(&other, &path)?;
                assert!(reserve(dir, &KEY, ROOT).is_err());
                fs::remove_file(&path)?;
                create(&path, NEW)?;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
                assert!(reserve(dir, &KEY, ROOT).is_err());
                fs::remove_file(path)?;
            }
            assert_eq!(fs::read(other)?, NEW);
            Ok(())
        })
    }
}

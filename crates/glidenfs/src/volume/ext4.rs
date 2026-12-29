//! Fixture: a loop-mounted ext4 file system for the tests of persistent
//! (recovery) mode. That mode refuses tmpfs and anything but ext4 (RFC 8881
//! §18.32.4 stable storage; `storage::require_durable`), and the sandbox's
//! `/tmp` is tmpfs, so a test makes its own: a sparse image, `mkfs.ext4`,
//! `mount -o loop`.
//!
//! Mounting needs root. The fixture runs `mount` directly as root and through
//! `sudo -n` otherwise. When it cannot mount it fails the test with the
//! command's own output; it never skips, because a skipped persistent-mode
//! test would read as a passing one.
//!
//! To run these tests, use a machine where the user may `sudo -n mount`, such
//! as an E2B sandbox: `gnfs-e2b.sh --worktree . -- cargo test -p glidenfs
//! --lib -- persistent`. Nothing here is compiled into a build without
//! `cfg(test)`.
use super::*;
use std::{os::unix::fs::OpenOptionsExt, path::PathBuf, process::Command};

/// Size of the sparse image. ext4 needs about 1 MiB of metadata at this size,
/// leaving room for every test tree.
const IMAGE_BYTES: u64 = 64 << 20;
/// A recovery export keeps its identity key in the export's parent directory,
/// as 32 bytes, mode 0600 (`recovery::read_key`).
const KEY_FILE: &str = ".glidenfs-key";
/// The write-verifier epoch file of a new export (`epoch::NEW`).
const EPOCH_FILE: &str = ".glidenfs-epoch";
const EPOCH_NEW: &[u8; 8] = b"GNFSNEW1";

/// Size of the tmpfs that holds the image of [`Ext4::on_small_backing`]: room
/// for mkfs (its journal and tables) and a few MiB of data, and no more.
const BACKING_BYTES: u64 = 24 << 20;

pub(crate) struct Ext4 {
    /// Holds the image and the mount point; removed on drop.
    dir: PathBuf,
    mount: PathBuf,
    /// A tmpfs of [`BACKING_BYTES`] holding the image, for a fixture whose
    /// backing store can run out of space.
    backing: Option<PathBuf>,
    bytes: u64,
    /// The block size to format with, for a test that needs one; else
    /// whatever `mke2fs.conf` picks on this machine.
    block: Option<u32>,
}

/// Run `program args`, as root through `sudo -n` when this process is not
/// root. A failure carries the command and its output.
pub(super) fn privileged(program: &str, args: &[&std::ffi::OsStr]) -> io::Result<()> {
    let root = rustix::process::geteuid().is_root();
    let mut command = if root {
        Command::new(program)
    } else {
        let mut sudo = Command::new("sudo");
        sudo.args(["-n", program]);
        sudo
    };
    let out = command.args(args).output()?;
    if out.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{program} {args:?} failed ({}): {}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )))
}

impl Ext4 {
    /// A fresh ext4 mount holding `export/`, the key and the epoch file.
    pub(crate) fn new() -> io::Result<Self> {
        Self::build(false, IMAGE_BYTES, None)
    }

    /// As [`Self::new`], with room for what a grant sets aside.
    pub(crate) fn roomy() -> io::Result<Self> {
        Self::build(false, 2 << 30, None)
    }

    /// As [`Self::new`], with a volume of `bytes`.
    /// The image is sparse.
    pub(crate) fn sized(bytes: u64) -> io::Result<Self> {
        Self::build(false, bytes, None)
    }

    /// As [`Self::sized`], formatted with blocks of `block` bytes.
    pub(crate) fn with_blocks(bytes: u64, block: u32) -> io::Result<Self> {
        Self::build(false, bytes, Some(block))
    }

    /// As [`Self::new`], with the image on a tmpfs of [`BACKING_BYTES`]. Once
    /// [`Self::exhaust_backing`] has filled that tmpfs, the kernel cannot
    /// write a page of the image, so writeback of the ext4 on it fails with a
    /// real EIO (the loop device reports the failed write; ext4 aborts its
    /// journal). No device-mapper or fault injection is needed.
    pub(crate) fn on_small_backing() -> io::Result<Self> {
        Self::build(true, IMAGE_BYTES, None)
    }

    fn build(small_backing: bool, bytes: u64, block: Option<u32>) -> io::Result<Self> {
        let dir =
            std::env::temp_dir().join(format!("glidenfs-ext4-{:x}", u64::from_be_bytes(random()?)));
        let mount = dir.join("mount");
        std::fs::create_dir_all(&mount)?;
        let backing = small_backing.then(|| dir.join("backing"));
        let this = Self {
            dir,
            mount,
            backing,
            bytes,
            block,
        };
        this.format_and_mount()
            .map_err(|e| io::Error::other(format!("persistent-mode fixture: {e}")))?;
        Ok(this)
    }

    /// Write into the backing tmpfs until it is full (ENOSPC), so no page of
    /// the image can be allocated afterwards.
    pub(crate) fn exhaust_backing(&self) -> io::Result<()> {
        let backing = self.backing.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        let mut filler = std::fs::File::create(backing.join("filler"))?;
        let block = [0xa5u8; 1 << 16];
        loop {
            match io::Write::write_all(&mut filler, &block) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(rustix::io::Errno::NOSPC.raw_os_error()) => {
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn format_and_mount(&self) -> io::Result<()> {
        let image = match &self.backing {
            Some(backing) => {
                std::fs::create_dir(backing)?;
                privileged(
                    "mount",
                    &[
                        "-t".as_ref(),
                        "tmpfs".as_ref(),
                        "-o".as_ref(),
                        format!("size={BACKING_BYTES}").as_ref(),
                        "tmpfs".as_ref(),
                        backing.as_os_str(),
                    ],
                )?;
                let owner = format!(
                    "{}:{}",
                    rustix::process::geteuid().as_raw(),
                    rustix::process::getegid().as_raw()
                );
                privileged("chown", &[owner.as_ref(), backing.as_os_str()])?;
                backing.join("image")
            }
            None => self.dir.join("image"),
        };
        std::fs::File::create(&image)?.set_len(self.bytes)?;
        let block = self.block.map(|block| block.to_string());
        let mut args: Vec<&std::ffi::OsStr> = vec!["-q".as_ref(), "-F".as_ref()];
        if let Some(block) = &block {
            args.extend([std::ffi::OsStr::new("-b"), block.as_ref()]);
        }
        args.push(image.as_os_str());
        privileged("mkfs.ext4", &args)?;
        privileged(
            "mount",
            &[
                "-o".as_ref(),
                "loop".as_ref(),
                image.as_os_str(),
                self.mount.as_os_str(),
            ],
        )?;
        let owner = format!(
            "{}:{}",
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw()
        );
        privileged("chown", &[owner.as_ref(), self.mount.as_os_str()])?;
        std::fs::create_dir(self.export())?;
        let key: [u8; 32] = random()?;
        for (name, contents) in [(KEY_FILE, &key[..]), (EPOCH_FILE, &EPOCH_NEW[..])] {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(self.mount.join(name))?;
            io::Write::write_all(&mut file, contents)?;
            file.sync_all()?;
        }
        Ok(())
    }

    /// The export directory; its parent holds the key and the epoch file.
    pub(crate) fn export(&self) -> PathBuf {
        self.mount.join("export")
    }

    /// One attachment of the export in persistent mode. Drop the volume and
    /// call again to restart the server on the same storage.
    pub(crate) fn attach(&self) -> io::Result<Volume> {
        Volume::build(&self.export(), 1, true)
    }
}

impl Drop for Ext4 {
    fn drop(&mut self) {
        // Detach the mount before deleting the image under it. A failure leaves
        // a stale mount in a temp dir, so say so rather than hide it.
        let mut mounts = vec![self.mount.as_os_str()];
        mounts.extend(self.backing.iter().map(|b| b.as_os_str()));
        for mount in mounts {
            // Lazy: a descriptor of the export may outlive it a moment.
            if let Err(e) = privileged("umount", &["-l".as_ref(), mount]) {
                eprintln!("persistent-mode fixture: {e}");
                return;
            }
        }
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            eprintln!("persistent-mode fixture: {e}");
        }
    }
}

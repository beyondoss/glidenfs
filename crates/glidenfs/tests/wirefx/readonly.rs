//! ST-O18: an export on a read-only filesystem, over the wire. The fixture
//! mounts a tmpfs and remounts it read-only, which needs `sudo -n` (the E2B user has it), so the test
//! is `#[ignore]` and the E2B runner names it (`-- --ignored readonly`). On
//! a host without root it fails with the mount error; it never passes empty.

use crate::{
    server::{Server, Turn, Who, fresh_root},
    wire::{Client, Dec, Enc, Res, fail, nfs},
};
use std::{path::Path, process::Command};

const READ_ACCESS: u32 = 1;
const WRITE_ACCESS: u32 = 2;
const DENY_NONE: u32 = 0;
const CREATE_GUARDED: u32 = 1;
const OPEN_NOCREATE: u32 = 0;
const CLAIM_NULL: u32 = 0;
const ROFS: u32 = 30;

/// A tmpfs on `at` that holds `v000/existing` and is mounted read-only.
struct ReadOnly<'a>(&'a Path);

impl<'a> ReadOnly<'a> {
    fn mount(at: &'a Path) -> Res<Self> {
        let run = |args: &[&str]| -> Res<()> {
            let out = Command::new("sudo")
                .args(["-n", "mount"])
                .args(args)
                .output()
                .map_err(|e| format!("mount: {e}"))?;
            if out.status.success() {
                Ok(())
            } else {
                fail(format!(
                    "mount {args:?}: {}",
                    String::from_utf8_lossy(&out.stderr)
                ))
            }
        };
        let at_str = at.to_str().ok_or("non-UTF-8 mount point")?;
        run(&["-t", "tmpfs", "-o", "mode=0777", "tmpfs", at_str])?;
        let mounted = Self(at);
        std::fs::create_dir_all(at.join("v000")).map_err(|e| e.to_string())?;
        std::fs::write(at.join("v000/existing"), b"data").map_err(|e| e.to_string())?;
        run(&["-o", "remount,ro", at_str])?;
        Ok(mounted)
    }
}

impl Drop for ReadOnly<'_> {
    fn drop(&mut self) {
        let _ = Command::new("sudo")
            .args(["-n", "umount"])
            .arg(self.0)
            .status();
    }
}

fn open_in_v000(c: &mut Client, access: u32, create: Option<&[u8]>, name: &[u8]) -> Res<u32> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTROOTFH)
        .word(nfs::LOOKUP)
        .opaque(b"v000")
        .words(&[nfs::OPEN, 0, access, DENY_NONE])
        .quad(c.clientid)
        .opaque(b"ro-owner");
    match create {
        Some(_) => ops.words(&[1, CREATE_GUARDED, 0, 0]),
        None => ops.word(OPEN_NOCREATE),
    };
    ops.word(CLAIM_NULL).opaque(name);
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    d.ok(nfs::PUTROOTFH)?;
    d.ok(nfs::LOOKUP)?;
    d.op(nfs::OPEN)
}

/// RFC 8881 §15.1 NFS4ERR_ROFS "a modifying operation was attempted on a
/// read-only file system", and §18.16.5 lists it among OPEN's errors: an
/// OPEN that asks for WRITE access to a file on a read-only filesystem, or
/// that would create one, is NFS4ERR_ROFS, while an OPEN for READ of the
/// same file is granted. Closes ST-O18.
#[test]
#[ignore = "mounts a read-only tmpfs: needs passwordless sudo (E2B runner: -- --ignored readonly)"]
fn st_o18_open_for_write_or_create_on_a_read_only_filesystem_is_rofs() -> Res<()> {
    let _turn = Turn::real_lease();
    let root = fresh_root("rofs", false)?;
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    let _mount = ReadOnly::mount(&root)?;
    let server = Server::start(std::slice::from_ref(&root), false)?;
    let mut c = server.returning(Who {
        owner: b"ro-client",
        verifier: 1,
    })?;
    let mut ops = Enc::default();
    ops.words(&[nfs::RECLAIM_COMPLETE, 0]);
    Dec(&c.run(&ops, 1)?.rest).ok(nfs::RECLAIM_COMPLETE)?;
    let read = open_in_v000(&mut c, READ_ACCESS, None, b"existing")?;
    let write = open_in_v000(&mut c, WRITE_ACCESS, None, b"existing")?;
    let create = open_in_v000(&mut c, WRITE_ACCESS, Some(b""), b"fresh")?;
    if (read, write, create) != (nfs::OK, ROFS, ROFS) {
        return fail(format!(
            "OPEN read/write/create on a read-only filesystem gave {read}/{write}/{create}"
        ));
    }
    Ok(())
}

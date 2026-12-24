//! Independent dispatcher tests for the gap rows of `verify/audit/io-recovery.md`.
//! Every expectation is derived from the RFC 8881 text cited at the test,
//! never from what the code returns. Tables are enumerated, not sampled.
#![allow(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::type_complexity,
    reason = "test tables on small known sizes"
)]
use super::*;
use crate::status::FBIG;
use crate::{ids::ClientId, volume::tests::Served};
use std::process::Command;

pub(super) const ANONYMOUS: [u8; 16] = [0; 16];

pub(super) fn export(
    content: &[u8],
    test: impl FnOnce(&Served, ObjectId, &Path) -> Result<()>,
) -> Result<()> {
    let root =
        std::env::temp_dir().join(format!("glidenfs-gaps-{:x}", u64::from_be_bytes(random()?)));
    std::fs::create_dir(&root)?;
    let run = || -> Result<()> {
        let path = root.join("file");
        std::fs::write(&path, content)?;
        let volume = Served::new(&root)?;
        let node = volume.child(volume.root_id(), b"file")?;
        test(&volume, node, &path)
    };
    let result = run();
    std::fs::remove_dir_all(root)?;
    result
}

pub(super) fn write_op(
    files: &mut Files<'_>,
    id: [u8; 16],
    offset: u64,
    stable: u32,
    data: &[u8],
) -> Result<u32> {
    let mut args = Output::default();
    args.0.extend_from_slice(&id);
    args.quad(offset);
    args.word(stable);
    args.opaque(data)?;
    let mut out = Output::default();
    files.operation(38, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    Ok(Input(&out.0).word()?)
}

// RFC 8881 Table 12 and 15.1: WRITE may fail with NOSPC, DQUOT, FBIG, ROFS or
// IO. The kernel reports the same conditions as ENOSPC 28, EDQUOT 122, EFBIG
// 27, EROFS 30, EIO 5. NFS status values are fixed by RFC 8881 section 15.1.
// Kept: an errno table; the wire cannot make the kernel return each errno.
#[test]
fn storage_errors_map_to_the_nfs_status_of_table_12() {
    use rustix::io::Errno;
    for (errno, status) in [
        (Errno::NOSPC, 28),
        (Errno::DQUOT, 69),
        (Errno::FBIG, 27),
        (Errno::ROFS, 30),
        (Errno::IO, 5),
        (Errno::DOM, 5),
    ] {
        assert_eq!(Status::from(errno), Status(status), "{errno:?}");
    }
}

// B-5: RLIMIT_FSIZE. A write crossing the limit is partial (RFC 18.32.3: the
// server MAY write fewer bytes), a write at the limit writes nothing and
// fails FBIG (Table 12), and the process survives SIGXFSZ. Without the
// handler the kernel ends the process; the second child proves the test
// would catch a missing handler. The work runs in children because the
// limit is process-wide. A child's output goes to pipes: inherited, it could
// be a file past the limit (cargo test > log), where the harness's own
// print would fail with EFBIG and end the child for a reason unrelated to
// the write under test.
const CHILD: &str = "GLIDENFS_FSIZE_CHILD";

fn child(mode: &str) -> Result<std::process::Output> {
    Ok(Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "volume::gaps::rlimit_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, mode)
        .output()?)
}

// Kept: RLIMIT_FSIZE is process-wide; the test runs in a child process.
#[test]
fn rlimit_fsize_fails_the_write_and_keeps_the_process() -> Result<()> {
    let out = child("handled")?;
    assert!(
        out.status.success(),
        "{:?}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn rlimit_child() -> Result<()> {
    let Ok(mode) = std::env::var(CHILD) else {
        return Ok(());
    };
    if mode == "handled" {
        crate::ignore_file_size_signal()?;
    }
    let limit = rustix::process::Rlimit {
        current: Some(4096),
        maximum: Some(4096),
    };
    rustix::process::setrlimit(rustix::process::Resource::Fsize, limit)?;
    export(b"", |volume, node, _| {
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(node));
        for stable in [0, 2] {
            // Crossing the limit writes the part below it.
            let n = write_op(&mut files, ANONYMOUS, 0, stable, &vec![1; 8192])?;
            assert_eq!(n, 4096, "stable {stable}");
            // At the limit nothing can be written: an error, not a count.
            let at = write_op(&mut files, ANONYMOUS, 4096, stable, b"x");
            assert_eq!(at, Err(FBIG), "stable {stable}");
        }
        Ok(())
    })
}

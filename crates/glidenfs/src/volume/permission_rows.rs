//! Permission tests that need a non-root server uid (`volume/unprivileged.rs`).
//! Every expectation comes from the RFC 8881 text quoted at the test.
use super::gaps::{ANONYMOUS, export, write_op};
use super::*;
use crate::status::ACCESS;
use std::os::unix::fs::PermissionsExt;

/// The all-zero stateid is a legal WRITE stateid (RFC 8881 §8.2.3).
const WRITE_THROUGH: u32 = 2; // FILE_SYNC4

// RFC 8881 §18.32.3, row W-02: "If the count is zero, the WRITE will succeed
// and return a count of zero subject to permissions checking." And §15.2 lists
// NFS4ERR_ACCESS for WRITE. A zero-length WRITE of a file the server's own user
// may not write fails with ACCESS, the same file made writable then succeeds
// with count zero.
#[test]
fn a_zero_length_write_is_subject_to_permissions_checking() -> io::Result<()> {
    unprivileged::run(
        "volume::permission_rows::a_zero_length_write_is_subject_to_permissions_checking",
        || {
            export(b"", |volume, node, path| {
                let mut files = volume.compound(ClientId(1));
                files.set(Handle::Real(node.clone()));
                for (mode, expected) in [(0o444, Err(ACCESS)), (0o644, Ok(0))] {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
                    assert_eq!(
                        write_op(&mut files, ANONYMOUS, 0, WRITE_THROUGH, b""),
                        expected,
                        "mode {mode:o}"
                    );
                }
                Ok(())
            })
            .map_err(|e| io::Error::other(format!("{e:?}")))
        },
    )
}

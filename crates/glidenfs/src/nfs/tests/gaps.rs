//! Independent wire-level tests for the gap rows of `verify/audit/io-recovery.md`.
use super::*;

fn reclaim_complete(f: &Fixture, one_fs: bool, with_handle: bool) -> Result<Output> {
    let mut x = Output::default();
    x.words(&[0, 1, if with_handle { 3 } else { 2 }, 53]);
    x.0.extend_from_slice(&f.session(256)?);
    x.words(&[1, 0, 0, 1]);
    if with_handle {
        x.word(24); // PUTROOTFH
    }
    x.words(&[58, u32::from(one_fs)]);
    Ok(x)
}

// RFC 8881 18.51.3: rca_one_fs TRUE needs a current filehandle, else
// NFS4ERR_NOFILEHANDLE (10020). On a server with no migrating file system
// the TRUE form is accepted and changes nothing; the FALSE form needs none.
#[test]
fn reclaim_complete_one_fs_requires_the_current_filehandle() -> Result<()> {
    let f = Fixture::new()?;
    f.run(&reclaim_complete(&f, true, false)?, 10020, 2)?;
    f.run(&reclaim_complete(&f, true, true)?, 0, 3)?;
    Ok(())
}

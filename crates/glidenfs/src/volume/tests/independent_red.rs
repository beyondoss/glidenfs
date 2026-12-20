//! RED independent tests (tests-lin lane): each fails on origin/main and is
//! recorded in ~/.cache/tmp/gnfs-v/red-lin.md. Never pushed to main.
use super::independent::{at, one_of, outside_untouched};
use super::*;
use crate::status::{NOENT, STALE};

// RFC 8881 §18.14.3:
//   If there is no parent directory, an NFS4ERR_NOENT error must be returned.
//
// RFC 8881 4.2.2 / 15.1.2.?: a filehandle whose object is not in the
// export is NFS4ERR_STALE. A directory moved out of the export has no parent
// inside the export: the only RFC-listed answers for LOOKUPP are NOENT (no
// parent) or STALE (object gone from the export). Whatever the answer, the
// current filehandle must not become an object outside the export.
#[test]
fn nl_25_lookupp_of_a_directory_moved_out_of_the_export_is_noent_or_stale() -> Result<()> {
    let e = Escape::new()?;
    std::fs::create_dir_all(e.export.join("a/kid"))?;
    let volume = Volume::new(&e.export)?;
    let a = volume.open_child(&volume.root, b"a")?;
    let kid = volume.open_child(&a, b"kid")?;
    let mut ops = volume.compound(ClientId(1));
    // Move to the outside tree, and (second case) to the export's own parent.
    std::fs::rename(e.export.join("a/kid"), e.outside.join("kid"))?;
    for round in 0..2 {
        for code in [16u32, 52] {
            at(&mut ops, &kid);
            let args: &[u8] = if code == 52 { &1u32.to_be_bytes() } else { &[] };
            let got = op(&mut ops, code, args);
            assert!(
                one_of(got.as_ref().err(), &[STALE, NOENT]),
                "round {round} op {code}: want NOENT or STALE, got {got:?}"
            );
            assert!(
                match &ops.current {
                    None => true,
                    Some(Handle::Real(n)) => Arc::ptr_eq(n, &kid),
                    Some(_) => false,
                },
                "current filehandle moved off the original directory"
            );
        }
        if round == 0 {
            std::fs::rename(e.outside.join("kid"), e.base.join("kid"))?;
        }
    }
    outside_untouched(&e)
}

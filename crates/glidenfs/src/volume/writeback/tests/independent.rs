//! Independent RFC 8881 tests (tests-lin lane): expectations come from the
//! quoted RFC sentences, written before the harness was read.
use super::*;
use crate::status::{ISDIR, SYMLINK, WRONG_TYPE};

fn plant_objects(root: &Path) -> Result<()> {
    std::os::unix::fs::symlink("file", root.join("sym"))?;
    fs::mknodat(
        fs::CWD,
        root.join("fifo"),
        fs::FileType::Fifo,
        Mode::from_raw_mode(0o600),
        0,
    )?;
    std::fs::create_dir(root.join("dir"))?;
    Ok(())
}

// RFC 8881 §18.22.3 (READ) and §18.32.4 (WRITE):
//   "If the current filehandle is not an ordinary file, an error will be
//   returned to the client.  In the case that the current filehandle
//   represents an object of type NF4DIR, NFS4ERR_ISDIR is returned.  If
//   the current filehandle designates a symbolic link, NFS4ERR_SYMLINK is
//   returned.  In all other cases, NFS4ERR_WRONG_TYPE is returned."
#[test]
fn w_16_r_06_read_and_write_name_the_type_error_of_the_current_filehandle() -> Result<()> {
    fixture(|volume, _, path| {
        let root = path.parent().ok_or(crate::status::IO)?;
        plant_objects(root)?;
        let mut files = volume.compound(ClientId(1));
        for (name, want) in [
            (&b"dir"[..], ISDIR),
            (b"sym", SYMLINK),
            (b"fifo", WRONG_TYPE),
        ] {
            let target = volume.open_child(&volume.root, name)?;
            files.set(Handle::Real(target));
            assert_eq!(
                io_status(&mut files, 25, &read_args(0, 16))
                    .err()
                    .map(|s| s.0),
                Some(want.0),
                "READ {name:?}"
            );
            for stable in 0..3 {
                files.set(Handle::Real(volume.open_child(&volume.root, name)?));
                let args = write_args(0, stable, b"x")?;
                assert_eq!(
                    io_status(&mut files, 38, &args).err().map(|s| s.0),
                    Some(want.0),
                    "WRITE {name:?} stable {stable}"
                );
            }
        }
        assert_eq!(std::fs::read(path)?, b"original");
        Ok(())
    })
}

// RFC 8881 §18.32.3:
//   "The server MAY write fewer bytes than requested by the client."
//   "If so, the actual number of bytes written starting at location,
//   offset, is returned."
// Whatever count c the server returns for an oversized write, c must not
// exceed the request and the file must hold exactly the first c bytes at
// the offset. The RFC names no BADXDR for an oversized count.
#[test]
fn w_24_an_oversized_write_reports_exactly_what_it_wrote() -> Result<()> {
    fixture(|volume, node, path| {
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let mut files = volume.compound(ClientId(1));
        for stable in [0, 2] {
            files.set(Handle::Real(node.clone()));
            let reply = io_status(&mut files, 38, &write_args(0, stable, &data)?)?;
            let count = Input(&reply).word()? as usize;
            assert!(count <= data.len(), "wrote more than requested: {count}");
            commit(volume, node)?;
            let got = std::fs::read(path)?;
            assert!(got.len() >= count);
            assert_eq!(got.get(..count), data.get(..count), "stable {stable}");
        }
        Ok(())
    })
}

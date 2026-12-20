//! Independent RFC 8881 tests (tests-lin lane): expectations come from the
//! quoted RFC sentences, written before the harness was read.
use super::*;

// RFC 8881 §18.32.3 Table 20 (valid stable/committed combinations):
//   UNSTABLE4 -> FILE_SYNC4, DATA_SYNC4 or UNSTABLE4
//   DATA_SYNC4 -> FILE_SYNC4 or DATA_SYNC4
//   FILE_SYNC4 -> FILE_SYNC4
// and "If stable is FILE_SYNC4, the server MUST commit the data written plus
// all file system metadata to stable storage before returning results" /
// DATA_SYNC4 "MUST commit all of the data ... before returning": after the
// reply, a server instance that knows nothing of this one (a fresh Volume on
// the same tree) must read the bytes back. Host crash is not covered here:
// needs-recording for W-04 and W-05 (this test only covers loss of the
// server process, not of the host).
#[test]
fn w_04_w_05_w_19_committed_level_follows_table_20_and_stable_data_survives_the_process()
-> Result<()> {
    fixture(|volume, node, path| {
        let allowed: [(u32, &[u32]); 3] = [(0, &[0, 1, 2]), (1, &[1, 2]), (2, &[2])];
        for (stable, ok) in allowed {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node.clone()));
            let data = [if stable == 0 {
                b'a'
            } else {
                b'0' + u8::try_from(stable).unwrap_or(9)
            }; 4];
            let reply = io_status(&mut files, 38, &write_args(0, stable, &data)?)?;
            let mut x = Input(&reply);
            assert_eq!(x.word()?, 4);
            let committed = x.word()?;
            assert!(
                ok.contains(&committed),
                "stable {stable} -> committed {committed}"
            );
            if stable > 0 && committed >= stable {
                // A reply of DATA_SYNC4 or better is a promise of durability:
                // an unrelated server instance reads it back.
                let root = path.parent().ok_or(crate::status::IO)?;
                let restarted = Volume::new(root)?;
                restarted.open_child(&restarted.root, b"file")?;
                assert_eq!(std::fs::read(path)?.get(..4), Some(&data[..]));
            }
        }
        Ok(())
    })
}

// RFC 8881 §18.22.3 (READ): "The server MAY return fewer bytes than
// requested" is the only licence to shorten a read; and "If the READ
// operation extends beyond the size of the file ... eof is returned as TRUE;
// otherwise, it is FALSE." So a read of more than the server's limit returns
// a prefix of the file, never more than asked for, and eof is FALSE while
// bytes remain beyond what was returned.
#[test]
fn r_04_a_large_read_returns_a_prefix_and_eof_only_when_nothing_remains() -> Result<()> {
    fixture(|volume, node, path| {
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 249) as u8).collect();
        std::fs::write(path, &data)?;
        let mut files = volume.compound(ClientId(1));
        for count in [70_000u32, 300_000, 1_000_000] {
            files.set(Handle::Real(node.clone()));
            let reply = io_status(&mut files, 25, &read_args(0, count))?;
            let mut x = Input(&reply);
            let eof = x.word()? != 0;
            let got = x.opaque(usize::MAX >> 1)?;
            assert!(got.len() <= count as usize);
            assert_eq!(Some(got), data.get(..got.len()), "count {count}");
            assert_eq!(
                eof,
                got.len() >= data.len(),
                "count {count}: eof {eof}, got {}",
                got.len()
            );
        }
        Ok(())
    })
}

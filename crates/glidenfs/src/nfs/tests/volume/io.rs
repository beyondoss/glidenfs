//! READ and WRITE through COMPOUND (RFC 8881 §18.22, §18.32).
use super::*;
use crate::status::{ISDIR, SYMLINK, WRONG_TYPE};

// RFC 8881 18.22.3: "The server may choose to return fewer bytes than
// specified" and (18.22.4) a short read leaves eof FALSE so the client reads
// again. The reply must never exceed the negotiated space (2.10.6.4), so a
// READ larger than the largest transfer, or than the session's response
// size, comes back short and not at end of file.
#[test]
fn read_is_capped_by_the_wire_and_the_reply_budget() -> Result<()> {
    const WIRE_MAX: usize = 65_536;
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), vec![9; 70_000])?;
    for (response, exactly) in [
        (69_632, Some(WIRE_MAX)),
        (1_000, None),
        (4_000, None),
        (40_000, None),
    ] {
        let mut peer = f.caller_sized(true, 8192, response)?;
        let reply = f.expect(&mut peer, b"file", &read(ANONYMOUS, 0, 70_000), 0, "READ")?;
        let mut x = Input(&reply.body);
        let eof = x.word()?;
        let n = x.opaque(usize::MAX)?.len();
        assert_eq!(eof, 0, "response {response}: a short read is not eof");
        assert!(n > 0 && n < 70_000, "response {response}: n {n}");
        assert!(
            reply.bytes <= response as usize,
            "response {response}: reply {}",
            reply.bytes
        );
        if let Some(want) = exactly {
            assert_eq!(n, want, "response {response}");
        }
    }
    Ok(())
}

// W-16 and R-06. RFC 8881 18.22.3 and 18.32.4: "If the current filehandle is
// not an ordinary file, an error will be returned to the client. In the case
// that the current filehandle represents an object of type NF4DIR,
// NFS4ERR_ISDIR is returned. If the current filehandle designates a symbolic
// link, NFS4ERR_SYMLINK is returned. In all other cases, NFS4ERR_WRONG_TYPE
// is returned." With the anonymous stateid that is the only answer. The RFC
// does not order the type error against stateid validation (8.2.4: a stateid
// belongs to one file), so a valid open stateid of another file may instead
// get BAD_STATEID; it never gets data or success, and nothing is written.
#[test]
fn w_16_r_06_read_and_write_name_the_type_error_of_the_current_filehandle() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), b"original")?;
    fs::create_dir(f.root.join("dir"))?;
    std::os::unix::fs::symlink("file", f.root.join("link"))?;
    assert!(
        std::process::Command::new("mkfifo")
            .arg(f.root.join("fifo"))
            .status()?
            .success()
    );
    let mut p = f.caller_sized(true, 8192, 8192)?;
    let grant = f
        .expect(&mut p, b"file", &open_fh(3, 0, b"o")?, 0, "OPEN")?
        .stateid()?;
    for (name, want) in [
        (&b"dir"[..], ISDIR.0),
        (b"link", SYMLINK.0),
        (b"fifo", WRONG_TYPE.0),
    ] {
        for id in [ANONYMOUS, grant] {
            // A grant is for another file, so BAD_STATEID is also lawful.
            let lawful = |got: u32| got == want || (id == grant && got == BAD_STATEID);
            let got = f.on(&mut p, name, &read(id, 0, 16))?.status;
            assert!(lawful(got), "READ {name:?} with {id:?}: {got}");
            for stable in 0..3 {
                let got = f.on(&mut p, name, &write(id, 0, stable, b"x")?)?.status;
                assert!(
                    lawful(got),
                    "WRITE {name:?} stable {stable} with {id:?}: {got}"
                );
                if id == ANONYMOUS {
                    assert_eq!(got, want, "WRITE {name:?} stable {stable}");
                }
            }
            if id == ANONYMOUS {
                assert_eq!(
                    f.on(&mut p, name, &read(id, 0, 16))?.status,
                    want,
                    "READ {name:?}"
                );
            }
        }
    }
    assert_eq!(fs::read(f.root.join("file"))?, b"original");
    Ok(())
}

//= rfc8881.txt#section-18.32.3
//# The server MAY write fewer bytes than requested by the client.
//
// RFC 8881 18.32.3: "If so, the actual number of bytes written starting at location,
// offset, is returned." This server writes at most its advertised maximum
// transfer, 65,536 bytes: a larger WRITE is short at exactly that count, the
// file then holds exactly the first count bytes at the offset, and the RFC
// names no BADXDR for the larger count.
#[test]
fn w_24_a_write_above_the_advertised_maximum_is_a_short_write() -> Result<()> {
    const WIRE_MAX: usize = 65_536;
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), b"")?;
    let data: Vec<u8> = (0..68_000_u32)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let mut p = f.caller_sized(true, 69_632, 8192)?;
    for stable in [0, 2] {
        let reply = f.expect(
            &mut p,
            b"file",
            &write(ANONYMOUS, 0, stable, &data)?,
            0,
            "WRITE",
        )?;
        assert_eq!(
            Input(&reply.body).word()?,
            u32::try_from(WIRE_MAX).map_err(|_| BAD_XDR)?,
            "stable {stable}"
        );
        f.expect(&mut p, b"file", &commit(), 0, "COMMIT")?;
        assert_eq!(
            fs::read(f.root.join("file"))?.as_slice(),
            data.get(..WIRE_MAX).ok_or(BAD_XDR)?
        );
    }
    Ok(())
}

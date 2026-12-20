//! Namespace and filehandle rows through COMPOUND (RFC 8881 §4, §18).
use super::*;
use crate::status::{BAD_XDR as BADXDR, BADHANDLE, NO_FH};

// RFC 8881 §18.45.3: "If SECINFO_STYLE4_PARENT is specified and there is no
// parent directory, SECINFO_NO_NAME MUST return NFS4ERR_NOENT." and "On
// success, the current filehandle is consumed ... that operation will fail
// with the status NFS4ERR_NOFILEHANDLE." (PARENT of a subdirectory succeeds.)
#[test]
fn sn_01_secinfo_no_name_parent_of_a_subdirectory_consumes_the_handle() -> Result<()> {
    let f = Fixture::new()?;
    fs::create_dir(f.root.join("d"))?;
    let mut p = f.caller(true)?;
    let mut secinfo = Output::default();
    secinfo.words(&[52, 1]); // SECINFO_NO_NAME, SECINFO_STYLE4_PARENT
    let reply = f.expect(&mut p, b"d", &secinfo, 0, "SECINFO_NO_NAME")?;
    assert!(Input(&reply.body).word()? >= 1, "no flavors offered");
    let mut getfh = Output::default();
    getfh.word(10);
    let reply = f.at_all(&mut p, Place::Child(b"d"), &[&secinfo, &getfh])?;
    assert_eq!(reply.status, NO_FH.0, "GETFH after SECINFO_NO_NAME");
    Ok(())
}

// RFC 8881 4.2.1 and 4.2.2: a filehandle is opaque up to NFS4_FHSIZE (128)
// bytes, and "a server ... MUST return NFS4ERR_BADHANDLE" for one it did not
// issue. This server issues 8-byte (pseudo-root) and 16-byte handles only, so
// every other length up to 128 is BADHANDLE. XDR: nfs_fh4 is opaque<128>, so
// 129 bytes is malformed (BADXDR, 15.1.1.1), whatever its content. A handle
// the server issued is accepted.
#[test]
fn putfh_rejects_impossible_handle_lengths() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    let mut getfh = Output::default();
    getfh.word(10);
    let pseudo = Input(&f.at(&mut p, Place::Pseudo, &getfh)?.body)
        .opaque(128)?
        .to_vec();
    let root = f.handle_of(&mut p, b"")?;
    let mut noop = Output::default();
    noop.word(10); // GETFH: any operation that needs the filehandle
    for len in [0, 3, 7, 9, 15, 17, 128] {
        let got = f.at(&mut p, Place::Handle(&vec![0; len]), &noop)?.status;
        assert_eq!(got, BADHANDLE.0, "length {len}");
    }
    assert_eq!(
        f.at(&mut p, Place::Handle(&vec![7; 129]), &noop)?.status,
        BADXDR.0,
        "length 129"
    );
    for issued in [&pseudo, &root] {
        let got = f.at(&mut p, Place::Handle(issued), &noop)?.status;
        assert_eq!(got, 0, "an issued handle");
    }
    Ok(())
}

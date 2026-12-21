//! CREATE and SETATTR as a client sees them (RFC 8881 §§18.4, 18.30).
use crate::{
    ops::exec,
    util::{
        MODE, NF4DIR, NF4FIFO, NF4LNK, NF4SOCK, TIME_ACCESS, TIME_MODIFY, TYPE, create, getattr,
        mkdir, setattr,
    },
    wire::{Client, Dec, Enc, Res, nfs},
};

const LOOKUPP: u32 = 16;
const NOTDIR: u32 = 20;

/// LOOKUPP (RFC 8881 §18.14) on `fh`: the status, and the parent's handle
/// when it succeeded.
fn lookupp(c: &mut Client, fh: &[u8]) -> Res<(u32, Vec<u8>)> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(fh)
        .word(LOOKUPP)
        .word(nfs::GETFH);
    let done = c.run(&ops, 3)?;
    let mut d = Dec(&done.rest);
    let put = d.op(nfs::PUTFH)?;
    if put != nfs::OK {
        return Ok((put, Vec::new()));
    }
    let status = d.op(LOOKUPP)?;
    if status != nfs::OK {
        return Ok((status, Vec::new()));
    }
    d.ok(nfs::GETFH)?;
    Ok((status, d.opaque(128)?.to_vec()))
}

// RFC 8881 §18.4.3: "The server will create the object... with the attributes
// in createattrs"; createtype4 (§18.4.1) names NF4DIR, NF4LNK, NF4SOCK and
// NF4FIFO as the types CREATE makes. The mode asked for is the mode the
// object has afterwards (§5.8.2.20 mode: "the file's mode bits"), whatever
// the server's umask; and the type GETATTR reports is the type created.
#[test]
fn n1_create_makes_each_type_with_exactly_the_requested_mode() -> Res<()> {
    let mut c = Client::new(2)?;
    let dir = c.dir.clone();
    for (kind, name, mode) in [
        (NF4DIR, &b"d"[..], 0o777),
        (NF4SOCK, b"s", 0o666),
        (NF4FIFO, b"p", 0o666),
        (NF4DIR, b"d2", 0o755),
    ] {
        let (status, fh) = create(&mut c, &dir, kind, name, mode)?;
        assert_eq!(status, nfs::OK, "CREATE type {kind}");
        let got = getattr(&mut c, &fh, &[TYPE, MODE])?;
        assert_eq!(
            (got.kind, got.mode),
            (Some(kind), Some(mode)),
            "type {kind} created with mode {mode:o}"
        );
    }
    // A symbolic link takes its type and ignores permission bits (§5.8.2.20
    // says nothing of them for links); only the type is checked.
    let (status, fh) = create(&mut c, &dir, NF4LNK, b"l", 0o777)?;
    assert_eq!(status, nfs::OK);
    assert_eq!(getattr(&mut c, &fh, &[TYPE])?.kind, Some(NF4LNK));
    Ok(())
}

// RFC 8881 §18.30.3: "The attributes in obj_attributes are set; the bitmap
// returned in attrsset is the set of attributes that were set" and §5.8.2.20:
// a mode set is the mode read back. time_access_set / time_modify_set with
// SET_TO_CLIENT_TIME4 (§5.8.2.39, §5.8.2.45) set the stated times exactly.
#[test]
fn n2_setattr_sets_mode_and_client_times_and_reports_them() -> Res<()> {
    let mut c = Client::new(2)?;
    let dir = c.dir.clone();
    let (status, fh) = create(&mut c, &dir, NF4FIFO, b"p", 0o600)?;
    assert_eq!(status, nfs::OK);
    // mode 0o640
    let mut v = Enc::default();
    v.word(0o640);
    let (status, set) = setattr(&mut c, &fh, &[MODE], &v)?;
    assert_eq!((status, set), (nfs::OK, vec![0, 1 << 1]), "mode");
    assert_eq!(getattr(&mut c, &fh, &[MODE])?.mode, Some(0o640));
    // atime, then mtime, each SET_TO_CLIENT_TIME4 (1) with seconds and nanoseconds
    let mut v = Enc::default();
    v.word(1).fixed(&1_000_000_000_i64.to_be_bytes()).word(123);
    v.word(1).fixed(&1_100_000_000_i64.to_be_bytes()).word(456);
    let (status, set) = setattr(&mut c, &fh, &[48, 54], &v)?;
    assert_eq!(
        (status, set),
        (nfs::OK, vec![0, 1 << 16 | 1 << 22]),
        "times"
    );
    let got = getattr(&mut c, &fh, &[TIME_ACCESS, TIME_MODIFY])?;
    assert_eq!(got.atime, Some((1_000_000_000, 123)));
    assert_eq!(got.mtime, Some((1_100_000_000, 456)));
    // a directory too: SETATTR is not file-only
    let sub = mkdir(&mut c, b"d")?;
    let mut v = Enc::default();
    v.word(0o700);
    assert_eq!(setattr(&mut c, &sub, &[MODE], &v)?.0, nfs::OK);
    assert_eq!(getattr(&mut c, &sub, &[MODE])?.mode, Some(0o700));
    Ok(())
}

// RFC 8881 §18.14.3: LOOKUPP "assigns the current filehandle to be the parent
// of the current filehandle"; §18.14.4 lists NFS4ERR_NOTDIR for a current
// filehandle that is not a directory and NFS4ERR_STALE (§15.1.2.7) for one
// whose object no longer exists. So the parent of a directory made under the
// client's directory is that directory, the "parent" of a FIFO is NOTDIR, and
// the parent of a directory since removed is STALE.
#[test]
fn p1_lookupp_names_the_parent_and_refuses_a_non_directory_and_a_removed_one() -> Res<()> {
    let mut c = Client::new(2)?;
    let home = c.dir.clone();
    let sub = mkdir(&mut c, b"d")?;
    assert_eq!(lookupp(&mut c, &sub)?, (nfs::OK, home.clone()));
    let (status, fifo) = create(&mut c, &home, NF4FIFO, b"p", 0o600)?;
    assert_eq!(status, nfs::OK);
    assert_eq!(lookupp(&mut c, &fifo)?.0, NOTDIR);
    let gone = mkdir(&mut c, b"gone")?;
    let mut name = Enc::default();
    name.opaque(b"gone");
    assert_eq!(exec(&mut c, &home, nfs::REMOVE, &name)?.0, nfs::OK);
    assert_eq!(lookupp(&mut c, &gone)?.0, nfs::STALE);
    Ok(())
}

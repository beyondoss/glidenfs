//! The optional features GlideNFS declines (delegations, their callbacks and
//! pNFS), checked through COMPOUND. Rows DA, PA, LA and CA of
//! `verify/audit/remainder.md` are inapplicable only while the server takes no
//! pNFS role and grants nothing; these tests check that premise. Each
//! expectation is quoted from RFC 8881 at the test.
use super::namespace::{opaque_bytes, raw};
use super::state_rows::{ACCESS_BOTH, ACCESS_READ};
use super::*;
use crate::session::{
    Bindings,
    callback_client::{bring_up, create_shaped, new_client, next_call, recall},
};
use crate::status::{BAD_XDR, NOTSUPP};

const OP_GETATTR: u32 = 9;
const OP_REMOVE: u32 = 28;
const OP_GETDEVICELIST: u32 = 48;

// EXCHGID4_FLAG_USE_NON_PNFS, _USE_PNFS_MDS and _USE_PNFS_DS (§18.35).
const NON_PNFS: u32 = 0x1_0000;
const PNFS_MDS: u32 = 0x2_0000;
const PNFS_DS: u32 = 0x4_0000;

/// The words of the bitmap4 at the front of `x`.
fn bitmap(x: &mut Input<'_>) -> Result<Vec<u32>> {
    let mut bits = Vec::new();
    for word in 0..x.word()? {
        let set = x.word()?;
        bits.extend(
            (0..32)
                .filter(|b| set & (1 << b) != 0)
                .map(|b| word * 32 + b),
        );
    }
    Ok(bits)
}

/// GETATTR of attribute `n` alone on `item`: the attributes returned and their
/// encoded values.
fn getattr_one(f: &Fixture, p: &mut Peer, n: u32) -> Result<(Vec<u32>, Vec<u8>)> {
    let words = n / 32 + 1;
    let mut op = Output::default();
    op.words(&[OP_GETATTR, words]);
    for word in 0..words {
        op.word(if word == n / 32 { 1 << (n % 32) } else { 0 });
    }
    let reply = f.at(p, Place::Child(b"item"), &op)?;
    assert_eq!(reply.status, 0, "GETATTR {n}");
    let mut x = Input(&reply.body);
    Ok((bitmap(&mut x)?, x.opaque(usize::MAX)?.to_vec()))
}

//= rfc8881.txt#section-13.1
//= type=test
//# *  Non-metadata server (EXCHGID4_FLAG_USE_NON_PNFS).  This is an
//# NFSv4.1 server that does not support operations (e.g., LAYOUTGET)
//# or attributes that pertain to pNFS.
//
// This server offers no pNFS, so whatever roles a client asks for, the reply
// is that of a non-metadata server alone.
#[test]
fn every_requested_role_is_answered_as_a_non_pnfs_server_only() -> Result<()> {
    let f = Fixture::new()?;
    for requested in 0..8u32 {
        let mut arg = Output::default();
        arg.quad(1);
        arg.opaque(format!("role-{requested}").as_bytes())?;
        arg.words(&[requested << 16, 0, 0]);
        let mut reply = Output::default();
        f.export.exchange(&arg.0, &mut reply)?;
        let mut x = Input(&reply.0);
        x.quad()?; // eir_clientid
        x.word()?; // eir_sequenceid
        let roles = x.word()? & (NON_PNFS | PNFS_MDS | PNFS_DS);
        assert_eq!(roles, NON_PNFS, "requested {requested:#05b}");
    }
    Ok(())
}

//= rfc8881.txt#section-13.1
//= type=test
//# *  Non-metadata server (EXCHGID4_FLAG_USE_NON_PNFS).  This is an
//# NFSv4.1 server that does not support operations (e.g., LAYOUTGET)
//# or attributes that pertain to pNFS.
//
// The attributes of §5.6 that pertain to pNFS are fs_layout_types (62),
// layout_hint (63), layout_types (64), layout_blksize (65), layout_alignment
// (66) and mdsthreshold (68). §5.6 makes them all optional, and §18.7.3 has
// GETATTR return no value for an unsupported one. layout_hint is write-only,
// so only its absence from supported_attrs is observed.
#[test]
fn no_pnfs_attribute_is_supported_or_returned() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("item"), b"x")?;
    let mut p = f.caller(true)?;
    let (_, value) = getattr_one(&f, &mut p, 0)?;
    let supported = bitmap(&mut Input(&value))?;
    assert!(supported.contains(&0), "supported_attrs names itself");
    for n in [62, 63, 64, 65, 66, 68] {
        assert!(!supported.contains(&n), "attribute {n} advertised");
        if n != 63 {
            let (returned, value) = getattr_one(&f, &mut p, n)?;
            assert!(returned.is_empty() && value.is_empty(), "attribute {n}");
        }
    }
    Ok(())
}

//= rfc8881.txt#section-13.1
//= type=test
//# *  Non-metadata server (EXCHGID4_FLAG_USE_NON_PNFS).  This is an
//# NFSv4.1 server that does not support operations (e.g., LAYOUTGET)
//# or attributes that pertain to pNFS.
//
// GETDEVICELIST is a pNFS operation (§17, Table 12: "pNFS (OPT)"), and
// §2.10.6.4 gives NFS4ERR_NOTSUPP to an unsupported optional one.
#[test]
fn getdevicelist_is_notsupp() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("item"), b"x")?;
    let mut p = f.caller(true)?;
    for place in [Place::Child(b"item"), Place::Root] {
        let got = f
            .at(&mut p, place, &raw(OP_GETDEVICELIST, &[0; 24]))?
            .status;
        assert_eq!(got, NOTSUPP.0);
    }
    Ok(())
}

/// The delegation type of an OPEN reply (§18.16.2).
fn delegation_type(body: &[u8]) -> Result<u32> {
    let mut x = Input(body);
    x.take(16)?; // stateid
    x.take(20)?; // change_info4
    x.word()?; // rflags
    let attrs = x.word()?; // attrset bitmap length
    x.take(4 * usize::try_from(attrs).map_err(|_| BAD_XDR)?)?;
    Ok(x.word()?)
}

//= rfc8881.txt#section-10.2
//# Because the granting
//# of a delegation is always conditional upon the absence of conflicting
//# access, clients MUST NOT assume that a delegation will be granted and
//# they MUST always be prepared for OPENs, WANT_DELEGATIONs, and
//# GET_DIR_DELEGATIONs to be processed without any delegations being
//# granted.
//
// The case where a delegating server would grant and later recall: a sole
// opener with a working backchannel, then another client opening for write,
// writing, truncating and removing. This server grants nothing, so each OPEN
// says OPEN_DELEGATE_NONE (0) and no callback is ever written. The recall at
// the end shows the same backchannel does carry one.
#[test]
fn a_sole_opener_gets_no_delegation_and_conflicts_call_nothing_back() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("item"), b"keep")?;
    fs::write(f.root.join("elsewhere"), b"other")?;

    let client = new_client(&f.export, b"holder")?;
    let session = create_shaped(&f.export, client, 8, 8192, 128)?;
    f.export.reclaim_completed(client)?;
    let mut bindings = Bindings::default();
    bring_up(&f.export, session, &mut bindings)?;
    let mut holder = Peer { session, serial: 0 };

    for (name, access) in [(&b"item"[..], ACCESS_READ), (b"elsewhere", ACCESS_BOTH)] {
        let open = open_fh(access, 0, b"holder")?;
        let reply = f.at(&mut holder, Place::Child(name), &open)?;
        assert_eq!(reply.status, 0, "OPEN");
        assert_eq!(delegation_type(&reply.body)?, 0, "OPEN_DELEGATE_NONE");
    }
    assert!(next_call(&mut bindings)?.is_none(), "after the opens");

    let mut other = f.caller(true)?;
    for name in [&b"item"[..], b"elsewhere"] {
        let open = open_fh(ACCESS_BOTH, 0, b"other")?;
        let opened = f.at(&mut other, Place::Child(name), &open)?;
        assert_eq!(opened.status, 0, "conflicting OPEN");
        let id = opened.stateid()?;
        for op in [write(id, 0, 2, b"new")?, truncate(id, 0)?] {
            assert_eq!(f.at(&mut other, Place::Child(name), &op)?.status, 0);
            assert!(
                next_call(&mut bindings)?.is_none(),
                "recall of an open file"
            );
        }
        let remove = raw(OP_REMOVE, &opaque_bytes(name)?);
        assert_eq!(f.at(&mut other, Place::Root, &remove)?.status, 0, "REMOVE");
        assert!(next_call(&mut bindings)?.is_none(), "recall on REMOVE");
    }

    recall(&f.export, session, &mut bindings)?;
    Ok(())
}

//! Refusals and empty answers a server without pNFS or delegations owes, and
//! SECINFO_NO_NAME across the export boundary, through COMPOUND. Expectations
//! come from the RFC 8881 text quoted at each test. Rows: `verify/audit/`
//! remainder.md (SN02, SN03, SN07, DG03, DG10, DG14, PN05, PN07, PN12).
use super::namespace::{raw, typed_tree};
use super::state_rows::ACCESS_READ;
use super::*;
use crate::status::{BAD_XDR as BADXDR, GRACE, NOENT, NOTSUPP};

const OP_GETATTR: u32 = 9;
const OP_GETFH: u32 = 10;
const OP_SECINFO_NO_NAME: u32 = 52;

//= https://www.rfc-editor.org/rfc/rfc8881#section-18.45.3
//= type=test
//# If SECINFO_STYLE4_PARENT is specified and there is no parent
//# directory, SECINFO_NO_NAME MUST return NFS4ERR_NOENT.
// The parent of an export root is the pseudo-root, so PARENT there answers what
// CURRENT_FH answers at the pseudo-root. §2.6.3.1: the list names the flavors
// the server accepts, and it accepted these AUTH_SYS (1) calls.
#[test]
fn secinfo_no_name_parent_stops_at_the_pseudo_root() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    let ask = |style: u32| raw(OP_SECINFO_NO_NAME, &style.to_be_bytes());
    let none = f.at(&mut p, Place::Pseudo, &ask(1))?;
    assert_eq!(none.status, NOENT.0, "PARENT of the pseudo-root");
    let current = f.at(&mut p, Place::Pseudo, &ask(0))?;
    let parent = f.at(&mut p, Place::Root, &ask(1))?;
    assert_eq!((current.status, parent.status), (0, 0));
    assert_eq!(parent.body, current.body);
    let mut x = Input(&parent.body);
    let mut flavors = Vec::new();
    for _ in 0..x.word()? {
        let flavor = x.word()?;
        // RPCSEC_GSS (6) carries an OID, a QOP and a service.
        if flavor == 6 {
            x.opaque(usize::MAX)?;
            x.word()?;
            x.word()?;
        }
        flavors.push(flavor);
    }
    x.end()?;
    assert!(flavors.contains(&1), "AUTH_SYS missing from {flavors:?}");
    Ok(())
}

//= https://www.rfc-editor.org/rfc/rfc8881#section-12.6
//= type=test
//# If the server's
//# response does not have EXCHGID4_FLAG_USE_PNFS_MDS, then contrary to
//# what the fs_layout_type attribute said, the server does not support
//# pNFS, and the client will not be able use pNFS to that server; in
//# this case, the server MUST return NFS4ERR_NOTSUPP in response to any
//# pNFS operation.
// GETDEVICEINFO (47), GETDEVICELIST (48), LAYOUTCOMMIT (49), LAYOUTGET (50),
// LAYOUTRETURN (51), and the OPTIONAL WANT_DELEGATION (56) of a server with no
// delegations (§15.1.1.5). §16.2.3: the COMPOUND stops at the refusal, so the
// GETFH after it has no result.
#[test]
fn pnfs_and_want_delegation_are_notsupp_and_end_the_compound() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    let ops: [(u32, &[u32]); 6] = [
        // deviceid (16 bytes), layout type, maxcount, notification bitmap.
        (47, &[0, 0, 0, 0, 1, 4096, 0]),
        // layout type, maxdevices, cookie, cookie verifier.
        (48, &[1, 8, 0, 0, 0, 0]),
        // offset, length, reclaim, stateid, no last offset, no time, the
        // layout type and an empty body.
        (49, &[0, 0, 0, 4096, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
        // signal, layout type, iomode, offset, length, minlength, stateid,
        // maxcount.
        (50, &[0, 1, 1, 0, 0, 0, 4096, 0, 4096, 0, 0, 0, 0, 4096]),
        // reclaim, layout type, iomode, LAYOUTRETURN4_ALL.
        (51, &[0, 1, 3, 3]),
        // WANT_READ_DELEG of CLAIM_FH.
        (56, &[0x100, 4]),
    ];
    for (code, args) in ops {
        let mut body = Output::default();
        body.words(args);
        let refused = raw(code, &body.0);
        let getfh = raw(OP_GETFH, &[]);
        let reply = f.at_all(&mut p, Place::Child(b"f"), &[&refused, &getfh])?;
        assert_eq!(reply.status, NOTSUPP.0, "op {code}");
        let mut x = Input(&reply.results);
        assert_eq!((x.word()?, x.word()?), (code, NOTSUPP.0), "op {code}");
        x.end()?;
    }
    Ok(())
}

// RFC 8881 §5.12: the layout attributes describe pNFS support; a server that offers none
// either does not support them or, for the two layout-type lists
// (fs_layout_types 62, layout_types 64), answers an empty list.
#[test]
fn no_layout_type_is_ever_reported() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    for object in [&b"f"[..], b"d"] {
        for attribute in [62_u32, 64] {
            let mut bitmap = [0_u32; 3];
            if let Some(word) = bitmap.get_mut(usize::try_from(attribute / 32).unwrap_or(0)) {
                *word = 1 << (attribute % 32);
            }
            let mut body = Output::default();
            body.word(3);
            body.words(&bitmap);
            let reply = f.at(&mut p, Place::Child(object), &raw(OP_GETATTR, &body.0))?;
            assert_eq!(reply.status, 0, "attribute {attribute}");
            let mut x = Input(&reply.body);
            let mut returned = 0;
            for _ in 0..x.word()? {
                returned |= x.word()?;
            }
            let data = x.opaque(usize::MAX)?;
            if returned == 0 {
                assert!(data.is_empty());
            } else {
                assert_eq!(data, [0; 4], "attribute {attribute}");
            }
        }
    }
    Ok(())
}

//= https://www.rfc-editor.org/rfc/rfc8881#section-18.5.3
//= type=test
//# The server MAY support DELEGPURGE, but if it does not, it MUST NOT
//# support CLAIM_DELEGATE_PREV and MUST NOT support CLAIM_DELEG_PREV_FH.
// DELEGPURGE is NOTSUPP here, so claims 3 and 6 are refused. The RFC names no
// status, so any error of a well-formed request after RECLAIM_COMPLETE passes.
#[test]
fn delegation_previous_claims_are_refused() -> Result<()> {
    let f = Fixture::new()?;
    typed_tree(&f)?;
    let mut p = f.caller(true)?;
    for (claim, name) in [(3, &b"f"[..]), (6, b"")] {
        let place = if name.is_empty() {
            Place::Child(b"f")
        } else {
            Place::Root
        };
        let open = open_named(ACCESS_READ, 0, b"o", &[0, claim], name)?;
        let got = f.at(&mut p, place, &open)?.status;
        assert!(
            ![0, BADXDR.0, GRACE.0].contains(&got),
            "claim {claim}: {got}"
        );
    }
    Ok(())
}

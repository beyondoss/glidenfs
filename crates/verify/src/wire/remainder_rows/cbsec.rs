//! Callback security parameters and the session a callback uses (RFC 8881 §2.10.8.2, §18.33.3, §18.36.3,
//! §2.10.3.1.1). The recorder is the client: it offers the parameters in CREATE_SESSION or BACKCHANNEL_CTL, a
//! peer is driven to send a callback, and the capture keeps the call with its credential. Linux nfsd recalls a
//! read delegation when a second client opens the file for write; GlideNFS grants none and recalls session
//! slots when another client exhausts the pool, so each peer's callback is whichever it can be made to send. The
//! outcome each row requires lives in verify/evidence/remainder.toml and is decided by verify/duvet/rowev.py.
use super::super::commit_rows::lookup;
use super::super::evidence::{CB_PROGRAM, OP_PUTROOTFH, Recorder, ops, setup, then};
use super::super::*;
use super::callbacks::{
    CONN_BACK_CHAN, GSS_SVC_PRIVACY, Sec, callback_session_with, conflict,
    create_session_offering_sec, directory, exhaust_slots, grant, session_id_of,
};
use super::{CSESS16, CSESS16A, DELEG5, DELEG6, DELEG7, DSESS9002, OP_RECLAIM_COMPLETE, Slot};
use std::fs::File;
use std::path::Path;

const OP_BACKCHANNEL_CTL: u32 = 40;
const OP_DESTROY_SESSION: u32 = 44;
const OP_DELEGRETURN: u32 = 8;
const FIXTURE_FILE: &str = "data";
/// The AUTH_SYS parameters pynfs `testCBSecParms` offers first and `testCBSecParmsChange` replaces.
const FIRST: Sec<'static> = Sec::Sys {
    stamp: 13,
    machine: "fake name",
    uid: 17,
    gid: 19,
    gids: &[],
};
const SECOND: Sec<'static> = Sec::Sys {
    stamp: 13,
    machine: "fake name",
    uid: 29,
    gid: 31,
    gids: &[],
};

/// The pynfs tests of callback security and of the session a callback uses.
#[derive(Clone, Copy)]
pub(crate) enum Case {
    /// DELEG5: AUTH_SYS parameters are offered.
    AuthSys,
    /// DELEG6: AUTH_NONE is offered.
    AuthNone,
    /// DELEG7: BACKCHANNEL_CTL replaces the AUTH_SYS parameters.
    Changed,
    /// DSESS9002: the session is destroyed and a new one made before the callback.
    Replaced,
}

impl Case {
    fn first(self) -> Sec<'static> {
        match self {
            Self::AuthNone => Sec::None,
            _ => FIRST,
        }
    }

    fn rows(self) -> super::Rows<'static> {
        match self {
            Self::AuthSys => &[DELEG5],
            Self::AuthNone => &[DELEG6],
            Self::Changed => &[DELEG7],
            Self::Replaced => &[DSESS9002],
        }
    }
}

/// CREATE_SESSION with callbacks on this connection, and the slot of the session it made.
fn create(
    rec: &mut Recorder<'_>,
    (client, serial): (u64, u32),
    (step, rows, sec): (&'static str, super::Rows<'_>, &Sec<'_>),
) -> Result<Slot> {
    let sent = rec.call(
        step,
        rows,
        1,
        &callback_session_with((client, serial), CB_PROGRAM, sec)?,
    )?;
    Ok(Slot {
        session: session_id_of(&sent.reply)?,
        slot: 0,
        next: 1,
    })
}

/// Claim callbacks until a CB_COMPOUND (procedure 1) arrives; CB_NULL probes (procedure 0) are answered by the
/// recorder and skipped. Every claim carries `rows`, and the last one decides them.
fn compound_callback(rec: &mut Recorder<'_>, rows: super::Rows<'_>) -> Result<()> {
    loop {
        let call = rec.callback("cb-compound", rows)?;
        // xid, CALL, rpcvers, prog, vers, proc
        let mut head = Xdr(&call);
        for _ in 0..5 {
            head.word()?;
        }
        if head.word()? == 1 {
            return Ok(());
        }
    }
}

/// `grant`/`recall` for Linux, `exhaust_slots` for GlideNFS: make the peer send a CB_COMPOUND.
fn provoke(
    (rec, driver): (&mut Recorder<'_>, &mut Recorder<'_>),
    (slot, client): (&mut Slot, u64),
    (peer, nonce, rows): (Peer, u64, super::Rows<'_>),
) -> Result<()> {
    match peer {
        Peer::Linux => {
            let delegation = grant(rec, slot, client)?;
            conflict(driver, nonce)?;
            compound_callback(rec, rows)?;
            let mut give_back = then(directory()?, &lookup(FIXTURE_FILE)?);
            give_back.words(&[OP_DELEGRETURN]);
            give_back.0.extend_from_slice(&delegation);
            slot.step(rec, "delegreturn", &[], (&give_back, 5))
        }
        Peer::GlideNfs => {
            exhaust_slots(driver, nonce)?;
            compound_callback(rec, rows)?;
            slot.step(rec, "after-recall", &[], (&ops(&[OP_PUTROOTFH]), 1))
        }
    }
}

/// RFC 8881 §2.10.8.2: the callback uses a flavor and principal the client offered; §2.10.3.1.1: the server
/// chooses among the callback channels valid for the client ID.
pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, File),
    (mut driver_stream, mut driver_capture): (TcpStream, File),
    (case, which): (&'static str, Case),
    nonce: u64,
    (peer, build, dir): (Peer, &str, &Path),
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build);
    let mut driver = Recorder::new(
        (&mut driver_stream, &mut driver_capture),
        "driver",
        peer,
        build,
    );
    let (client, first) = setup(&mut rec, nonce, &[])?;
    let rows = which.rows();
    let marked = if matches!(which, Case::Replaced) {
        rows
    } else {
        &[]
    };
    let sec = which.first();
    let mut slot = create(
        &mut rec,
        (client, first),
        ("create-session-1", marked, &sec),
    )?;
    slot.step(
        &mut rec,
        "reclaim-complete",
        &[],
        (&ops(&[OP_RECLAIM_COMPLETE, 0]), 1),
    )?;
    if peer == Peer::GlideNfs {
        rec.callback("cb-null-1", &[])?;
    }
    match which {
        Case::Changed => {
            let mut change = ops(&[OP_BACKCHANNEL_CTL, CB_PROGRAM]);
            change.words(&[1]);
            SECOND.encode(&mut change)?;
            slot.step(&mut rec, "backchannel-ctl", &[], (&change, 1))?;
            // GlideNFS probes the path again with CB_NULL after the parameters change and recalls only once the
            // probe is answered; Linux nfsd 6.12 sends no probe on an NFSv4.1 backchannel (nfs4callback.c).
            if peer == Peer::GlideNfs {
                rec.callback("cb-null-ctl", &[])?;
            }
        }
        Case::Replaced => {
            let mut destroy = ops(&[OP_DESTROY_SESSION]);
            destroy.0.extend_from_slice(&slot.session);
            rec.call("destroy-session", &[], 1, &destroy)?;
            slot = create(
                &mut rec,
                (client, first + 1),
                ("create-session-2", rows, &sec),
            )?;
            slot.step(
                &mut rec,
                "reclaim-complete-2",
                &[],
                (&ops(&[OP_RECLAIM_COMPLETE, 0]), 1),
            )?;
            if peer == Peer::GlideNfs {
                rec.callback("cb-null-2", &[])?;
            }
        }
        Case::AuthSys | Case::AuthNone => {}
    }
    // The capture is kept even when the callback never arrives, so the peer's replies can be read.
    let provoked = provoke(
        (&mut rec, &mut driver),
        (&mut slot, client),
        (peer, nonce, rows),
    );
    rec.finish(dir)?;
    provoked
}

/// The handles pynfs `testCbSecParms` offers in its RPCSEC_GSS callback parameters.
const GSS_FROM_SERVER: &[u8] = b"Handle from server";
const GSS_FROM_CLIENT: &[u8] = b"Client handle";

/// A fresh client's CREATE_SESSION offering `secs`, recorded as `step` for `rows`.
fn offer(
    rec: &mut Recorder<'_>,
    nonce: u64,
    (step, rows, secs): (&'static str, super::Rows<'_>, &[Sec<'_>]),
) -> Result<()> {
    let (client, serial) = setup(rec, nonce, &[])?;
    let call = create_session_offering_sec((client, serial, CONN_BACK_CHAN), CB_PROGRAM, secs)?;
    rec.call(step, rows, 1, &call)?;
    Ok(())
}

/// RFC 8881 §18.36.3: CREATE_SESSION offering an RPCSEC_GSS callback handle the server does not hold is
/// answered NFS4ERR_NOENT. Two fresh clients offer pynfs's two arrays: GSS in the middle and GSS last.
pub(crate) fn check_parameters(
    (mut stream, mut capture): (TcpStream, File),
    case: &'static str,
    nonce: u64,
    (peer, build, dir): (Peer, &str, &Path),
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build);
    let long = Sec::Sys {
        stamp: 5,
        machine: "Random machine name",
        uid: 7,
        gid: 11,
        gids: &[13, 17, 19, 23, 29],
    };
    let short = Sec::Sys {
        stamp: 5,
        machine: "Random machine name",
        uid: 7,
        gid: 11,
        gids: &[],
    };
    let gss = Sec::Gss {
        service: GSS_SVC_PRIVACY,
        from_server: GSS_FROM_SERVER,
        from_client: GSS_FROM_CLIENT,
    };
    offer(
        &mut rec,
        nonce,
        ("offered-gss-middle", &[CSESS16], &[Sec::None, long, gss]),
    )?;
    let gss = Sec::Gss {
        service: GSS_SVC_PRIVACY,
        from_server: GSS_FROM_SERVER,
        from_client: GSS_FROM_CLIENT,
    };
    offer(
        &mut rec,
        nonce + 1,
        ("offered-gss-last", &[CSESS16A], &[Sec::None, gss, short]),
    )?;
    rec.finish(dir)
}

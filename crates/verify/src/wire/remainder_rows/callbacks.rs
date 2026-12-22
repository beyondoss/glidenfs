//! Callbacks the server sends (RFC 8881 §19, §20), recorded against Linux nfsd and GlideNFS. The client
//! is the recorder, so it answers every callback itself and the capture keeps both directions (frames of
//! a server-originated exchange carry bit 31, verify/duvet/wirecap.py `BACK`).
//!
//! Both peers send CB_NULL after CREATE_SESSION offers a callback program. To make each send a
//! CB_COMPOUND, a peer is driven the way that peer recalls: Linux recalls a read delegation when a second
//! client opens the file for write (CB_RECALL); GlideNFS grants no delegation and recalls session slots
//! when another client exhausts the slot pool (CB_RECALL_SLOT). The second client is a driver whose
//! traffic is not part of the evidence (`driver.log`, not a `.wire` capture).
use super::super::commit_rows::{OP_LOOKUP, SEQUENCE_BODY, lookup};
use super::super::evidence::{
    CB_PROGRAM, OP_PUTROOTFH, Recorder, compound_results, open_session, ops, setup, then,
};
use super::super::*;
use super::{
    CB01, CB03, CB09, CB17, CB21, CSESS20, CSESS21, FIXTURE_FILE, FIXTURE_PATH, OP_OPEN,
    OP_RECLAIM_COMPLETE, Slot,
};
use std::fs::File;
use std::path::Path;
use std::time::Duration;

/// `CREATE_SESSION4_FLAG_CONN_BACK_CHAN` (RFC 8881 §18.36.3): the connection also carries callbacks.
pub(super) const CONN_BACK_CHAN: u32 = 2;
/// A session of the slot-recall trigger: 16 slots, 2,128 bytes of reply cache, 69,632-byte requests.
const FORE_CHANNEL: [u32; 7] = [0, 69_632, 69_632, 2_128, 16, 16, 0];
const BACK_CHANNEL: [u32; 7] = [0, 4_096, 4_096, 0, 2, 1, 0];
/// The AUTH_SYS parameters the callback credential carries (RFC 5531 §8.2): flavor 1.
const AUTH_SYS: u32 = 1;
const CB_STAMP: u32 = 0x1234;
const CB_MACHINE: &str = "recorder";
const CB_UID: u32 = 1000;
const CB_GID: u32 = 1000;
/// NFS4ERR_NOSPC and NFS4ERR_DELAY (RFC 8881 §15.1).
const NOSPC: u32 = 28;
const DELAY: u32 = 10_008;
const GRACE: u32 = 10_013;
/// More CREATE_SESSIONs than the slot pool can grant at 16 slots each (a pool of 64 MiB over 71 KiB a slot).
const DEMAND_SESSIONS: u32 = 2_200;
/// Opens of the file that wait for Linux to leave its grace period before it grants a delegation.
const GRANT_TRIES: u32 = 60;
const RETRY: Duration = Duration::from_millis(500);
/// The fixture file's current filehandle follows `FIXTURE_PATH`; the conflicting open asks for write.
const SHARE_ACCESS_READ: u32 = 1;
const SHARE_ACCESS_WRITE: u32 = 2;
const OP_DELEGRETURN: u32 = 8;
/// `open_delegation_type4` OPEN_DELEGATE_READ (§18.16.1).
const DELEGATE_READ: u32 = 1;
const LOOKUPS_TO_DIRECTORY: usize = FIXTURE_PATH.len();

pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, File),
    (mut driver_stream, mut driver_capture): (TcpStream, File),
    case: &'static str,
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
    let created = rec.call(
        "create-session-cb",
        &[CB09],
        1,
        &callback_session(client, first)?,
    )?;
    let mut res = compound_results(&created.reply)?;
    res.op(43)?;
    let session: [u8; 16] = res.fixed()?;
    let mut slot = Slot {
        session,
        slot: 0,
        next: 1,
    };
    let reclaim = slot.call(
        &mut rec,
        "reclaim-complete",
        &[],
        (&ops(&[OP_RECLAIM_COMPLETE, 0]), 1),
    )?;
    // RFC 8881 §19.1.3: the server probes the path with CB_NULL; the recorder answers it. Linux nfsd 6.12 sends
    // no CB_NULL on an NFSv4.1 backchannel (the path is up without a probe), so only GlideNFS is waited for.
    let flags = sequence_flags(&reclaim.reply)?;
    if peer == Peer::GlideNfs {
        rec.callback("cb-null", &[CB01])
            .map_err(|e| format!("{e} (SEQUENCE status flags {flags:#x})"))?;
    }
    match peer {
        Peer::Linux => {
            let delegation = grant(&mut rec, &mut slot, client)?;
            conflict(&mut driver, nonce)?;
            rec.callback("cb-compound", &[CB03, CB09, CB17])?;
            let mut give_back = then(directory()?, &lookup(FIXTURE_FILE)?);
            give_back.words(&[OP_DELEGRETURN]);
            give_back.0.extend_from_slice(&delegation);
            slot.step(&mut rec, "delegreturn", &[], (&give_back, 5))?;
        }
        Peer::GlideNfs => {
            exhaust_slots(&mut driver, nonce)?;
            rec.callback("cb-compound", &[CB03, CB09, CB17])?;
            // The next forechannel reply carries the target the callback asked for (§18.46.3).
            slot.step(
                &mut rec,
                "after-recall",
                &[CB21],
                (&ops(&[OP_PUTROOTFH]), 1),
            )?;
        }
    }
    rec.finish(dir)
}

/// CREATE_SESSION that offers the recorder's callback program on the connection it arrives on.
pub(super) fn callback_session(client: u64, serial: u32) -> Result<Call> {
    callback_session_for((client, serial), CB_PROGRAM)
}

/// `callback_session` for another callback program number.
fn callback_session_for((client, serial): (u64, u32), program: u32) -> Result<Call> {
    callback_session_with((client, serial), program, &RECORDER_SEC)
}

/// One `callback_sec_parms4` the client offers for callbacks (RFC 8881 §18.36.3).
pub(super) enum Sec<'a> {
    /// AUTH_NONE.
    None,
    /// AUTH_SYS with these `authsys_parms` (RFC 5531 §8.2).
    Sys {
        stamp: u32,
        machine: &'a str,
        uid: u32,
        gid: u32,
        gids: &'a [u32],
    },
    /// RPCSEC_GSS with the handles of `gss_cb_handles4` (RFC 8881 §18.36.3): the service and two opaque handles.
    Gss {
        service: u32,
        from_server: &'a [u8],
        from_client: &'a [u8],
    },
}

/// `RPC_GSS_SVC_PRIVACY` (RFC 2203 §5): the service pynfs offers.
pub(super) const GSS_SVC_PRIVACY: u32 = 3;
/// `AUTH_SYS` and `RPCSEC_GSS` flavor numbers.
const FLAVOR_GSS: u32 = 6;

impl Sec<'_> {
    /// One element of the `callback_sec_parms4<>` array.
    pub(super) fn encode(&self, call: &mut Call) -> Result<()> {
        match self {
            Self::None => call.words(&[0]),
            Self::Sys {
                stamp,
                machine,
                uid,
                gid,
                gids,
            } => {
                call.words(&[AUTH_SYS, *stamp]);
                call.opaque(machine.as_bytes())?;
                call.words(&[
                    *uid,
                    *gid,
                    u32::try_from(gids.len()).map_err(|e| e.to_string())?,
                ]);
                call.words(gids);
            }
            Self::Gss {
                service,
                from_server,
                from_client,
            } => {
                call.words(&[FLAVOR_GSS, *service]);
                call.opaque(from_server)?;
                call.opaque(from_client)?;
            }
        }
        Ok(())
    }
}

/// What the recorder offers when a case does not care.
const RECORDER_SEC: Sec<'static> = Sec::Sys {
    stamp: CB_STAMP,
    machine: CB_MACHINE,
    uid: CB_UID,
    gid: CB_GID,
    gids: &[],
};

/// CREATE_SESSION with `flags` that offers callback program `program` and the security parameters `secs`.
pub(super) fn create_session_offering_sec(
    (client, serial, flags): (u64, u32, u32),
    program: u32,
    secs: &[Sec<'_>],
) -> Result<Call> {
    let mut call = ops(&[43]);
    call.quad(client);
    call.words(&[serial, flags]);
    call.words(&FORE_CHANNEL);
    call.words(&BACK_CHANNEL);
    call.words(&[
        program,
        u32::try_from(secs.len()).map_err(|e| e.to_string())?,
    ]);
    for sec in secs {
        sec.encode(&mut call)?;
    }
    Ok(call)
}

/// CREATE_SESSION with callbacks on this connection that offers callback program `program` and the one
/// security parameter `sec`.
pub(super) fn callback_session_with(
    (client, serial): (u64, u32),
    program: u32,
    sec: &Sec<'_>,
) -> Result<Call> {
    create_session_offering_sec(
        (client, serial, CONN_BACK_CHAN),
        program,
        std::slice::from_ref(sec),
    )
}

/// The session ID of a CREATE_SESSION reply.
pub(super) fn session_id_of(reply: &[u8]) -> Result<[u8; 16]> {
    let mut res = compound_results(reply)?;
    res.op(43)?;
    res.fixed()
}

/// PUTROOTFH and LOOKUP down to the fixture directory.
pub(super) fn directory() -> Result<Call> {
    let mut call = ops(&[OP_PUTROOTFH]);
    for name in FIXTURE_PATH {
        call = then(call, &lookup(name)?);
    }
    Ok(call)
}

/// OPEN of the fixture file by `owner` (CLAIM_NULL, no create) with `access`, from the directory.
pub(super) fn open(client: u64, access: u32, owner: &str) -> Result<Call> {
    let mut call = directory()?;
    call.words(&[OP_OPEN, 0, access, 0]);
    call.quad(client);
    call.opaque(owner.as_bytes())?;
    call.words(&[0, 0]);
    call.opaque(FIXTURE_FILE.as_bytes())?;
    Ok(call)
}

/// The delegation stateid of an OPEN reply, if the server granted one (RFC 8881 §18.16.2).
fn delegation_of(reply: &[u8]) -> Result<Option<[u8; 16]>> {
    let mut res = compound_results(reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY)?;
    for opcode in std::iter::once(OP_PUTROOTFH).chain([OP_LOOKUP; LOOKUPS_TO_DIRECTORY]) {
        res.op(opcode)?;
    }
    res.op(OP_OPEN)?;
    res.take(16)?; // open stateid
    res.take(4 + 8 + 8 + 4)?; // change_info4 and rflags
    for _ in 0..res.word()? {
        res.word()?; // attrset
    }
    Ok(if res.word()? == DELEGATE_READ {
        Some(res.fixed()?)
    } else {
        None
    })
}

/// Open the file for read until the server grants a read delegation. Linux answers GRACE and grants none
/// while its grace period lasts, so the open repeats; a server that never grants one is an error.
pub(super) fn grant(rec: &mut Recorder<'_>, slot: &mut Slot, client: u64) -> Result<[u8; 16]> {
    for _ in 0..GRANT_TRIES {
        let open = open(client, SHARE_ACCESS_READ, "callbacks-a")?;
        let reply = slot.call(rec, "open-read", &[], (&open, 4))?.reply;
        match compound_status(&reply)? {
            GRACE => {}
            0 => {
                if let Some(stateid) = delegation_of(&reply)? {
                    return Ok(stateid);
                }
            }
            other => return Err(format!("OPEN status {other}")),
        }
        std::thread::sleep(RETRY);
    }
    Err("the server granted no read delegation".into())
}

/// The second client opens the file for write: the server answers DELAY and recalls the delegation.
pub(super) fn conflict(driver: &mut Recorder<'_>, nonce: u64) -> Result<()> {
    let (client, first) = setup(driver, nonce ^ 1, &[])?;
    let session = open_session(driver, client, first, &[])?;
    let mut slot = Slot {
        session,
        slot: 0,
        next: 1,
    };
    slot.step(
        driver,
        "driver-reclaim",
        &[],
        (&ops(&[OP_RECLAIM_COMPLETE, 0]), 1),
    )?;
    let open = open(client, SHARE_ACCESS_WRITE, "callbacks-b")?;
    let sent = slot.call(driver, "driver-open", &[], (&open, 4))?;
    ensure(
        compound_status(&sent.reply)? == DELAY,
        "the conflicting open was not delayed by a recall",
    )
}

/// `sr_status_flags` of the SEQUENCE result that opens a reply (RFC 8881 §18.46.3).
pub(super) fn sequence_flags(reply: &[u8]) -> Result<u32> {
    let mut res = compound_results(reply)?;
    res.op(53)?;
    res.take(SEQUENCE_BODY - 4)?;
    res.word()
}

/// The COMPOUND status of a reply: the word after the RPC accepted-reply header and the SUCCESS word.
pub(super) fn compound_status(reply: &[u8]) -> Result<u32> {
    let mut res = Xdr(reply);
    for _ in 0..6 {
        res.word()?;
    }
    res.word()
}

/// CREATE_SESSION for a client that wants every slot it can get; the pool runs out and the server asks the
/// callback client to give slots back (RFC 8881 §2.10.6.1, §20.8).
pub(super) fn exhaust_slots(driver: &mut Recorder<'_>, nonce: u64) -> Result<()> {
    let (client, first) = setup(driver, nonce ^ 1, &[])?;
    for serial in first..first + DEMAND_SESSIONS {
        let mut call = ops(&[43]);
        call.quad(client);
        call.words(&[serial, 0]);
        call.words(&FORE_CHANNEL);
        call.words(&BACK_CHANNEL);
        call.words(&[0, 1, 0]);
        let sent = driver.call("demand", &[], 1, &call)?;
        let mut res = compound_results(&sent.reply)?;
        res.word()?; // CREATE_SESSION
        match res.word()? {
            0 => {}
            NOSPC => return Ok(()),
            other => return Err(format!("CREATE_SESSION status {other}")),
        }
    }
    Err("the slot pool never ran out".into())
}

/// The transient callback program numbers pynfs `testCallbackProgram` and `testCallbackVersion` offer.
const TRANSIENT_PROGRAM: u32 = 0x4000_0004;
const TRANSIENT_VERSION_PROGRAM: u32 = 0x4000_0000;

/// RFC 8881 §18.36.3: CREATE_SESSION offers a callback program number and the server uses it. GlideNFS
/// probes the path with CB_NULL; Linux nfsd 6.12 sends none (see `check`), so only GlideNFS is waited for.
pub(crate) fn check_programs(
    (mut stream, mut capture): (TcpStream, File),
    case: &'static str,
    nonce: u64,
    (peer, build, dir): (Peer, &str, &Path),
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build);
    for (tag, program, rows) in [
        ("a", TRANSIENT_PROGRAM, CSESS20),
        ("b", TRANSIENT_VERSION_PROGRAM, CSESS21),
    ] {
        rec.set_callback_program(program);
        let (client, first) = setup(&mut rec, nonce ^ u64::from(program), &[])?;
        rec.call(
            if tag == "a" {
                "csp-session-a"
            } else {
                "csp-session-b"
            },
            &[],
            1,
            &callback_session_for((client, first), program)?,
        )?;
        if peer == Peer::GlideNfs {
            rec.callback(
                if tag == "a" {
                    "csp-null-a"
                } else {
                    "csp-null-b"
                },
                &[rows],
            )?;
        }
    }
    rec.finish(dir)
}

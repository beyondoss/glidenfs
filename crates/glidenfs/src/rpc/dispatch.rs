//! One whole record to its reply, or to an admitted request: authentication,
//! the two RFC 8881 procedures and the ownership program. Calls are taken here
//! in the order they arrive, by the one thread that has the connection.
use super::{
    Dispatched, Job, Role, Serving,
    frame::ReplyFrame,
    lend::owner_call,
    record::BAD_RECORD,
    served::{Kind, Verdict},
    stream::Transport,
};
use crate::{
    buffers::Buffer,
    export::Export,
    limits::AUTH_BODY_MAX,
    nfs::placement::Needs,
    xdr::{BAD_XDR, Input, Result},
};
use glidenfs_wire::owner as owner_wire;
use std::io;

/// RFC 8881 §2.6: the NFS program number and the minor-version-bearing RPC
/// version it is served at.
const NFS_PROGRAM: u32 = 100003;
const NFS_VERSION: u32 = 4;
/// RFC 5531 §9: `accept_stat` PROC_UNAVAIL.
pub(super) const PROC_UNAVAIL: u32 = 3;
/// RFC 5531 §9: the `reply_stat`, `reject_stat` and `auth_stat` of a call
/// whose caller is refused "for security reasons".
const MSG_DENIED: u32 = 1;
const AUTH_ERROR: u32 = 1;
const AUTH_TOOWEAK: u32 = 5;

/// A malformed record, keeping the decoder's reason.
fn malformed(reason: impl std::fmt::Debug) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{reason:?}"))
}

/// Read, from its start, the program a call record is for.
fn program(record: &[u8]) -> Option<u32> {
    let word = record.get(12..)?.first_chunk::<4>()?;
    Some(u32::from_be_bytes(*word))
}

/// Take one record as far as the reading side goes: what is answered at once
/// is posted; a request that may wait for the disk comes back to run once the
/// connection is armed again. `quiet`: nothing has arrived behind it and none
/// of the connection's requests runs.
pub(super) fn dispatch<T: Transport>(
    serving: &Serving<'_, T>,
    role: &mut Role,
    mut record: Buffer,
    quiet: impl FnOnce() -> io::Result<bool>,
) -> io::Result<Dispatched<T>> {
    let mut x = Input(&record.0);
    let xid = x.word().map_err(malformed)?;
    let kind = x.word().map_err(malformed)?;
    if role.denied {
        return deny(serving, xid, kind, x).map(|()| Dispatched::Done);
    }
    match kind {
        0 => {}
        1 => {
            // What an owner answers to RECALL and PROCEED says nothing:
            // the release, or the call made again, does.
            if role.bindings.owner.is_none() {
                role.bindings
                    .back
                    .reply(xid, x.0, serving.export)
                    .map_err(malformed)?;
            }
            return Ok(Dispatched::Done);
        }
        _ => return Err(crate::invalid(BAD_RECORD)),
    }
    let owners = serving.export.owners.is_some() && program(&record.0) == Some(owner_wire::PROGRAM);
    let asked = if owners { Kind::Owner } else { Kind::Request };
    let (ticket, busy) = match serving.admit(asked, role.bindings.owner_calls) {
        (Verdict::Run, ticket) => (ticket, false),
        (Verdict::Hold, _) => return Ok(Dispatched::Held(record)),
        (Verdict::Delay, _) => (None, true),
    };
    let mut out = serving.frame();
    let step = {
        let _during = ticket.as_ref().map(|ticket| ticket.enter());
        let began = ticket.as_ref().map(|ticket| ticket.began());
        call_record(
            &mut record,
            xid,
            &mut out,
            serving.export,
            role,
            (busy, began),
        )?
    };
    let admitted = match step {
        Step::Reply => return serving.send(out).map(|()| Dispatched::Done),
        Step::Admitted(admitted) => admitted,
    };
    let needs = admitted.needs();
    // What never touches the disk runs here. So does what only may, from a
    // connection with nothing else going on, as long as the caches have it:
    // the reply leaves before the connection is armed again. Everything else
    // runs after, so that no request waits behind another's disk.
    let cached = matches!(needs, Needs::Names | Needs::Data) && quiet()?;
    let admitted = if !needs.blocks() || cached {
        let _during = ticket.as_ref().map(|ticket| ticket.enter());
        super::make_room(&admitted, &mut out, serving.replies.share());
        let conn = crate::nfs::Connection {
            bindings: &mut role.bindings,
        };
        match admitted.run(&record.0, &mut out, serving.export, Some(conn), !cached) {
            Ok(None) => return serving.send(out).map(|()| Dispatched::Done),
            Ok(Some(unrun)) => unrun,
            Err(_) => {
                out.garbage_args();
                return serving.send(out).map(|()| Dispatched::Done);
            }
        }
    } else {
        admitted
    };
    Ok(Dispatched::Run(Box::new(Job {
        admitted,
        record,
        reply: out,
        running: serving.replies.start()?,
        ticket,
    })))
}

/// A peer this export does not take AUTH_SYS calls from: answer every call it
/// makes with MSG_DENIED, AUTH_ERROR, AUTH_TOOWEAK, so that its mount fails
/// with a reason instead of connecting again and again. The NULL probe without
/// a credential is answered, as from any peer.
fn deny<T: Transport>(
    serving: &Serving<'_, T>,
    xid: u32,
    kind: u32,
    args: Input<'_>,
) -> io::Result<()> {
    if kind != 0 {
        return Err(crate::invalid(BAD_RECORD));
    }
    // A call cut short is no probe: it is denied like any other.
    let probe = matches!(is_probe(args), Ok(true));
    let mut out = serving.frame();
    out.begin(xid);
    if probe {
        out.accept();
        out.word(0);
    } else {
        out.words(&[MSG_DENIED, AUTH_ERROR, AUTH_TOOWEAK]);
    }
    serving.send(out)
}

/// What became of one call record.
enum Step {
    /// The reply is in the frame.
    Reply,
    /// SEQUENCE admitted it and the rest is left to run.
    Admitted(crate::nfs::Admitted),
}

/// Whether a call, read from after its message type, is RFC 5531 §7.2.1's
/// NULL probe of this program: it names no one and does nothing.
fn is_probe(mut x: Input<'_>) -> Result<bool> {
    let head = [x.word()?, x.word()?, x.word()?, x.word()?, x.word()?];
    let credential = (
        x.opaque(AUTH_BODY_MAX)?,
        x.word()?,
        x.opaque(AUTH_BODY_MAX)?,
    );
    Ok(head == [2, NFS_PROGRAM, NFS_VERSION, 0, 0]
        && credential == (&[][..], 0, &[][..])
        && x.0.is_empty())
}

/// What the listener's flavor made of one call.
enum Checked {
    /// The reply is complete.
    Answered,
    /// Authenticated: run its procedure.
    Run(Verified),
}

/// A call its flavor has authenticated. What is left is the same for all.
pub(super) struct Verified {
    pub(super) program: u32,
    pub(super) version: u32,
    pub(super) procedure: u32,
    /// Where the arguments start in the record; they end with it.
    pub(super) args: usize,
}

/// Answer one call record, as far as the reading side goes: the whole reply,
/// or the admitted COMPOUND whose operations are left to run. `busy`: its
/// SEQUENCE is answered DELAY.
fn call_record(
    record: &mut Buffer,
    xid: u32,
    out: &mut ReplyFrame,
    export: &Export,
    role: &mut Role,
    (busy, began): (bool, Option<std::time::Instant>),
) -> io::Result<Step> {
    out.begin(xid);
    role.bindings.principal.clone_from(&role.principal);
    //= rfc8881.txt#section-18.36.3
    //# This size represents the XDR encoded size of the
    //# request, including the RPC headers (including security flavor
    //# credentials and verifiers) but excludes any RPC transport
    //# framing headers.
    let mut call = crate::nfs::Call::unauthenticated(record.0.len(), &mut role.bindings);
    call.defer = true;
    call.busy = busy;
    call.began = began;
    let checked = plain(&record.0, out, &mut call);
    Ok(match checked {
        Checked::Answered => Step::Reply,
        Checked::Run(verified) => procedure(&record.0, verified, out, export, &mut call),
    })
}

/// The accepted reply to an authenticated call, up to where its COMPOUND is
/// admitted.
fn procedure(
    record: &[u8],
    verified: Verified,
    out: &mut ReplyFrame,
    export: &crate::export::Export,
    call: &mut crate::nfs::Call<'_>,
) -> Step {
    if verified.program == owner_wire::PROGRAM && export.owners.is_some() {
        owner_call(record, &verified, out, export, call);
        return Step::Reply;
    }
    match (verified.program, verified.version, verified.procedure) {
        (NFS_PROGRAM, NFS_VERSION, 0 | 1) => {}
        (NFS_PROGRAM, NFS_VERSION, _) => {
            out.word(PROC_UNAVAIL);
            return Step::Reply;
        }
        (NFS_PROGRAM, _, _) => {
            out.words(&[2, 4, 4]);
            return Step::Reply;
        }
        _ => {
            out.word(1);
            return Step::Reply;
        }
    }
    out.word(0);
    let mut args = Input(record.get(verified.args..).unwrap_or_default());
    let result = match verified.procedure {
        0 => args.end().map_err(Into::into),
        _ => crate::nfs::compound(&mut args, out, export, call),
    };
    // Dropping an admitted request with a failed reply records that its
    // sequence ID was spent.
    let admitted = call.deferred.take();
    match (result, admitted) {
        (Err(_), _) => {
            out.garbage_args();
            Step::Reply
        }
        (Ok(()), Some(admitted)) => Step::Admitted(admitted),
        (Ok(()), None) => Step::Reply,
    }
}

/// AUTH_NONE (NULL only) and AUTH_SYS, on a listener whose peers were
/// admitted at accept.
fn plain(record: &[u8], out: &mut ReplyFrame, call: &mut crate::nfs::Call<'_>) -> Checked {
    match header(record, out, call) {
        Ok(checked) => checked,
        Err(_) => {
            out.garbage_args();
            Checked::Answered
        }
    }
}

fn header(record: &[u8], out: &mut ReplyFrame, call: &mut crate::nfs::Call<'_>) -> Result<Checked> {
    let mut input = Input(record);
    // The xid and the message type, already read.
    input.take(8)?;
    if input.word()? != 2 {
        out.words(&[1, 0, 2, 2]);
        return Ok(Checked::Answered);
    }
    let program = input.word()?;
    let version = input.word()?;
    let procedure = input.word()?;
    let flavor = input.word()?;
    let cred = input.opaque(AUTH_BODY_MAX)?;
    let verifier = input.word()?;
    let mac = input.opaque(AUTH_BODY_MAX)?;
    if verifier != 0 || !mac.is_empty() {
        out.words(&[1, 1, 3]);
        return Ok(Checked::Answered);
    }
    match flavor {
        0 if cred.is_empty() && procedure == 0 => {}
        1 => call.sys = Some(auth_sys(cred)?),
        _ => {
            out.words(&[1, 1, 1]);
            return Ok(Checked::Answered);
        }
    }
    out.accept();
    Ok(Checked::Run(Verified {
        program,
        version,
        procedure,
        args: record.len().saturating_sub(input.0.len()),
    }))
}

/// Only the replay check reads it (RFC 8881 §2.10.6.1.3.1); the body never
/// selects a principal (verify/isolation-design.md §3.1).
fn auth_sys(cred: &[u8]) -> Result<crate::session::SysCred> {
    let mut auth = Input(cred);
    auth.word()?;
    auth.opaque(255)?;
    let (uid, gid) = (auth.word()?, auth.word()?);
    let count = auth.word()?;
    let Ok(words) = usize::try_from(count) else {
        return Err(BAD_XDR);
    };
    if words > crate::session::AUTH_SYS_MAX_GIDS {
        return Err(BAD_XDR);
    }
    let mut gids = [0; crate::session::AUTH_SYS_MAX_GIDS];
    for gid in gids.iter_mut().take(words) {
        *gid = auth.word()?;
    }
    auth.end()?;
    Ok(crate::session::SysCred {
        uid,
        gid,
        gids,
        count: words,
    })
}

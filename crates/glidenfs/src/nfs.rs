//! COMPOUND stops at the first failed operation. An accepted slot is completed
//! before writing the reply, even if the peer has already disconnected.
mod budget;
mod decode;
mod op;
mod request;
#[cfg(test)]
pub(crate) mod seam;
use crate::status::{
    BAD_SESSION, INVAL, MINOR_VERS_MISMATCH, NOT_ONLY_OP, OK, OP_NOT_IN_SESSION, SERVERFAULT,
};
use crate::{
    session::{self, Action, Bindings, Caller, MAX_OPS, Reservation, Sequence, SessionId},
    xdr::{BAD_XDR, Input, Output, Result, Status},
};
pub(crate) use budget::{Budget, error_size};
#[cfg(test)]
pub(crate) use decode::rest as decode_operation;
use decode::{Ops, Slot};
use glidenfs_kernels::admission::Principal;
use glidenfs_kernels::opcode::OpCode;
pub(crate) use glidenfs_kernels::opcode::RunsOn;
pub(crate) use op::{FileOp, Op};
use request::Header;
pub(crate) use request::{Admitted, Connection};

// Keep the lease pinned until the RPC layer has sent the complete reply.
pub(crate) struct Call<'a> {
    bindings: &'a mut Bindings,
    len: usize,
    pub(crate) trailer: usize,
    /// The transport peer, for per-source caps before authentication.
    #[cfg_attr(not(feature = "krb5i"), allow(dead_code))]
    pub(crate) source: Option<std::net::IpAddr>,
    /// Set when this RPC passed integrity verification as a granted principal.
    #[cfg_attr(not(feature = "krb5i"), allow(dead_code))]
    pub(crate) authenticated: bool,
    /// The RPC security service of this call is one the export refuses
    /// (RFC 8881 §2.6.3.1): operations that set the current filehandle
    /// answer NFS4ERR_WRONGSEC unless SECINFO or SECINFO_NO_NAME follows.
    pub(crate) wrongsec: bool,
    /// The AUTH_SYS user of this RPC, when that is its flavor.
    pub(crate) sys: Option<crate::session::SysCred>,
    /// The caller of this RPC, issued by the admission kernel. A value of the
    /// request, not of the connection: a GSS connection can carry several
    /// principals, and a request that runs elsewhere must not read another's.
    pub(crate) principal: Option<std::sync::Arc<Principal>>,
    pin: Option<crate::session::Pin>,
    /// The transport decides where an admitted COMPOUND runs. Off for a
    /// request whose reply the RPC layer still has to seal (RPCSEC_GSS) and
    /// for callers that have no transport: [`compound`] then runs it.
    pub(crate) defer: bool,
    /// The COMPOUND SEQUENCE admitted, left for the transport to run, when
    /// `defer` allowed it.
    pub(crate) deferred: Option<Admitted>,
}
impl<'a> Call<'a> {
    /// A call from the test principal.
    #[cfg(test)]
    pub(crate) fn new(len: usize, bindings: &'a mut Bindings) -> Self {
        Self::unauthenticated(len, bindings)
    }
    /// The admitted caller, from the GSS context.
    #[cfg_attr(not(feature = "krb5i"), allow(dead_code))]
    pub(crate) fn admit(&mut self, who: Option<std::sync::Arc<Principal>>) {
        self.principal = who;
    }
    /// The lease pin this call holds: it must outlive the reply's send.
    pub(crate) fn take_pin(&mut self) -> Option<crate::session::Pin> {
        self.pin.take()
    }
    pub(crate) fn unauthenticated(len: usize, bindings: &'a mut Bindings) -> Self {
        Self {
            len,
            trailer: 0,
            source: None,
            authenticated: false,
            wrongsec: false,
            sys: None,
            principal: bindings.principal.clone(),
            bindings,
            pin: None,
            defer: false,
            deferred: None,
        }
    }
}

pub(crate) fn compound(
    x: &mut Input<'_>,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
) -> Result<()> {
    // RFC 8881 §16.2.3: MINOR_VERS_MISMATCH takes precedence over all other
    // errors. Without a supported minor version the rest of the request has
    // no known encoding, so the 1024-byte tag limit (an implementation
    // choice) and the count word are only decode rules for minor version 1.
    let tag = x.opaque(usize::MAX)?;
    let minor = x.word()?;
    let status_at = out.0.len();
    out.word(0);
    out.opaque(tag)?;
    let header = Header {
        status_at,
        count_at: out.0.len(),
    };
    out.word(0);
    if minor != 1 {
        return out.patch(status_at, MINOR_VERS_MISMATCH.0);
    }
    if tag.len() > 1024 {
        return Err(BAD_XDR);
    }
    let identity = x.0;
    let count = x.word()?;
    // RFC 8881 §§16.2.3–4. Reject the tag before SEQUENCE admission.
    if std::str::from_utf8(tag).is_err() {
        return out.patch(status_at, INVAL.0);
    }
    if count == 0 {
        return x.end();
    }
    let ops_tail = x.0.len();
    // RFC 8881 §16.2.3, the second pass: an operation whose arguments do not
    // decode answers NFS4ERR_BADXDR in its own slot after the operations
    // before it, the first operation included. Bytes after the last operation
    // mean its arguments do not match the XDR (§15.1.1.1), so it answers
    // BADXDR unexecuted. Only a malformed header or an unreadable opcode word
    // fails the whole request.
    let decoded = match decode::tier(count) {
        1 => decoded::<1>(x, count, out, export, call, identity)?,
        4 => decoded::<4>(x, count, out, export, call, identity)?,
        8 => decoded::<8>(x, count, out, export, call, identity)?,
        _ => decoded::<{ MAX_OPS as usize }>(x, count, out, export, call, identity)?,
    };
    match decoded {
        // No operation ran: the results array stays empty.
        Decoded::Malformed(e) => out.patch(status_at, e.0),
        Decoded::Answered { status, done } => header.patch(out, status, done),
        Decoded::Admitted {
            reservation,
            reply_start,
            runs_on,
        } => {
            let admitted = Admitted {
                reservation,
                header,
                ops_tail,
                reply_start,
                count,
                wrongsec: call.wrongsec,
                runs_on,
            };
            if call.defer {
                call.deferred = Some(admitted);
                return Ok(());
            }
            let conn = Connection {
                bindings: call.bindings,
                principal: call.principal.clone(),
            };
            admitted.run(identity, out, export, Some(conn))
        }
    }
}

enum Decoded {
    /// The header or the first opcode word does not decode: no operation can
    /// be named, none ran.
    Malformed(Status),
    /// The reply is complete.
    Answered { status: u32, done: u32 },
    /// SEQUENCE admitted the request and its operations are left to run.
    Admitted {
        reservation: Box<Reservation>,
        reply_start: usize,
        runs_on: RunsOn,
    },
}

// Decode a COMPOUND of at most `N` operations into the stack, then answer it.
fn decoded<const N: usize>(
    x: &mut Input<'_>,
    count: u32,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
    identity: &[u8],
) -> Result<Decoded> {
    let mut slots: [Slot<'_>; N] = [const { None }; N];
    let mut ops = Ops::new(&mut slots);
    if let Err(e) = decode::request(&mut ops, x, count) {
        return Ok(Decoded::Malformed(e));
    }
    answer(&ops, count, out, export, call, identity)
}

// The first operation of a decoded COMPOUND, answered. A failure of it is that
// operation's result.
fn answer(
    ops: &Ops<'_, '_>,
    count: u32,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
    identity: &[u8],
) -> Result<Decoded> {
    let op = ops.get(0).ok_or(SERVERFAULT)?;
    out.words(&[op.code().wire(), OK.0]);
    let start = out.0.len();
    let answered = match first(op, ops, count, out, export, call, identity) {
        Ok(answered) => answered,
        Err(e) => {
            out.0.truncate(start);
            out.patch(start - 4, e.0)?;
            Decoded::Answered {
                status: e.0,
                done: 1,
            }
        }
    };
    #[cfg(debug_assertions)]
    if let Decoded::Answered { status, done } = answered
        && status != OK.0
    {
        crate::report::report(format_args!(
            "first={} completed={done}/{count} status={status}",
            op.code().wire()
        ));
    }
    Ok(answered)
}

// The first operation of a decoded COMPOUND: SEQUENCE, or a lone session
// operation.
#[deny(clippy::wildcard_enum_match_arm)]
fn first(
    op: &Op<'_>,
    ops: &Ops<'_, '_>,
    count: u32,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
    identity: &[u8],
) -> Result<Decoded> {
    if let Op::Refused { status, .. } = op {
        return Err(*status);
    }
    if let Op::Sequence(seq) = op {
        return sequenced(seq, ops, count, out, export, call, identity);
    }
    let sessions = &export.sessions;
    sessions.expire(&export.volume, std::time::Instant::now())?;
    match op {
        Op::BindConn { id, direction } => bind_connection(*id, *direction, out, sessions, call)?,
        Op::ExchangeId(args) => sessions.exchange_for(
            args,
            out,
            Budget::UNLIMITED,
            call.principal.as_deref().ok_or(SERVERFAULT)?,
            Some(&export.volume),
        )?,
        Op::CreateSession(args) => {
            let who = call.principal.clone().ok_or(SERVERFAULT)?;
            sessions.create_for(
                args,
                out,
                &export.volume,
                Budget::UNLIMITED,
                call.bindings,
                &who,
            )?
        }
        Op::DestroySession(id) => sessions.destroy_session(
            *id,
            None,
            true,
            Budget::UNLIMITED,
            call.bindings,
            call.principal.as_deref(),
        )?,
        Op::DestroyClientid(id) => {
            let who = call.principal.as_deref().ok_or(SERVERFAULT)?;
            sessions.destroy_client_for(*id, &export.volume, Budget::UNLIMITED, who)?
        }
        Op::Misplaced(
            OpCode::BindConnToSession
            | OpCode::ExchangeId
            | OpCode::CreateSession
            | OpCode::DestroySession
            | OpCode::DestroyClientid,
        ) if count != 1 => return Err(NOT_ONLY_OP),
        // Refused and SEQUENCE were answered above.
        Op::Refused { .. }
        | Op::Sequence(_)
        | Op::Misplaced(_)
        | Op::BackchannelCtl(_)
        | Op::ReclaimComplete(_)
        | Op::File(_) => return Err(OP_NOT_IN_SESSION),
    }
    Ok(Decoded::Answered {
        status: OK.0,
        done: 1,
    })
}

// BIND_CONN_TO_SESSION, alone in its COMPOUND (RFC 8881 §18.34).
fn bind_connection(
    id: SessionId,
    direction: u32,
    out: &mut Output,
    sessions: &session::Sessions,
    call: &mut Call<'_>,
) -> Result<()> {
    let session = sessions.find(id)?;
    // RFC 8881 §18.35.3: a connection of another principal does not bind
    // where BIND_CONN_TO_SESSION is enforced. The session is reported as
    // unknown, so it is not told apart from one that is.
    if !sessions.machine_permits(
        session.client,
        session::BIND_CONN_TO_SESSION,
        call.principal.as_deref(),
    )? {
        return Err(BAD_SESSION);
    }
    let granted = call.bindings.bind(&session, direction)?;
    out.0.extend_from_slice(&id);
    out.words(&[granted, OK.0]);
    Ok(())
}

// A COMPOUND that opens with SEQUENCE: admit it, then replay it or leave its
// operations to run.
fn sequenced(
    seq: &Sequence,
    ops: &Ops<'_, '_>,
    count: u32,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
    identity: &[u8],
) -> Result<Decoded> {
    let mut seq = seq.clone();
    seq.caller = Caller::new(call.principal.clone(), call.sys);
    let (session, mut pin) = export.sessions.admit(seq.id, &export.volume)?;
    seq.reclaim_needed = export.volume.reclaim_needed(session.client)?;
    seq.revoked = export.volume.some_state_revoked(session.client)?;
    //= rfc8881.txt#section-2.10.6.4
    //# A replier MAY return NFS4ERR_REQ_TOO_BIG
    //# as the status for the first operation (SEQUENCE or CB_SEQUENCE) in
    //# the request (which means that no operations in the request executed
    //# and that the state of the slot in the reply cache is unchanged), or
    //# it MAY opt to return it on a subsequent operation in the same
    //# COMPOUND or CB_COMPOUND request (which means that at least one
    //# operation did execute and that the state of the slot in the reply
    //# cache does change).
    let action = session.begin(&seq, identity, count, call.len, call.trailer, out)?;
    // SP4_NONE allows implicit association, including a retransmission.
    call.bindings.attach(&session);
    pin.accept();
    // RFC 8881 §8.3: a SEQUENCE on a lapsed lease renews it, and a courtesy
    // client returns to service with the state it held.
    if export.volume.courtesy_resume(session.client)? {
        export.sessions.rearm(std::time::Instant::now())?;
    }
    call.pin = Some(pin);
    Ok(match action {
        Action::Cached { status, count } => Decoded::Answered {
            status,
            done: count,
        },
        Action::Uncached => {
            let (op, status) = ops.get(1).map_or((OpCode::Illegal, BAD_XDR), |op| {
                (op.code(), decode::opcode_status(op.code()))
            });
            out.words(&[op.wire(), status.0]);
            if op == OpCode::Setattr {
                out.word(0);
            }
            Decoded::Answered {
                status: status.0,
                done: 2,
            }
        }
        // `session` ends here: the reservation holds the only reference this
        // request adds, which DESTROY_SESSION counts.
        Action::Execute(reservation) => Decoded::Admitted {
            reservation,
            reply_start: out.0.len(),
            runs_on: (1..count)
                .filter_map(|i| ops.get(i))
                .map(Op::runs_on)
                .max()
                .unwrap_or(RunsOn::Either),
        },
    })
}

#[cfg(test)]
mod tests;

//! COMPOUND stops at the first failed operation. An accepted slot is completed
//! before writing the reply, even if the peer has already disconnected.
mod budget;
mod decode;
mod op;
mod parked;
#[cfg(test)]
pub(crate) mod seam;
use crate::status::{BAD_SESSION, NO_FH, NOT_ONLY_OP, OP_NOT_IN_SESSION, SERVERFAULT, WRONGSEC};
use crate::{
    session::{self, Action, Bindings, Caller, MAX_OPS, Sequence, Session},
    volume::Files,
    xdr::{BAD_XDR, Input, Output, Result, Status},
};
pub(crate) use budget::{Budget, error_size};
#[cfg(test)]
pub(crate) use decode::rest as decode_operation;
use decode::{Ops, Slot};
use glidenfs_kernels::admission::Principal;
pub(crate) use op::Op;
pub(crate) use parked::Parked;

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
    /// The transport lets the operations after SEQUENCE run on another
    /// thread. Off for a request whose reply the RPC layer still has to seal
    /// (RPCSEC_GSS) and wherever there is no such thread.
    pub(crate) defer: bool,
    /// The COMPOUND SEQUENCE admitted, left for the caller to run, when
    /// `defer` allowed it.
    pub(crate) parked: Option<Parked>,
    /// Bytes of the RPC record after the COMPOUND's operation count.
    ops_tail: usize,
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
            parked: None,
            ops_tail: 0,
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
    let status_pos = out.0.len();
    out.word(0);
    out.opaque(tag)?;
    let count_pos = out.0.len();
    out.word(0);
    if minor != 1 {
        return out.patch(status_pos, 10021);
    }
    if tag.len() > 1024 {
        return Err(BAD_XDR);
    }
    let identity = x.0;
    let count = x.word()?;
    // RFC 8881 §§16.2.3–4. Reject the tag before SEQUENCE admission.
    if std::str::from_utf8(tag).is_err() {
        return out.patch(status_pos, 22);
    }
    if count == 0 {
        return x.end();
    }
    call.ops_tail = x.0.len();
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
    let Decoded::Answered { status, done } = decoded else {
        let Decoded::Malformed(e) = decoded else {
            return Err(SERVERFAULT);
        };
        // No operation ran: the results array stays empty.
        return out.patch(status_pos, e.0);
    };
    //= rfc8881.txt#section-16.2.3
    //# If the
    //# results array length is non-zero, this status must be equivalent to
    //# the status of the last operation that was executed within the
    //# COMPOUND procedure.
    out.patch(status_pos, status)?;
    out.patch(count_pos, done)?;
    if let Some(parked) = call.parked.as_mut() {
        parked.status_pos = status_pos;
        parked.count_pos = count_pos;
    }
    Ok(())
}

enum Decoded {
    /// The header or the first opcode word does not decode: no operation can
    /// be named, none ran.
    Malformed(Status),
    Answered {
        status: u32,
        done: u32,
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
    let (status, done) = answer(&ops, count, out, export, call, identity)?;
    Ok(Decoded::Answered { status, done })
}

// The reply to a decoded COMPOUND: its status and result count. A failure of
// the first operation is that operation's result.
fn answer(
    ops: &Ops<'_, '_>,
    count: u32,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
    identity: &[u8],
) -> Result<(u32, u32)> {
    let op = ops.get(0).ok_or(SERVERFAULT)?;
    out.words(&[op.code(), 0]);
    let start = out.0.len();
    let (status, done) = match first(op, ops, count, out, export, call, identity) {
        Ok(values) => values,
        Err(e) => {
            out.0.truncate(start);
            out.patch(start - 4, e.0)?;
            (e.0, 1)
        }
    };
    #[cfg(debug_assertions)]
    if status != 0 {
        crate::report::report(format_args!(
            "first={} completed={done}/{count} status={status}",
            op.code()
        ));
    }
    Ok((status, done))
}

// The first operation of a decoded COMPOUND: SEQUENCE, or a lone session
// operation.
fn first(
    op: &Op<'_>,
    ops: &Ops<'_, '_>,
    count: u32,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
    identity: &[u8],
) -> Result<(u32, u32)> {
    match op {
        Op::Refused { status, .. } => return Err(*status),
        Op::Sequence(seq) => return sequenced(seq, ops, count, out, export, call, identity),
        _ => {}
    }
    let sessions = &export.sessions;
    sessions.expire(&export.volume, std::time::Instant::now())?;
    match op {
        Op::BindConn { id, direction } => {
            let session = sessions.find(*id)?;
            // RFC 8881 §18.35.3: a connection of another principal does not
            // bind where BIND_CONN_TO_SESSION is enforced. The session is
            // reported as unknown, so it is not told apart from one that is.
            if !sessions.machine_permits(
                session.client,
                session::BIND_CONN_TO_SESSION,
                call.principal.as_deref(),
            )? {
                return Err(BAD_SESSION);
            }
            let granted = call.bindings.bind(&session, *direction)?;
            out.0.extend_from_slice(id);
            out.words(&[granted, 0]);
        }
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
        _ if count != 1 && matches!(op.code(), 41..=44 | 57) => return Err(NOT_ONLY_OP),
        _ => return Err(OP_NOT_IN_SESSION),
    }
    Ok((0, 1))
}

// A COMPOUND that opens with SEQUENCE: admit it, then replay or execute.
fn sequenced(
    seq: &Sequence,
    ops: &Ops<'_, '_>,
    count: u32,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
    identity: &[u8],
) -> Result<(u32, u32)> {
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
    let start = out.0.len();
    match after_sequence(action, ops, count, out, export, call, &session)? {
        Outcome::Done(status, done) => Ok((status, done)),
        // The slot is Running. The caller runs the rest, wherever it chooses;
        // the reply header is patched when it does.
        Outcome::Parked(slot) => {
            let admitted = parked::Admitted {
                slot,
                pin: call.pin.take(),
                identity_tail: identity.len(),
                ops_tail: call.ops_tail,
                reply_start: start,
                count,
                wrongsec: call.wrongsec,
                session,
                seq,
            };
            call.parked = Some(Parked::new(admitted));
            Ok((0, 0))
        }
    }
}

/// What SEQUENCE left of a COMPOUND.
enum Outcome {
    Done(u32, u32),
    Parked(crate::session::Detached),
}

// Replay the cached reply, or run the operations after SEQUENCE, unless the
// transport takes them elsewhere.
fn after_sequence(
    action: Action<'_>,
    ops: &Ops<'_, '_>,
    count: u32,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
    session: &Session,
) -> Result<Outcome> {
    match action {
        Action::Cached { status, count } => Ok(Outcome::Done(status, count)),
        Action::Uncached => {
            let (op, status) = ops.get(1).map_or((decode::ILLEGAL, BAD_XDR.0), |op| {
                (op.code(), decode::opcode_status(op.code()))
            });
            out.words(&[op, status]);
            if op == 34 {
                out.word(0);
            }
            Ok(Outcome::Done(status, 2))
        }
        Action::Execute(reservation) => {
            if call.defer && !(1..count).any(|i| parked::is_connection_op(ops.code(i))) {
                return Ok(Outcome::Parked(reservation.detach()));
            }
            let start = out.0.len();
            let conn = Connection {
                bindings: Some(&mut *call.bindings),
                principal: call.principal.clone(),
                wrongsec: call.wrongsec,
            };
            let (status, done) = execute(ops, out, session, count, &reservation, export, conn)?;
            reservation.finish(status, done, out.0.get(start..).ok_or(BAD_XDR)?)?;
            Ok(Outcome::Done(status, done))
        }
    }
}

// The operations of one COMPOUND after SEQUENCE, in order.
struct Execution<'a> {
    export: &'a crate::server::Export,
    session: &'a Session,
    files: Files<'a>,
    conn: Connection<'a>,
}

/// What the operations after SEQUENCE may read of the connection they came on.
/// A COMPOUND that runs away from its reader has neither bindings nor a
/// principal: no operation that needs them parks (`parked::is_connection_op`).
pub(crate) struct Connection<'a> {
    pub(crate) bindings: Option<&'a mut Bindings>,
    pub(crate) principal: Option<std::sync::Arc<Principal>>,
    pub(crate) wrongsec: bool,
}

impl Execution<'_> {
    // One operation, after SEQUENCE.
    fn run(&mut self, op: &Op<'_>, out: &mut Output, budget: Budget, following: u32) -> Result<()> {
        let export = self.export;
        export
            .volume
            .errors
            .during(op.code(), || self.dispatch(op, out, budget, following))
    }

    fn dispatch(
        &mut self,
        op: &Op<'_>,
        out: &mut Output,
        budget: Budget,
        following: u32,
    ) -> Result<()> {
        let (export, session) = (self.export, self.session);
        let files = &mut self.files;
        let principal = &self.conn.principal;
        match op {
            Op::Refused { status, .. } => Err(*status),
            Op::Open(request) => files.open_request(request, out, budget),
            Op::BackchannelCtl(offer) => session.backchannel_ctl(offer, budget, &export.sessions),
            Op::ExchangeId(args) => principal.clone().ok_or(SERVERFAULT).and_then(|who| {
                export
                    .sessions
                    .exchange_for(args, out, budget, &who, Some(&export.volume))
            }),
            Op::CreateSession(args) => {
                let who = principal.clone().ok_or(SERVERFAULT)?;
                let bindings = self.conn.bindings.as_deref_mut().ok_or(SERVERFAULT)?;
                export
                    .sessions
                    .create_for(args, out, &export.volume, budget, bindings, &who)
            }
            Op::DestroySession(id) => {
                let bindings = self.conn.bindings.as_deref_mut().ok_or(SERVERFAULT)?;
                export.sessions.destroy_session(
                    *id,
                    Some(session),
                    following == 0,
                    budget,
                    bindings,
                    principal.as_deref(),
                )
            }
            Op::DestroyClientid(id) => principal.clone().ok_or(SERVERFAULT).and_then(|who| {
                export
                    .sessions
                    .destroy_client_for(*id, &export.volume, budget, &who)
            }),
            Op::ReclaimComplete(one_fs) => {
                if *one_fs && !files.has_handle() {
                    return Err(NO_FH);
                }
                budget.check(0)?;
                // No migrating filesystems: a per-filesystem completion
                // changes nothing (§18.51.3).
                if *one_fs {
                    Ok(())
                } else {
                    export.volume.complete(session.client)
                }
            }
            _ => files.execute(op, out, budget),
        }
    }
}

// RFC 8881 §2.6.3.1.1.5: a put-filehandle operation made under a service the
// export refuses fails WRONGSEC, except when SECINFO or SECINFO_NO_NAME follows
// so the client can learn the accepted ones.
fn refuse_wrongsec(wrongsec: bool, op: u32, next: u32, result: Result<()>) -> Result<()> {
    if wrongsec && matches!(op, 22 | 23 | 24 | 31) && result.is_ok() && !matches!(next, 33 | 52) {
        Err(WRONGSEC)
    } else {
        result
    }
}

// Write a failed operation's status into its header; the status, if any.
fn record_error(
    op: u32,
    offset: usize,
    result: Result<()>,
    out: &mut Output,
) -> Result<Option<u32>> {
    //= rfc8881.txt#section-18.3.2
    //# union COMMIT4res switch (nfsstat4 status) {
    //# case NFS4_OK:
    //#     COMMIT4resok resok4;
    //# default:
    //#     void;
    //# };
    let error = if let Err(e) = result {
        #[cfg(debug_assertions)]
        crate::report::report(format_args!("operation={op} status={}", e.0));
        if op == 34 && out.0.len() == offset + 8 {
            out.word(0);
        }
        out.patch(offset + 4, e.0)?;
        Some(e.0)
    } else {
        None
    };
    Ok(error)
}

fn execute(
    ops: &Ops<'_, '_>,
    out: &mut Output,
    session: &Session,
    count: u32,
    reservation: &crate::session::Reservation<'_>,
    export: &crate::server::Export,
    conn: Connection<'_>,
) -> Result<(u32, u32)> {
    let wrongsec = conn.wrongsec;
    let limit = reservation.limit;
    let mut files = export.volume.compound(session.client);
    files.services = export.sessions.services();
    let mut run = Execution {
        export,
        session,
        files,
        conn,
    };
    //= rfc8881.txt#section-16.2.3
    //# If an operation is executed by the server
    //# and the status of that operation is NFS4_OK, then the next operation
    //# in the COMPOUND procedure is executed.
    for index in 1..count {
        #[cfg(test)]
        seam::before(index);
        let op = ops.get(index).ok_or(SERVERFAULT)?;
        let code = op.code();
        let offset = out.0.len();
        out.words(&[code, 0]);
        let following = count - index - 1;
        // Skip the TCP record marker in the negotiated response size.
        let budget = Budget::new(
            (limit + 4).saturating_sub(out.0.len()),
            following,
            reservation.too_big.0,
        )
        .before(ops.code(index + 1), ops.code(index + 2));
        // Earlier operations in this COMPOUND may have blocked past another
        // client's deadline. Recheck before granting a lock or share.
        let result = if matches!(code, 12 | 13 | 18) {
            export
                .sessions
                .expire(&export.volume, std::time::Instant::now())
        } else {
            Ok(())
        };
        let result = result.and_then(|()| run.run(op, out, budget, following));
        let result = refuse_wrongsec(wrongsec, code, ops.code(index + 1), result);
        // Read-only responses can be sized after encoding. A failure may
        // itself carry data (LOCK_DENIED or a partially applied SETATTR).
        let result = match result {
            Ok(()) => budget.check(out.0.len() - offset - 8),
            Err(_) if out.0.len() > limit + 4 => {
                out.0.truncate(offset + 8);
                Err(Status(reservation.too_big.0))
            }
            Err(e) => Err(e),
        };
        let error = record_error(code, offset, result, out)?;
        // The header is already present, and index < count <= u32::MAX.
        if let Some(stop) =
            glidenfs_kernels::reply::finish_operation(&mut out.0, offset + 8, code, index, error)
        {
            //= rfc8881.txt#section-16.2.3
            //# The server continues this
            //# process until there are no more operations to be executed or until
            //# one of the operations has a status value other than NFS4_OK.
            return Ok(stop);
        }
    }
    Ok((0, count))
}

#[cfg(test)]
mod tests;

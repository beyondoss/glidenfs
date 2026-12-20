//! COMPOUND stops at the first failed operation. An accepted slot is completed
//! before writing the reply, even if the peer has already disconnected.
mod budget;
mod decode;
use crate::status::{
    INVAL, NO_FH, NOT_ONLY_OP, NOTSUPP, OP_ILLEGAL, OP_NOT_IN_SESSION, SEQUENCE_POS, SERVERFAULT,
    WRONGSEC,
};
use crate::{
    session::{Action, Bindings, Sequence, Session},
    volume::Files,
    xdr::{BAD_XDR, Input, Output, Result, Status},
};
pub(crate) use budget::{Budget, error_size};
use glidenfs_kernels::admission::Principal;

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
    pin: Option<crate::session::Pin>,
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
        self.bindings.principal = who;
    }
    pub(crate) fn unauthenticated(len: usize, bindings: &'a mut Bindings) -> Self {
        Self {
            len,
            trailer: 0,
            source: None,
            authenticated: false,
            wrongsec: false,
            bindings,
            pin: None,
        }
    }
}

// Prohibited v4.0 operations and unknown opcodes have mandatory errors,
// including as the second operation of an uncached retry (§2.10.6.1.3).
fn opcode(x: &mut Input<'_>) -> (u32, Result<()>) {
    match x.word() {
        Ok(op @ (20 | 30 | 35 | 36 | 39)) => (op, Err(NOTSUPP)),
        Ok(op @ 3..=58) => (op, Ok(())),
        Ok(_) => (10044, Err(OP_ILLEGAL)),
        Err(e) => (10044, Err(e)),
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
    // RFC 8881 §16.2.3, the second pass: an XDR decode error is
    // NFS4ERR_BADXDR for the whole request.
    if let Err(e) = decode::request(Input(x.0), count) {
        // No operation ran: the results array stays empty.
        return out.patch(status_pos, e.0);
    }
    let (op, valid) = opcode(x);
    out.words(&[op, 0]);
    let start = out.0.len();
    let (status, done) = match valid.and_then(|()| first(op, count, x, out, export, call, identity))
    {
        Ok(values) => values,
        Err(e) => {
            out.0.truncate(start);
            out.patch(start - 4, e.0)?;
            (e.0, 1)
        }
    };
    #[cfg(debug_assertions)]
    if status != 0 {
        crate::server::report(format_args!(
            "first={op} completed={done}/{count} status={status}"
        ));
    }
    //= rfc8881.txt#section-16.2.3
    //# If the
    //# results array length is non-zero, this status must be equivalent to
    //# the status of the last operation that was executed within the
    //# COMPOUND procedure.
    out.patch(status_pos, status)?;
    out.patch(count_pos, done)
}

// The first operation of a decoded COMPOUND: SEQUENCE, or a lone session
// operation.
fn first(
    op: u32,
    count: u32,
    x: &mut Input<'_>,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
    identity: &[u8],
) -> Result<(u32, u32)> {
    if op == 53 {
        return sequenced(count, x, out, export, call, identity);
    }
    let sessions = &export.sessions;
    sessions.expire(&export.volume, std::time::Instant::now())?;
    if count != 1 && matches!(op, 41..=44 | 57) {
        return Err(NOT_ONLY_OP);
    }
    match op {
        41 => {
            let id = x.fixed()?;
            let direction = x.word()?;
            let _rdma_offer = x.boolean()?;
            let session = sessions.find(id)?;
            let granted = call.bindings.bind(&session, direction)?;
            out.0.extend_from_slice(&id);
            out.words(&[granted, 0]);
        }
        42 => sessions.exchange_for(
            x,
            out,
            Budget::UNLIMITED,
            call.bindings.principal.as_deref().ok_or(SERVERFAULT)?,
            Some(&export.volume),
        )?,
        43 => {
            let who = call.bindings.principal.clone().ok_or(SERVERFAULT)?;
            sessions.create_for(
                x,
                out,
                &export.volume,
                Budget::UNLIMITED,
                call.bindings,
                &who,
            )?
        }
        44 => sessions.destroy_session(x, None, true, Budget::UNLIMITED, call.bindings)?,
        57 => {
            let who = call.bindings.principal.as_deref().ok_or(SERVERFAULT)?;
            sessions.destroy_client_for(x, &export.volume, Budget::UNLIMITED, who)?
        }
        _ => return Err(OP_NOT_IN_SESSION),
    }
    Ok((0, 1))
}

// A COMPOUND that opens with SEQUENCE: admit it, then replay or execute.
fn sequenced(
    count: u32,
    x: &mut Input<'_>,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
    identity: &[u8],
) -> Result<(u32, u32)> {
    let mut seq = Sequence::read(x)?;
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
    match action {
        Action::Cached { status, count } => Ok((status, count)),
        Action::Uncached => {
            let (op, valid) = opcode(x);
            let status = valid.err().map_or(10068, |e| e.0);
            out.words(&[op, status]);
            if op == 34 {
                out.word(0);
            }
            Ok((status, 2))
        }
        Action::Execute(reservation) => {
            let start = out.0.len();
            let (status, done) = execute(x, out, &session, count, &reservation, export, call)?;
            reservation.finish(status, done, out.0.get(start..).ok_or(BAD_XDR)?)?;
            Ok((status, done))
        }
    }
}

// The operations of one COMPOUND after SEQUENCE, in order.
struct Execution<'a> {
    export: &'a crate::server::Export,
    session: &'a Session,
    files: Files<'a>,
    bindings: &'a mut Bindings,
}

impl Execution<'_> {
    // One operation, after SEQUENCE.
    fn run(
        &mut self,
        op: u32,
        x: &mut Input<'_>,
        out: &mut Output,
        budget: Budget,
        following: u32,
    ) -> Result<()> {
        let (export, session) = (self.export, self.session);
        let (files, bindings) = (&mut self.files, &mut *self.bindings);
        match op {
            18 => files.open(x, out, budget),
            40 => session.backchannel_ctl(x, budget, &export.sessions),
            41 => Err(NOT_ONLY_OP),
            42 => bindings
                .principal
                .clone()
                .ok_or(SERVERFAULT)
                .and_then(|who| {
                    export
                        .sessions
                        .exchange_for(x, out, budget, &who, Some(&export.volume))
                }),
            43 => bindings
                .principal
                .clone()
                .ok_or(SERVERFAULT)
                .and_then(|who| {
                    export
                        .sessions
                        .create_for(x, out, &export.volume, budget, bindings, &who)
                }),
            44 => {
                export
                    .sessions
                    .destroy_session(x, Some(session), following == 0, budget, bindings)
            }
            57 => bindings
                .principal
                .clone()
                .ok_or(SERVERFAULT)
                .and_then(|who| {
                    export
                        .sessions
                        .destroy_client_for(x, &export.volume, budget, &who)
                }),
            53 => Err(SEQUENCE_POS),
            58 => x.boolean().and_then(|one| {
                if one && !files.has_handle() {
                    Err(NO_FH)
                } else {
                    budget.check(x, 0)?;
                    // No migrating filesystems: a per-filesystem completion
                    // changes nothing (§18.51.3).
                    if one {
                        Ok(())
                    } else {
                        export.volume.complete(session.client)
                    }
                }
            }),
            // EXCHANGE_ID currently accepts only SP4_NONE (§18.47.3).
            54 => {
                x.opaque(usize::MAX)?;
                x.opaque(usize::MAX)?;
                Err(INVAL)
            }
            _ => files.operation(op, x, out, budget),
        }
    }
}

// RFC 8881 §2.6.3.1.1.5: a put-filehandle operation made under a service the
// export refuses fails WRONGSEC, except when SECINFO or SECINFO_NO_NAME follows
// so the client can learn the accepted ones.
fn refuse_wrongsec(wrongsec: bool, op: u32, x: &Input<'_>, result: Result<()>) -> Result<()> {
    if wrongsec
        && matches!(op, 22 | 23 | 24 | 31)
        && result.is_ok()
        && !matches!(Input(x.0).word(), Ok(33 | 52))
    {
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
        crate::server::report(format_args!("operation={op} status={}", e.0));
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
    x: &mut Input<'_>,
    out: &mut Output,
    session: &Session,
    count: u32,
    reservation: &crate::session::Reservation<'_>,
    export: &crate::server::Export,
    call: &mut Call<'_>,
) -> Result<(u32, u32)> {
    let wrongsec = call.wrongsec;
    let limit = reservation.limit;
    let mut files = export.volume.compound(session.client);
    files.services = export.sessions.services();
    let mut run = Execution {
        export,
        session,
        files,
        bindings: &mut *call.bindings,
    };
    //= rfc8881.txt#section-16.2.3
    //# If an operation is executed by the server
    //# and the status of that operation is NFS4_OK, then the next operation
    //# in the COMPOUND procedure is executed.
    for index in 1..count {
        let (op, valid) = opcode(x);
        let offset = out.0.len();
        out.words(&[op, 0]);
        let following = count - index - 1;
        // Skip the TCP record marker in the negotiated response size.
        let budget = Budget::new(
            (limit + 4).saturating_sub(out.0.len()),
            following,
            reservation.too_big.0,
        );
        // Earlier operations in this COMPOUND may have blocked past another
        // client's deadline. Recheck before granting a lock or share.
        let result = if matches!(op, 12 | 13 | 18) {
            export
                .sessions
                .expire(&export.volume, std::time::Instant::now())
        } else {
            valid
        };
        let result = result.and_then(|()| run.run(op, x, out, budget, following));
        let result = refuse_wrongsec(wrongsec, op, x, result);
        // Read-only responses can be sized after encoding. A failure may
        // itself carry data (LOCK_DENIED or a partially applied SETATTR).
        let result = match result {
            Ok(()) => budget.check(x, out.0.len() - offset - 8),
            Err(_) if out.0.len() > limit + 4 => {
                out.0.truncate(offset + 8);
                Err(Status(reservation.too_big.0))
            }
            Err(e) => Err(e),
        };
        let error = record_error(op, offset, result, out)?;
        // The header is already present, and index < count <= u32::MAX.
        if let Some(stop) =
            glidenfs_kernels::reply::finish_operation(&mut out.0, offset + 8, op, index, error)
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

//! An admitted COMPOUND and the one way its operations run.
//!
//! SEQUENCE runs on the connection's reader and leaves the slot Running, so a
//! retry answers DELAY and no second execution can start (RFC 8881
//! §2.10.6.2, `session_replay::decide`). What is left is an [`Admitted`]
//! value that owns everything it needs: the reader runs it at once, or moves
//! it to a worker with its record.
use super::{Budget, Op, RunsOn, decode, decode::Ops, decode::Slot};
use crate::status::{NO_FH, OK, SERVERFAULT, WRONGSEC};
use crate::{
    session::{Bindings, MAX_OPS, Reservation, Session},
    volume::Files,
    xdr::{BAD_XDR, Input, Output, Result},
};
use glidenfs_kernels::admission::Principal;
use glidenfs_kernels::opcode::OpCode;

/// Where the COMPOUND header's status and result count go in the reply.
#[derive(Clone, Copy)]
pub(super) struct Header {
    pub(super) status_at: usize,
    pub(super) count_at: usize,
}

impl Header {
    pub(super) fn patch(self, out: &mut Output, status: u32, done: u32) -> Result<()> {
        //= rfc8881.txt#section-16.2.3
        //# If the
        //# results array length is non-zero, this status must be equivalent to
        //# the status of the last operation that was executed within the
        //# COMPOUND procedure.
        out.patch(self.status_at, status)?;
        out.patch(self.count_at, done)
    }
}

/// A COMPOUND SEQUENCE admitted. Dropped unrun, its reservation records that
/// the sequence ID was spent.
pub(crate) struct Admitted {
    pub(super) reservation: Box<Reservation>,
    pub(super) header: Header,
    /// Bytes from the first operation to the end of the RPC record.
    pub(super) ops_tail: usize,
    /// Where the reply suffix the slot caches starts.
    pub(super) reply_start: usize,
    pub(super) count: u32,
    pub(super) wrongsec: bool,
    pub(super) runs_on: RunsOn,
}

impl Admitted {
    /// Which thread may run it (rule: [`Op::runs_on`]).
    pub(crate) fn runs_on(&self) -> RunsOn {
        self.runs_on
    }

    /// Execute the operations after SEQUENCE, record the reply in the slot and
    /// complete the COMPOUND header. `record` is any slice that ends where the
    /// RPC record ends.
    pub(crate) fn run(
        self,
        record: &[u8],
        out: &mut Output,
        export: &crate::server::Export,
        conn: Option<Connection<'_>>,
    ) -> Result<()> {
        #[cfg(test)]
        let _during = {
            let (id, slot, serial) = self.reservation.key();
            super::seam::before_operations(&id, slot, serial)
        };
        let start = record.len().checked_sub(self.ops_tail).ok_or(SERVERFAULT)?;
        let ops = record.get(start..).ok_or(SERVERFAULT)?;
        match decode::tier(self.count) {
            1 => self.decoded::<1>(ops, out, export, conn),
            4 => self.decoded::<4>(ops, out, export, conn),
            8 => self.decoded::<8>(ops, out, export, conn),
            _ => self.decoded::<{ MAX_OPS as usize }>(ops, out, export, conn),
        }
    }

    // Decode the operations (the reader already proved they decode) into the
    // stack of whichever thread runs them.
    fn decoded<const N: usize>(
        self,
        ops: &[u8],
        out: &mut Output,
        export: &crate::server::Export,
        conn: Option<Connection<'_>>,
    ) -> Result<()> {
        let mut slots: [Slot<'_>; N] = [const { None }; N];
        let mut decoded = Ops::new(&mut slots);
        decode::request(&mut decoded, &mut Input(ops), self.count)?;
        let (status, done) = execute(&decoded, out, &self, export, conn)?;
        let suffix = out.0.get(self.reply_start..).ok_or(BAD_XDR)?;
        self.reservation.finish(status, done, suffix)?;
        self.header.patch(out, status, done)
    }
}

// The operations of one COMPOUND after SEQUENCE, in order.
struct Execution<'a> {
    export: &'a crate::server::Export,
    session: &'a Session,
    files: Files<'a>,
    conn: Option<Connection<'a>>,
}

/// What the operations after SEQUENCE may use of the connection they came on.
/// A COMPOUND that runs away from its reader has none: no operation that needs
/// it leaves the reader (`Op::needs_connection`).
pub(crate) struct Connection<'a> {
    pub(crate) bindings: &'a mut Bindings,
    pub(crate) principal: Option<std::sync::Arc<Principal>>,
}

impl Execution<'_> {
    // One operation, after SEQUENCE.
    fn run(&mut self, op: &Op<'_>, out: &mut Output, budget: Budget, following: u32) -> Result<()> {
        let export = self.export;
        export.volume.errors.during(op.code().wire(), || {
            self.dispatch(op, out, budget, following)
        })
    }

    // Runs every operation after SEQUENCE; `Files::execute` takes the
    // filehandle's. Neither match has a catch-all.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn dispatch(
        &mut self,
        op: &Op<'_>,
        out: &mut Output,
        budget: Budget,
        following: u32,
    ) -> Result<()> {
        let (export, session) = (self.export, self.session);
        let files = &mut self.files;
        let principal = &self.conn.as_ref().and_then(|c| c.principal.clone());
        match op {
            Op::Refused { status, .. } => Err(*status),
            Op::BackchannelCtl(offer) => session.backchannel_ctl(offer, budget, &export.sessions),
            Op::ExchangeId(args) => principal.clone().ok_or(SERVERFAULT).and_then(|who| {
                export
                    .sessions
                    .exchange_for(args, out, budget, &who, Some(&export.volume))
            }),
            Op::CreateSession(args) => {
                let who = principal.clone().ok_or(SERVERFAULT)?;
                let bindings = &mut *self.conn.as_mut().ok_or(SERVERFAULT)?.bindings;
                export
                    .sessions
                    .create_for(args, out, &export.volume, budget, bindings, &who)
            }
            Op::DestroySession(id) => {
                let bindings = &mut *self.conn.as_mut().ok_or(SERVERFAULT)?.bindings;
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
            Op::File(op) => files.execute(op, out, budget),
            // Decoding answers these as refusals anywhere after the first
            // operation, and only the first is SEQUENCE.
            Op::Misplaced(_) | Op::Sequence(_) | Op::BindConn { .. } => Err(SERVERFAULT),
        }
    }
}

// RFC 8881 §2.6.3.1.1.5: a put-filehandle operation made under a service the
// export refuses fails WRONGSEC, except when SECINFO or SECINFO_NO_NAME follows
// so the client can learn the accepted ones.
fn refuse_wrongsec(
    wrongsec: bool,
    op: OpCode,
    next: Option<OpCode>,
    result: Result<()>,
) -> Result<()> {
    if wrongsec && op.puts_filehandle() && result.is_ok() && !next.is_some_and(OpCode::is_secinfo) {
        Err(WRONGSEC)
    } else {
        result
    }
}

// Write a failed operation's status into its header; the status, if any.
fn record_error(
    op: OpCode,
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
        crate::report::report(format_args!("operation={} status={}", op.wire(), e.0));
        if op == OpCode::Setattr && out.0.len() == offset + 8 {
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
    admitted: &Admitted,
    export: &crate::server::Export,
    conn: Option<Connection<'_>>,
) -> Result<(u32, u32)> {
    let Admitted {
        ref reservation,
        count,
        wrongsec,
        ..
    } = *admitted;
    let (limit, too_big) = reservation.reply_limit();
    let session = reservation.session();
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
        super::seam::before(index);
        let op = ops.get(index).ok_or(SERVERFAULT)?;
        let code = op.code();
        let offset = out.0.len();
        out.words(&[code.wire(), OK.0]);
        let following = count - index - 1;
        // Skip the TCP record marker in the negotiated response size.
        let budget = Budget::new(
            (limit + 4).saturating_sub(out.0.len()),
            following,
            too_big.0,
        )
        .before(ops.code(index + 1), ops.code(index + 2));
        // Earlier operations in this COMPOUND may have blocked past another
        // client's deadline. Recheck before granting a lock or share.
        let result = if code.grants_state() {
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
                Err(too_big)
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
    Ok((OK.0, count))
}

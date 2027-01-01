//! An admitted COMPOUND and the one way its operations run.
//!
//! SEQUENCE runs on the connection's reader and leaves the slot Running, so a
//! retry answers DELAY and no second execution can start (RFC 8881
//! §2.10.6.2, `session_replay::decide`). What is left is an [`Admitted`]
//! value that owns everything it needs: the reader runs it at once, or moves
//! it to a worker with its record.
use super::{Budget, Op, decode, decode::Ops, decode::Slot, placement::Needs};
use crate::status::{NO_FH, OK, SERVERFAULT};
use crate::{
    core::Running,
    metrics::{self, Kind},
    session::{self, Bindings, MAX_OPS},
    volume::{FileOp, Files},
    xdr::{BAD_XDR, Input, Output, Result, Status},
};
use glidenfs_kernels::{identity::Credentials, opcode::OpCode};
use glidenfs_state::Op as StateOp;
use glidenfs_wire::metrics::Label;

/// The most READ data a small buffer's reply takes, all its READs together,
/// leaving a page for the results around it.
const SMALL_DATA: usize = crate::limits::BUFFER - 4096;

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
        Ok(out.patch(self.count_at, done)?)
    }
}

/// A COMPOUND SEQUENCE admitted. Dropped unrun, its `Running` records that
/// the sequence ID was spent.
pub(crate) struct Admitted {
    pub(super) running: Box<Running>,
    /// Who it acts as, made once when it was admitted.
    pub(super) credentials: Credentials,
    pub(super) limit: usize,
    pub(super) too_big: Status,
    pub(super) header: Header,
    /// Bytes from the first operation to the end of the RPC record.
    pub(super) ops_tail: usize,
    /// Where the reply suffix the slot caches starts.
    pub(super) reply_start: usize,
    pub(super) count: u32,
    /// When it took its slot: what its latency is counted from.
    pub(super) began: Option<std::time::Instant>,
    pub(super) needs: Needs,
    /// The READ data this request may return, under its channel's limit.
    pub(super) read_bytes: usize,
}

impl Admitted {
    /// Whether its reply can outgrow a small buffer.
    pub(crate) fn wants_large_reply(&self) -> bool {
        self.read_bytes > SMALL_DATA
    }

    /// The most data one of its READs returns in `out`. A small buffer serving
    /// a request that wanted a large one: its READs share a small buffer's
    /// data, so what follows them still fits.
    fn most_read(&self, ops: &Ops<'_, '_>, out: &Output) -> usize {
        if !self.wants_large_reply() || out.0.capacity() > crate::limits::BUFFER {
            return usize::MAX;
        }
        let reads = (1..self.count)
            .filter(|&i| ops.get(i).is_some_and(|op| op.read_count() > 0))
            .count();
        SMALL_DATA.checked_div(reads).unwrap_or(SMALL_DATA) & !3
    }

    /// What running it may wait for ([`super::placement`] decides where).
    pub(crate) fn needs(&self) -> Needs {
        self.needs
    }

    /// Execute the operations after SEQUENCE, record the reply in the slot and
    /// complete the COMPOUND header. `record` is any slice that ends where the
    /// RPC record ends. Without `wait`, an operation that would block gives
    /// the request back, its slot still held, to be run again.
    pub(crate) fn run(
        self,
        record: &[u8],
        out: &mut Output,
        export: &crate::export::Export,
        conn: Option<Connection<'_>>,
        wait: bool,
    ) -> Result<Option<Self>> {
        let _during = self
            .running
            .sequence()
            .map(|s| crate::seam::before_operations(&s.session, s.slot, s.serial));
        crate::watch::tell(&crate::watch::Fact::Taken { record });
        let start = record.len().checked_sub(self.ops_tail).ok_or(SERVERFAULT)?;
        let ops = record.get(start..).ok_or(SERVERFAULT)?;
        match decode::tier(self.count) {
            1 => self.decoded::<1>(ops, out, export, conn, wait),
            4 => self.decoded::<4>(ops, out, export, conn, wait),
            8 => self.decoded::<8>(ops, out, export, conn, wait),
            _ => self.decoded::<{ MAX_OPS as usize }>(ops, out, export, conn, wait),
        }
    }

    // Decode the operations (the reader already proved they decode) into the
    // stack of whichever thread runs them.
    fn decoded<const N: usize>(
        self,
        ops: &[u8],
        out: &mut Output,
        export: &crate::export::Export,
        conn: Option<Connection<'_>>,
        wait: bool,
    ) -> Result<Option<Self>> {
        let mut slots: [Slot<'_>; N] = [const { None }; N];
        let mut decoded = Ops::new(&mut slots);
        decode::request(&mut decoded, &mut Input(ops), self.count)?;
        let Some((status, done)) = execute(&decoded, out, &self, export, conn, wait)? else {
            out.0.truncate(self.reply_start);
            return Ok(Some(self));
        };
        // Only now: one that would have waited runs again from the start.
        record(&decoded, (status, done), self.began, export);
        let suffix = out.0.get(self.reply_start..).ok_or(BAD_XDR)?;
        let cache = self.running.sequence().is_some_and(|s| s.cache);
        //= rfc8881.txt#section-2.10.6.4
        //# Even if NFS4ERR_REP_TOO_BIG_TO_CACHE (or any other error for that
        //# matter) is returned on an operation other than the first operation
        //# (SEQUENCE or CB_SEQUENCE), then the reply MUST be cached if sa_cachethis
        //# or csa_cachethis is TRUE.
        let reply = super::cached_reply(cache, self.count, status, done, suffix);
        // Before the send: a client may destroy the session or itself as soon
        // as it reads the reply.
        export.core.complete(*self.running, reply);
        self.header.patch(out, status, done)?;
        Ok(None)
    }
}

/// What one operation left of its COMPOUND.
enum Step {
    Next,
    /// It would have had to wait: the COMPOUND runs where it may.
    WouldWait,
    /// The COMPOUND ends here, with this status and number of results.
    Stop((u32, u32)),
}

// The operations of one COMPOUND after SEQUENCE, in order.
struct Execution<'a> {
    export: &'a crate::export::Export,
    running: &'a Running,
    files: Files<'a>,
    conn: Option<Connection<'a>>,
}

/// What the operations after SEQUENCE may use of the connection they came on.
/// A COMPOUND that runs away from its reader has none: no operation that needs
/// it leaves the reader (`OpCode::runs_on`).
pub(crate) struct Connection<'a> {
    pub(crate) bindings: &'a mut Bindings,
}

impl Execution<'_> {
    /// The operation at `index`, with its header and status in `out`.
    fn step(
        &mut self,
        ops: &Ops<'_, '_>,
        admitted: &Admitted,
        index: u32,
        out: &mut Output,
    ) -> Result<Step> {
        let Admitted {
            count,
            limit,
            too_big,
            ..
        } = *admitted;
        crate::seam::before(index);
        let op = ops.get(index).ok_or(SERVERFAULT)?;
        let code = op.code();
        let offset = out.0.len();
        out.words(&[code.wire(), OK.0]);
        let following = count.saturating_sub(index).saturating_sub(1);
        let budget = Budget::new(room(out, limit), following, too_big.0).before(
            ops.code(index.saturating_add(1)),
            ops.code(index.saturating_add(2)),
        );
        // Past the operation's number and status.
        let results = offset.saturating_add(8);
        // Earlier operations in this COMPOUND may have blocked past another
        // client's deadline. Recheck before granting a lock or share.
        if code.grants_state() {
            self.export.core.tick_if_due();
        }
        let result = self.run(op, out, budget, following);
        if self.files.would_have_waited() {
            return Ok(Step::WouldWait);
        }
        // Read-only responses can be sized after encoding. A failure may
        // itself carry data (LOCK_DENIED or a partially applied SETATTR).
        let result = match result {
            Ok(()) => budget.check(out.0.len().saturating_sub(results)),
            Err(_) if out.0.len() > limit.saturating_add(4) => {
                out.0.truncate(results);
                Err(too_big)
            }
            Err(e) => Err(e),
        };
        let error = record_error(code, offset, result, out)?;
        // The header is already present, and index < count <= u32::MAX.
        if let Some(stop) =
            glidenfs_kernels::reply::finish_operation(&mut out.0, results, code, index, error)
        {
            //= rfc8881.txt#section-16.2.3
            //# The server continues this
            //# process until there are no more operations to be executed or until
            //# one of the operations has a status value other than NFS4_OK.
            return Ok(Step::Stop(stop));
        }
        Ok(Step::Next)
    }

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
        let (export, running) = (self.export, self.running);
        let files = &mut self.files;
        match op {
            Op::Refused { status, .. } => Err(*status),
            Op::BackchannelCtl(offer) => session::backchannel_ctl(export, running, offer, budget),
            Op::ExchangeId(args) => session::exchange_id(export, running, args, out, budget),
            Op::CreateSession(args) => {
                let bindings = &mut *self.conn.as_mut().ok_or(SERVERFAULT)?.bindings;
                session::create_session(export, running, args, out, budget, bindings)
            }
            Op::DestroySession(id) => {
                let bindings = &mut *self.conn.as_mut().ok_or(SERVERFAULT)?.bindings;
                session::destroy_session(export, running, *id, following == 0, budget, bindings)
            }
            Op::DestroyClientid(id) => session::destroy_client(export, running, *id, budget),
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
                    export
                        .core
                        .run(running, StateOp::ReclaimComplete, None, &mut |_| {
                            glidenfs_state::Done::Err
                        })
                        .map(drop)
                }
            }
            Op::File(op) => files.execute(op, out, budget),
            // Decoding answers these as refusals anywhere after the first
            // operation, and only the first is SEQUENCE.
            Op::Misplaced(_) | Op::Sequence(_) | Op::BindConn { .. } => Err(SERVERFAULT),
        }
    }
}

// The bytes left for results: under the channel's limit (the TCP record mark
// is not part of it), and within the buffer, which no reply grows: a small one
// that could not be made large bounds the results too.
fn room(out: &Output, limit: usize) -> usize {
    let buffered = out.0.capacity().max(crate::limits::BUFFER);
    limit
        .saturating_add(4)
        .min(buffered)
        .saturating_sub(out.0.len())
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
        if op == OpCode::Setattr && out.0.len() == offset.saturating_add(8) {
            out.word(0);
        }
        out.patch(offset.saturating_add(4), e.0)?;
        Some(e.0)
    } else {
        None
    };
    Ok(error)
}

/// Count each operation that ran, and once for each kind among them how long
/// the request had been here: one clock reading, and none for the rest.
fn record(
    ops: &Ops<'_, '_>,
    (status, done): (u32, u32),
    began: Option<std::time::Instant>,
    export: &crate::export::Export,
) {
    let stats = &export.volume.account().stats;
    let mut timed = [None; 3];
    // A compound stops at its first error: it is the last one done.
    if status != OK.0
        && let Some(op) = done.checked_sub(1).and_then(|last| ops.get(last))
    {
        stats.error(op.code(), Status(status));
    }
    for op in (0..done).filter_map(|index| ops.get(index)) {
        stats.operations.add(metrics::Op(op.code()), 1);
        if let Some(kind) = kind(op)
            && let Some(slot) = timed.get_mut(kind.at())
        {
            *slot = Some(kind);
        }
    }
    let mut timed = timed.into_iter().flatten().peekable();
    if let Some(began) = began
        && timed.peek().is_some()
    {
        let took = began.elapsed();
        for latency in timed.filter_map(|kind| stats.latency.of(kind)) {
            latency.observe(took);
        }
    }
}

fn kind(op: &Op<'_>) -> Option<Kind> {
    match op.code() {
        OpCode::Read => Some(Kind::Read),
        OpCode::Write | OpCode::Append => Some(Kind::Write),
        OpCode::Create | OpCode::Remove | OpCode::Rename | OpCode::Link => Some(Kind::Namespace),
        OpCode::Open => match op {
            Op::File(FileOp::Open(open)) => open.creates().then_some(Kind::Namespace),
            _ => None,
        },
        _ => None,
    }
}

fn execute(
    ops: &Ops<'_, '_>,
    out: &mut Output,
    admitted: &Admitted,
    export: &crate::export::Export,
    conn: Option<Connection<'_>>,
    wait: bool,
) -> Result<Option<(u32, u32)>> {
    let Admitted {
        ref running,
        ref credentials,
        count,
        ..
    } = *admitted;
    let mut files =
        export
            .volume
            .compound(&export.core, running, credentials, export.owners.as_deref());
    files.must_not_wait = (!wait).then(Default::default);
    files.most_read = admitted.most_read(ops, out);
    let mut run = Execution {
        export,
        running,
        files,
        conn,
    };
    //= rfc8881.txt#section-16.2.3
    //# If an operation is executed by the server
    //# and the status of that operation is NFS4_OK, then the next operation
    //# in the COMPOUND procedure is executed.
    for index in 1..count {
        match run.step(ops, admitted, index, out)? {
            Step::Next => {}
            Step::WouldWait => return Ok(None),
            Step::Stop(stop) => return Ok(Some(stop)),
        }
    }
    Ok(Some((OK.0, count)))
}

//! COMPOUND stops at the first failed operation. An accepted slot is completed
//! before writing the reply, even if the peer has already disconnected.
mod budget;
mod decode;
mod op;
pub(crate) mod placement;
mod request;
#[cfg(test)]
pub(crate) mod seam;
use crate::status::{INVAL, MINOR_VERS_MISMATCH, NOT_ONLY_OP, OK, OP_NOT_IN_SESSION, SERVERFAULT};
use crate::{
    core::{Admission, Running},
    session::{self, Bindings, MAX_OPS, Sequence},
    xdr::{BAD_XDR, Input, Output, Result, Status},
};
pub(crate) use budget::{Budget, error_size};
#[cfg(test)]
pub(crate) use decode::rest as decode_operation;
use decode::{Ops, Slot};
use glidenfs_kernels::admission::Principal;
use glidenfs_kernels::identity::Credentials;
use glidenfs_kernels::opcode::OpCode;
use glidenfs_kernels::{session_replay::replayable, status as nfsstat};
use glidenfs_state::{Arrival, Channel, Flags};
pub(crate) use op::{FileOp, Op};
use placement::Needs;
use request::Header;
pub(crate) use request::{Admitted, Connection};

/// One RPC call as the COMPOUND path sees it.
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
            defer: false,
            deferred: None,
        }
    }
}

/// What precedes the operations of a COMPOUND.
struct Preamble<'a> {
    header: Header,
    /// The bytes from the operation count on: what a retry must repeat.
    identity: &'a [u8],
    count: u32,
}

/// Read the COMPOUND header and begin the reply. `None` when that reply is
/// already complete: a wrong minor version, a tag that is not UTF-8 or no
/// operation.
fn preamble<'a>(x: &mut Input<'a>, out: &mut Output) -> Result<Option<Preamble<'a>>> {
    // RFC 8881 §16.2.3: MINOR_VERS_MISMATCH takes precedence over all other
    // errors. Without a supported minor version the rest of the request has
    // no known encoding, so the 1024-byte tag limit (an implementation
    // choice) and the count word are only decode rules for minor version 1.
    let tag = x.opaque(usize::MAX)?;
    let minor = x.word()?;
    let status_at = out.0.len();
    out.word(0);
    out.opaque(tag)?;
    let count_at = out.0.len();
    let header = Header {
        status_at,
        count_at,
    };
    out.word(0);
    if minor != 1 {
        out.patch(status_at, MINOR_VERS_MISMATCH.0)?;
        return Ok(None);
    }
    if tag.len() > 1024 {
        return Err(BAD_XDR);
    }
    let identity = x.0;
    let count = x.word()?;
    // RFC 8881 §§16.2.3–4. Reject the tag before SEQUENCE admission.
    if std::str::from_utf8(tag).is_err() {
        out.patch(status_at, INVAL.0)?;
        return Ok(None);
    }
    if count == 0 {
        x.end()?;
        return Ok(None);
    }
    Ok(Some(Preamble {
        header,
        identity,
        count,
    }))
}

pub(crate) fn compound(
    x: &mut Input<'_>,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
) -> Result<()> {
    let Some(Preamble {
        header,
        identity,
        count,
    }) = preamble(x, out)?
    else {
        return Ok(());
    };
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
        Decoded::Malformed(e) => out.patch(header.status_at, e.0),
        Decoded::Answered { status, done } => header.patch(out, status, done),
        Decoded::Admitted {
            running,
            credentials,
            reply_start,
            limit,
            too_big,
            costs,
        } => {
            let admitted = Admitted {
                running,
                credentials,
                limit,
                too_big,
                header,
                ops_tail,
                reply_start,
                count,
                wrongsec: call.wrongsec,
                needs: costs.needs,
                read_bytes: costs.read_bytes,
            };
            if call.defer {
                call.deferred = Some(admitted);
                return Ok(());
            }
            let conn = Some(Connection {
                bindings: call.bindings,
            });
            admitted.run(identity, out, export, conn, true).map(drop)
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
        running: Box<Running>,
        credentials: Credentials,
        reply_start: usize,
        /// The largest reply the operations may build, and the status that
        /// says it would not fit (RFC 8881 §2.10.6.4).
        limit: usize,
        too_big: Status,
        costs: Costs,
    },
}

/// What running the operations after SEQUENCE may take.
struct Costs {
    /// What they may wait for.
    needs: Needs,
    /// The READ data they may return, under the channel's limit.
    read_bytes: usize,
}

impl Costs {
    fn of(ops: &Ops<'_, '_>, count: u32, limit: usize) -> Self {
        let rest = || (1..count).filter_map(|i| ops.get(i));
        Self {
            needs: rest().map(Needs::of).max().unwrap_or(Needs::Memory),
            read_bytes: rest()
                .fold(0_usize, |sum, op| sum.saturating_add(op.read_count()))
                .min(limit),
        }
    }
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
    match op {
        Op::BindConn { .. }
        | Op::ExchangeId(_)
        | Op::CreateSession(_)
        | Op::DestroySession(_)
        | Op::DestroyClientid(_) => bare(op, out, export, call)?,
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

// A session operation alone in its COMPOUND, without SEQUENCE.
#[deny(clippy::wildcard_enum_match_arm)]
fn bare(
    op: &Op<'_>,
    out: &mut Output,
    export: &crate::server::Export,
    call: &mut Call<'_>,
) -> Result<()> {
    let principal = call.principal.clone().ok_or(SERVERFAULT)?;
    let arrival = Arrival {
        conn: call.bindings.conn(),
        caller: session::caller(&principal, call.sys),
        // Only a slot compares requests.
        identity: export.core.identity(&[]),
        bytes: call.len,
        ops: 1,
        sequence: None,
    };
    let running = match export.core.admit(arrival, |_| None) {
        Admission::Run(running, _) => running,
        Admission::Refused(status) => return Err(status),
        Admission::Replay { .. } | Admission::Uncached(_) => return Err(SERVERFAULT),
    };
    let answered = match op {
        Op::BindConn { id, direction } => {
            session::bind_conn(export, &running, *id, *direction, out, call.bindings)
        }
        Op::ExchangeId(args) => {
            session::exchange_id(export, &running, args, out, Budget::UNLIMITED)
        }
        Op::CreateSession(args) => session::create_session(
            export,
            &running,
            args,
            out,
            Budget::UNLIMITED,
            call.bindings,
        ),
        Op::DestroySession(id) => session::destroy_session(
            export,
            &running,
            *id,
            true,
            Budget::UNLIMITED,
            call.bindings,
        ),
        Op::DestroyClientid(id) => {
            session::destroy_client(export, &running, *id, Budget::UNLIMITED)
        }
        Op::Refused { .. }
        | Op::Sequence(_)
        | Op::Misplaced(_)
        | Op::BackchannelCtl(_)
        | Op::ReclaimComplete(_)
        | Op::File(_) => Err(SERVERFAULT),
    };
    export.core.complete(running, None);
    answered
}

/// The bytes SEQUENCE4resok takes: a session ID and five words (§18.46.1).
const SEQUENCE_RESULT: usize = 16 + 5 * 4;

/// The reply a request may build under its channel: the limit the operations
/// run under, the room left for them, and the status that reports an overflow.
type Room = std::result::Result<(usize, usize, Status), Status>;

fn reply_room(fore: Channel, seq: &Sequence, count: u32, trailer: usize, written: usize) -> Room {
    let (bound, overflow) =
        //= rfc8881.txt#section-18.36.3
        //# After the session is created, if a requester sends a request for which
        //# the size of the reply would exceed ca_maxresponsesize_cached, the
        //# replier will return NFS4ERR_REP_TOO_BIG_TO_CACHE, per the description in
        //# Section 2.10.6.4.
        glidenfs_kernels::reply::limit(fore.response, fore.cached, seq.cache);
    //= rfc8881.txt#section-18.36.3
    //# After the session is created, if a requester sends a request for which the
    //# size of the reply would exceed this value, the replier will return
    //# NFS4ERR_REP_TOO_BIG, per the description in Section 2.10.6.4.
    let too_big = Status(overflow);
    // Replay can arrive on a context with different RPC overhead.
    //= rfc8881.txt#section-18.36.3
    //# ca_maxresponsesize:
    //# The maximum size of a COMPOUND or CB_COMPOUND reply that the
    //# requester will accept from the replier including RPC headers
    //# (see the ca_maxrequestsize definition).
    let capacity = glidenfs_kernels::reply::capacity(bound, written, trailer);
    //= rfc8881.txt#section-2.10.6.4
    //# A replier MAY return
    //# NFS4ERR_REP_TOO_BIG in the reply to SEQUENCE or CB_SEQUENCE, even if
    //# the response would still exceed ca_maxresponsesize.
    let (limit, room) = capacity.ok_or(too_big)?;
    if count > 1 && room < seq.next_error {
        return Err(too_big);
    }
    Ok((limit, room, too_big))
}

fn refusal(status: Status) -> glidenfs_state::Status {
    if status.0 == nfsstat::REP_TOO_BIG_TO_CACHE {
        glidenfs_state::Status::RepTooBigToCache
    } else {
        glidenfs_state::Status::RepTooBig
    }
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
    let channel = export.core.backchannels.get(seq.id);
    let window = channel.as_ref().map(|c| c.window());
    let highest = window.map_or(u32::MAX, |w| w.highest);
    let arrival = arrival(seq, highest, count, export, call, identity)?;
    let credentials = export
        .volume
        .credentials(&arrival.caller.principal, call.sys.as_ref())?;
    let written = out.0.len() + SEQUENCE_RESULT;
    let trailer = call.trailer;
    let mut room = None;
    //= rfc8881.txt#section-2.10.6.4
    //# A replier MAY return NFS4ERR_REQ_TOO_BIG
    //# as the status for the first operation (SEQUENCE or CB_SEQUENCE) in
    //# the request (which means that no operations in the request executed
    //# and that the state of the slot in the reply cache is unchanged), or
    //# it MAY opt to return it on a subsequent operation in the same
    //# COMPOUND or CB_COMPOUND request (which means that at least one
    //# operation did execute and that the state of the slot in the reply
    //# cache does change).
    let admission = export.core.admit(arrival, |fore| {
        let fits = reply_room(fore, seq, count, trailer, written);
        room = Some(fits);
        fits.err().map(refusal)
    });
    let flags = match &admission {
        Admission::Refused(status) => return Err(*status),
        Admission::Run(_, flags) | Admission::Replay { flags, .. } | Admission::Uncached(flags) => {
            *flags
        }
    };
    let channel = channel.ok_or(SERVERFAULT)?;
    let (limit, room, too_big) = room.ok_or(SERVERFAULT)??;
    // SP4_NONE allows implicit association, including a retransmission.
    call.bindings.attach(seq.id);
    let window = match (&admission, window) {
        (Admission::Run(..), Some(admitted)) => channel.accepted(
            admitted,
            seq.slot,
            seq.highest,
            count,
            |highest, release| export.core.recall_slots(seq.id, highest, release),
        ),
        _ => channel.window(),
    };
    sequence_result(
        seq,
        window.highest,
        window.target,
        flags,
        channel.status(),
        out,
    );
    Ok(match admission {
        Admission::Replay { reply, .. } => replay(&reply, (room, too_big), out)?,
        Admission::Uncached(_) => uncached(ops, out),
        Admission::Run(running, _) => Decoded::Admitted {
            running: Box::new(running),
            credentials,
            reply_start: out.0.len(),
            limit,
            too_big,
            costs: Costs::of(ops, count, limit),
        },
        Admission::Refused(status) => return Err(status),
    })
}

/// What `Core::admit` is told of a request that opens with SEQUENCE.
fn arrival(
    seq: &Sequence,
    highest_granted: u32,
    count: u32,
    export: &crate::server::Export,
    call: &mut Call<'_>,
    identity: &[u8],
) -> Result<Arrival> {
    let principal = call.principal.clone().ok_or(SERVERFAULT)?;
    Ok(Arrival {
        conn: call.bindings.conn(),
        caller: session::caller(&principal, call.sys),
        identity: export.core.identity(identity),
        bytes: call.len,
        ops: count,
        sequence: Some(glidenfs_state::Sequence {
            session: seq.id,
            slot: seq.slot,
            serial: seq.serial,
            cache: seq.cache,
            highest_granted,
            refuse_run: None,
        }),
    })
}

/// A retry: the cached results, if they fit this transport's room.
fn replay(reply: &[u8], (room, too_big): (usize, Status), out: &mut Output) -> Result<Decoded> {
    let (status, rest) = reply.split_first_chunk::<4>().ok_or(SERVERFAULT)?;
    let (done, tail) = rest.split_first_chunk::<4>().ok_or(SERVERFAULT)?;
    if tail.len() > room {
        return Err(too_big);
    }
    out.0.extend_from_slice(tail);
    Ok(Decoded::Answered {
        status: u32::from_be_bytes(*status),
        done: u32::from_be_bytes(*done),
    })
}

/// A retry of a request whose reply was not kept: the second operation is
/// NFS4ERR_RETRY_UNCACHED_REP, or says why it does not decode.
fn uncached(ops: &Ops<'_, '_>, out: &mut Output) -> Decoded {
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

/// The SEQUENCE result (RFC 8881 §18.46.1). Its flags are recomputed on a
/// replay (§2.10.6.1.1). The callback path bits are the backchannel's, which
/// sees every connection of the session.
fn sequence_result(
    seq: &Sequence,
    highest: u32,
    target: u32,
    flags: Flags,
    callback: u32,
    out: &mut Output,
) {
    let bit = |set: bool, bit: u32| if set { bit } else { 0 };
    let status = callback
        | bit(flags.reclaim_needed, session::RESTART_RECLAIM_NEEDED)
        | bit(flags.revoked, session::EXPIRED_SOME_STATE_REVOKED);
    out.0.extend_from_slice(&seq.id.0.to_be_bytes());
    out.words(&[seq.serial, seq.slot, highest, target, status]);
}

/// What a slot replays: the COMPOUND's status, its result count and the bytes
/// after SEQUENCE's result. `None` when the slot keeps nothing.
fn cached_reply(
    cache: bool,
    count: u32,
    status: u32,
    done: u32,
    suffix: &[u8],
) -> Option<std::sync::Arc<[u8]>> {
    replayable(cache, count).then(|| {
        status
            .to_be_bytes()
            .into_iter()
            .chain(done.to_be_bytes())
            .chain(suffix.iter().copied())
            .collect()
    })
}

#[cfg(test)]
mod tests;

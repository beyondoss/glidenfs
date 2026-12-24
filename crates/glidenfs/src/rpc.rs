//! RFC 5531 record marking and the two RFC 8881 procedures.
//!
//! # The path of one request, socket to reply
//!
//! 1. [`tcp_connection`] splits the socket ([`stream::split`]) into the reader
//!    and the one [`stream::ReplyStream`], which alone can write.
//! 2. `drive`, the reader's loop, waits for room in the connection's budget,
//!    then for a record, and reads it into a pooled buffer (`read_record`).
//! 3. `call_record` authenticates the call by the listener's flavor
//!    (`plain`, or `krb5i` under RPCSEC_GSS, which also leaves only the
//!    arguments in the record), then `procedure` hands them to
//!    `nfs::compound`. Everything below is one path for every flavor.
//! 4. `nfs::compound` decodes the operations. SEQUENCE takes the slot
//!    (`Session::begin`); a replay is answered from it.
//! 5. What SEQUENCE admitted is one value, `nfs::Admitted`. It runs here, or
//!    on one of the export's [`workers`] (`nfs::placement` decides). On a
//!    connection whose requests overlap, the reading moves on to another
//!    thread first and the request stays ([`follow`]).
//! 6. `Admitted::run` executes the operations in order (`nfs/request.rs`,
//!    `volume`), records the reply in the slot and releases the session.
//! 7. The reply, a [`ReplyFrame`], is posted to the `ReplyStream`: the
//!    posting thread signs or encrypts it, if its flavor says so, and the
//!    stream writes it and then drops it: the lease unpins, the buffer
//!    returns and the revocation barrier opens.
pub(crate) mod follow;
mod frame;
#[cfg(feature = "krb5i")]
pub(crate) mod krb5i;
pub(crate) mod stream;
pub(crate) mod workers;

use crate::{
    buffers::{Buffer, Buffers, Share},
    export::Export,
    limits::{AUTH_BODY_MAX, MAX_RECORD, RECORD_DEADLINE, SMALL_RECORD},
    nfs::placement::{Placement, Thread},
    sync::lock_io,
    xdr::{BAD_XDR, Input, Output, Result},
};
use follow::Followers;
pub(crate) use frame::ReplyFrame;
use std::{
    io::{self, Read, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Instant,
};
use stream::{Deadlined, Inbound, ReplyStream, Running, Transport, socket::Socket};
use workers::Workers;

/// The record mark's last-fragment bit (RFC 5531 §11).
const LAST: u32 = 1 << 31;
/// RFC 8881 §2.6: the NFS program number and the minor-version-bearing RPC
/// version it is served at.
const NFS_PROGRAM: u32 = 100003;
const NFS_VERSION: u32 = 4;
/// RFC 5531 §9: `accept_stat` PROC_UNAVAIL.
const PROC_UNAVAIL: u32 = 3;
/// RFC 5531 §9: the `reply_stat`, `reject_stat` and `auth_stat` of a call
/// whose caller is refused "for security reasons".
const MSG_DENIED: u32 = 1;
const AUTH_ERROR: u32 = 1;
const AUTH_TOOWEAK: u32 = 5;
/// Fragments one record may arrive in.
const MAX_FRAGMENTS: usize = 256;
const BAD_RECORD: &str = "malformed RPC record";

pub(crate) const IDLE: std::time::Duration = std::time::Duration::from_secs(180);

/// A malformed record, keeping the decoder's reason.
fn malformed(reason: impl std::fmt::Debug) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{reason:?}"))
}

/// Read one record into a small buffer, or, when a fragment does not fit it,
/// into the large one `enlarge` makes of it. A record above `max` is refused
/// from its mark, before its body is read or stored. From its first byte, all
/// of it must arrive within [`RECORD_DEADLINE`]; a wait for the large buffer
/// is the server's own, so the time starts again after it.
fn read_record(
    input: &mut impl Deadlined,
    record: &mut Buffer,
    max: usize,
    mut enlarge: impl FnMut(&mut Buffer) -> io::Result<()>,
) -> io::Result<()> {
    record.0.clear();
    let mut header = [0; 4];
    // Waiting for a record to begin is the idle timeout's business.
    let (first, rest) = header.split_at_mut(1);
    input.read_exact(first)?;
    let mut deadline = Instant::now() + RECORD_DEADLINE;
    input.read_by(Some(deadline));
    read_body(input, rest, deadline)?;
    for fragment in 0..MAX_FRAGMENTS {
        if fragment != 0 {
            read_body(input, &mut header, deadline)?;
        }
        let mark = u32::from_be_bytes(header);
        let start = record.0.len();
        let end = start.saturating_add((mark & !LAST) as usize);
        if end > SMALL_RECORD && end <= max && !record.is_large() {
            enlarge(record)?;
            deadline = Instant::now() + RECORD_DEADLINE;
            input.read_by(Some(deadline));
        }
        if !glidenfs_kernels::session_replay::reserve_fragment(&mut record.0, mark, max) {
            return Err(crate::invalid(BAD_RECORD));
        }
        let body = record
            .0
            .get_mut(start..)
            .ok_or_else(|| crate::invalid(BAD_RECORD))?;
        read_body(input, body, deadline)?;
        if mark & LAST != 0 {
            input.read_by(None);
            return Ok(());
        }
    }
    Err(crate::invalid(BAD_RECORD))
}

/// `read_exact` that gives up at `deadline`, however slowly the bytes trickle.
fn read_body(input: &mut impl Read, mut body: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !body.is_empty() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, stream::Late));
        }
        match input.read(body) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => body = body.get_mut(n..).ok_or(io::ErrorKind::InvalidData)?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// What the transport tells the RPC layer about its peer.
pub(crate) struct Link<'a> {
    #[cfg_attr(not(feature = "krb5i"), allow(dead_code))]
    pub(crate) source: Option<std::net::IpAddr>,
    /// The attested peer, for listeners that admit at accept.
    pub(crate) principal: Option<Arc<glidenfs_kernels::admission::Principal>>,
    /// Called once, after the first authenticated RPC. A failure ends the
    /// connection: it must not stay on the pre-authentication limits.
    #[cfg_attr(not(feature = "krb5i"), allow(dead_code))]
    pub(crate) on_auth: &'a mut dyn FnMut() -> io::Result<()>,
}

/// One export's buffers and worker threads (R5): made when its listener
/// starts, shared by its connections.
pub(crate) struct Capacity {
    buffers: Arc<Buffers>,
    workers: Workers<Work>,
    followers: Followers,
}

/// What a worker thread is handed.
pub(super) enum Work {
    /// One request, away from its reader.
    Request(Box<Job<Arc<Socket>>>),
    /// Wait for lent connections and lead them ([`follow`]).
    Follow,
}

impl Capacity {
    /// At most `threads` workers.
    pub(crate) fn new(threads: usize) -> Self {
        Self {
            buffers: Arc::default(),
            workers: Workers::new(threads),
            followers: Followers::default(),
        }
    }

    /// Serve `export`'s requests; its workers are started in `scope` as they
    /// are needed, and end when the value drops.
    pub(crate) fn start<'scope, 'env>(
        &'env self,
        scope: &'scope thread::Scope<'scope, 'env>,
        export: &'env Export,
        stop: &'env AtomicBool,
    ) -> Staff<'scope, 'env> {
        Staff(Hand {
            capacity: self,
            scope,
            export,
            stop,
        })
    }
}

/// A [`Capacity`] at work: what every connection of one export is served with.
/// Dropping it ends the export's threads.
pub(crate) struct Staff<'scope, 'env>(Hand<'scope, 'env>);

/// What a [`Staff`] holds, for its own threads to carry.
#[derive(Clone, Copy)]
pub(super) struct Hand<'scope, 'env> {
    capacity: &'env Capacity,
    scope: &'scope thread::Scope<'scope, 'env>,
    export: &'env Export,
    stop: &'env AtomicBool,
}

impl Drop for Staff<'_, '_> {
    fn drop(&mut self) {
        self.0.capacity.followers.close();
        self.0.capacity.workers.close();
    }
}

#[cfg(test)]
impl Staff<'_, '_> {
    /// Workers with a request: a follower waiting for one holds none.
    pub(crate) fn busy(&self) -> usize {
        let capacity = self.0.capacity;
        capacity
            .workers
            .busy()
            .saturating_sub(capacity.followers.waiting())
    }

    pub(crate) fn before_rearm(&self, hook: Box<dyn FnMut() + Send>) {
        if let Ok(mut armed) = self.0.capacity.followers.before_arm.lock() {
            *armed = Some(hook);
        }
    }

    pub(crate) fn live(&self) -> usize {
        self.0.capacity.workers.live()
    }
}

/// Where a reader can send a request.
trait Hands<T: Transport> {
    /// Take `job` for another thread, or give it back.
    fn offer(&self, job: Box<Job<T>>) -> std::result::Result<(), Box<Job<T>>>;
}

impl<'scope, 'env> Hand<'scope, 'env> {
    /// Give `work` to a free worker, or give it back.
    pub(super) fn offer(self, work: Work) -> std::result::Result<(), Work> {
        self.capacity.workers.offer(
            self.scope,
            self.stop,
            move |work| match work {
                Work::Request(job) => job.run(self.export),
                Work::Follow => self.capacity.followers.follow(self),
            },
            work,
        )
    }
}

impl Hands<Arc<Socket>> for Staff<'_, '_> {
    fn offer(&self, job: Box<Job<Arc<Socket>>>) -> std::result::Result<(), Box<Job<Arc<Socket>>>> {
        match self.0.offer(Work::Request(job)) {
            Ok(()) => Ok(()),
            Err(Work::Request(job)) => Err(job),
            // Only what was offered comes back.
            Err(Work::Follow) => Ok(()),
        }
    }
}

/// The reading side of a connection: whoever has it reads, authenticates and
/// admits. Owned, so it can move from thread to thread; half a record read is
/// in `input` and moves with it.
pub(super) struct Role<I = io::BufReader<stream::ReadHalf>> {
    input: I,
    bindings: crate::session::Bindings,
    placement: Placement,
    callback: Output,
    source: Option<std::net::IpAddr>,
    /// The attested peer, for listeners that admit at accept.
    principal: Option<Arc<glidenfs_kernels::admission::Principal>>,
    /// When a record was last read: what the idle timeout counts from.
    heard: Instant,
}

impl<I> Role<I> {
    fn new(
        input: I,
        bindings: crate::session::Bindings,
        source: Option<std::net::IpAddr>,
        principal: Option<Arc<glidenfs_kernels::admission::Principal>>,
    ) -> Self {
        Self {
            input,
            bindings,
            placement: Placement::default(),
            callback: Output::default(),
            source,
            principal,
            heard: Instant::now(),
        }
    }
}

/// What a connection shares with its export's followers.
pub(super) struct Conn {
    slot: Mutex<follow::Slot>,
    wake: Arc<crate::wake::Wake>,
    replies: Arc<ReplyStream<Arc<Socket>>>,
    socket: Arc<Socket>,
}

/// An admitted request away from its reader: everything it needs to run and
/// be answered.
pub(crate) struct Job<T: Transport> {
    admitted: crate::nfs::Admitted,
    record: Buffer,
    reply: ReplyFrame,
    /// The connection's charge for it, and the way to answer.
    running: Running<T>,
}

impl<T: Transport> Job<T> {
    fn run(self, export: &Export) {
        let Job {
            admitted,
            record,
            mut reply,
            running,
        } = self;
        make_room(&admitted, &mut reply, running.share());
        if admitted
            .run(&record.0, &mut reply, export, None, true)
            .is_err()
        {
            reply.garbage_args();
        }
        drop(record);
        running.answer(reply);
    }
}

/// READs that could not get a large buffer and so come back short.
static SHORT_FOR_BUFFERS: crate::report::Counter = crate::report::Counter::new();

/// Give a reply that will carry more than a small buffer's READ data a large
/// buffer. Nothing waits here: the request holds its slot, so without one the
/// READ is answered short (RFC 8881 §18.22.3) and counted.
fn make_room(admitted: &crate::nfs::Admitted, reply: &mut ReplyFrame, share: &Arc<Share>) {
    if admitted.wants_large_reply() && !reply.enlarge(share) {
        SHORT_FOR_BUFFERS.bump(
            "read_shortened_for_buffers",
            &"no large buffer for the reply",
        );
    }
}

/// What the reader of one connection works with.
struct Serving<'a, T: Transport> {
    export: &'a Export,
    stop: &'a AtomicBool,
    replies: &'a Arc<ReplyStream<T>>,
    buffers: &'a Arc<Buffers>,
    /// None: every request runs on the reader.
    workers: Option<&'a dyn Hands<T>>,
    /// Whether the reader may lend its role to followers.
    lends: bool,
}

impl<T: Transport> Serving<'_, T> {
    fn frame(&self) -> ReplyFrame {
        ReplyFrame::new(self.buffers.take())
    }

    /// The request and its buffers as a job of their own, leaving fresh ones.
    fn job(
        &self,
        admitted: crate::nfs::Admitted,
        record: &mut Buffer,
        out: &mut ReplyFrame,
    ) -> io::Result<Box<Job<T>>> {
        Ok(Box::new(Job {
            admitted,
            record: std::mem::replace(record, self.buffers.take()),
            reply: std::mem::replace(out, self.frame()),
            running: self.replies.start()?,
        }))
    }

    /// Offer the job to a worker.
    fn hand_over(&self, workers: &dyn Hands<T>, job: Box<Job<T>>) {
        // No worker is free: this thread runs it.
        if let Err(job) = workers.offer(job) {
            job.run(self.export);
        }
    }

    /// Read the next record, waiting for a large buffer if it needs one.
    fn receive(&self, input: &mut impl Inbound, record: &mut Buffer) -> io::Result<()> {
        // RFC 2203 context tokens fit a small record, so a peer that has yet
        // to authenticate never gets a large buffer.
        let max = if input.unauthenticated()? {
            SMALL_RECORD
        } else {
            MAX_RECORD
        };
        read_record(input, record, max, |record| {
            self.replies.wait_for_large(record, self.stop)
        })
    }

    /// Post the reply in `out`, leaving a fresh frame there.
    fn send(&self, out: &mut ReplyFrame) -> io::Result<()> {
        self.replies.post(std::mem::replace(out, self.frame()));
        self.replies.failure()
    }
}

/// Callback records join the replies' stream (RFC 8881 §2.10.3.1).
struct Records<'a, 'b, T: Transport>(&'a Serving<'b, T>);

impl<T: Transport> Write for Records<'_, '_, T> {
    fn write(&mut self, record: &[u8]) -> io::Result<usize> {
        let mut frame = self.0.frame();
        frame.0.clear();
        frame.0.extend_from_slice(record);
        self.0.replies.post(frame);
        self.0.replies.failure()?;
        Ok(record.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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

/// A peer this export does not take AUTH_SYS calls from: answer every call it
/// makes with MSG_DENIED, AUTH_ERROR, AUTH_TOOWEAK, so that its mount fails
/// with a reason instead of connecting again and again. The NULL probe without
/// a credential is answered, as from any peer. Returns when the peer closes or
/// the socket's deadline passes.
pub(crate) fn turn_away(socket: &Arc<Socket>) -> io::Result<()> {
    let buffers: Arc<Buffers> = Arc::default();
    let (reader, replies) = stream::split(Arc::clone(socket));
    let mut input = io::BufReader::new(reader);
    let mut request = buffers.take();
    let result = loop {
        let call = read_record(&mut input, &mut request, SMALL_RECORD, |_| Ok(())).and_then(|()| {
            let mut x = Input(&request.0);
            let xid = x.word().map_err(malformed)?;
            match x.word().map_err(malformed)? {
                // A call cut short is no probe: it is denied like any other.
                0 => Ok((xid, matches!(is_probe(x), Ok(true)))),
                _ => Err(crate::invalid(BAD_RECORD)),
            }
        });
        let (xid, probe) = match call {
            Ok(call) => call,
            Err(e) => break Err(e),
        };
        let mut out = ReplyFrame::new(buffers.take());
        out.begin(xid);
        if probe {
            out.accept();
            out.word(0);
        } else {
            out.words(&[MSG_DENIED, AUTH_ERROR, AUTH_TOOWEAK]);
        }
        replies.post(out);
        if let Err(e) = replies.failure() {
            break Err(e);
        }
    };
    let finished = replies.finish();
    replies.close();
    finished.and(result)
}

pub(crate) fn tcp_connection(
    socket: &Arc<Socket>,
    preauth: Option<crate::admission::PreAuthSlot>,
    principal: Option<Arc<glidenfs_kernels::admission::Principal>>,
    staff: &Staff<'_, '_>,
) -> io::Result<()> {
    let hand = staff.0;
    let mut slot = preauth;
    let mut authenticated = || -> io::Result<()> {
        if slot.take().is_some() {
            socket.authenticated(IDLE)?;
        }
        Ok(())
    };
    let (reader, replies) = stream::split(Arc::clone(socket));
    let mut bindings = crate::session::Bindings::default();
    bindings.back.share_wake(replies.wake());
    let conn = Arc::new(Conn {
        slot: Mutex::default(),
        wake: replies.wake(),
        replies: Arc::clone(&replies),
        socket: Arc::clone(socket),
    });
    let mut role = Some(Box::new(Role::new(
        io::BufReader::with_capacity(8192, reader),
        bindings,
        socket.peer(),
        principal,
    )));
    let serving = Serving {
        export: hand.export,
        stop: hand.stop,
        replies: &replies,
        buffers: &hand.capacity.buffers,
        workers: Some(staff),
        lends: true,
    };
    let followers = &hand.capacity.followers;
    let mut lent = None;
    let result = (|| -> io::Result<()> {
        while let Some(home) = role.as_mut() {
            let Some(job) = drive(home, &serving, &mut authenticated)? else {
                break;
            };
            if lent.is_none() {
                lent = followers.register(Arc::clone(&conn));
            }
            // The home never runs a request while its role is lent: it is
            // where a follower sends what it may not do itself. So the
            // request goes to a worker, and without one nothing is lent.
            let Some(token) = lent.filter(|_| followers.staffed(hand)) else {
                serving.hand_over(staff, job);
                continue;
            };
            if let Err(job) = Hands::offer(staff, job) {
                job.run(hand.export);
                continue;
            }
            if let Some(away) = role.take() {
                followers.lent(&conn, away.heard)?;
                followers.release(token, &conn, away);
            }
            role = Some(followers.park(token, &conn, hand.stop)?);
        }
        Ok(())
    })();
    // A follower that ended the connection left the role in the slot.
    if role.is_none() {
        role = lock_io(&conn.slot)?.role.take();
    }
    if let Some(token) = lent {
        followers.forget(token, &conn);
    }
    // Whatever ended the reader, what it admitted still finishes and is sent,
    // and only then do the connection's bindings drop.
    let finished = replies.finish();
    if let Some(named) = role.as_ref().and_then(|role| role.bindings.named()) {
        hand.export.core.closed(named);
    }
    // End the old transport before dropping its bindings can requeue
    // an unacknowledged callback onto a surviving connection.
    replies.close();
    // A send that failed is why the connection ended, whatever the reader saw
    // after the shutdown.
    replies.failure().and(finished).and(result)
}

/// A connection over an in-memory transport: every request runs on the
/// calling thread.
#[cfg(test)]
pub(crate) fn connection(
    input: &[u8],
    socket: impl Write + Send,
    export: &Export,
    stop: &AtomicBool,
) -> io::Result<()> {
    let replies = Arc::new(ReplyStream::new(stream::Memory(std::sync::Mutex::new(
        socket,
    ))));
    let mut role = Role::new(
        input,
        crate::session::Bindings::default(),
        None,
        Some(Arc::new(crate::session::test_principal())),
    );
    let serving = Serving {
        export,
        stop,
        replies: &replies,
        buffers: &Arc::default(),
        workers: None,
        lends: false,
    };
    let result = drive(&mut role, &serving, &mut || Ok(())).map(drop);
    replies.failure().and(result)
}

pub(crate) fn send(out: &mut Output, socket: &mut impl Write) -> io::Result<()> {
    let len = u32::try_from(out.0.len() - 4).map_err(malformed)?;
    out.patch(0, LAST | len).map_err(malformed)?;
    socket.write_all(&out.0)
}

/// What became of one call record.
enum Step {
    /// The reply is in the frame, for the reader to send.
    Reply,
    /// None is owed (RFC 2203 §5.3.3.1 discards a replayed call silently).
    #[cfg_attr(not(feature = "krb5i"), allow(dead_code))]
    Silent,
    /// SEQUENCE admitted it and the rest is left to run.
    Admitted(crate::nfs::Admitted),
}

/// The reader's loop, until the connection ends (`None`) or a request has to
/// run here while another thread reads (`Some`).
fn drive<I: Inbound, T: Transport>(
    role: &mut Role<I>,
    serving: &Serving<'_, T>,
    on_auth: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Option<Box<Job<T>>>> {
    while !serving.stop.load(Ordering::Acquire) {
        serving.replies.failure()?;
        role.bindings
            .back
            .flush(&mut role.callback, &mut Records(serving))?;
        serving.replies.wait_for_room(serving.buffers)?;
        if !role.input.next_record(&role.bindings)? {
            continue;
        }
        role.heard = Instant::now();
        let Some(mut taken) = take(role, serving, on_auth)? else {
            // A stop after the admission point drops what is buffered.
            continue;
        };
        let needs = taken.admitted.needs();
        let (backlog, running) = (role.input.backlog(), serving.replies.running()? != 0);
        let thread = role
            .placement
            .place(needs, backlog, running, taken.out.protects_results());
        if serving.lends
            && (backlog != 0 || running)
            && needs.lends()
            && serving.replies.authenticated()?
        {
            let job = serving.job(taken.admitted, &mut taken.request, &mut taken.out)?;
            return Ok(Some(job));
        }
        let elsewhere = match (thread, serving.workers) {
            (Thread::Worker, Some(_)) => Some(taken.admitted),
            (thread, _) => {
                let wait = thread != Thread::ReaderIfCached || serving.workers.is_none();
                inline(
                    role,
                    serving,
                    taken.admitted,
                    &taken.request,
                    &mut taken.out,
                    wait,
                )?
            }
        };
        if let (Some(admitted), Some(workers)) = (elsewhere, serving.workers) {
            let job = serving.job(admitted, &mut taken.request, &mut taken.out)?;
            serving.hand_over(workers, job);
        }
    }
    Ok(None)
}

/// A request a record turned into, not yet run.
struct Taken {
    admitted: crate::nfs::Admitted,
    request: Buffer,
    out: ReplyFrame,
}

/// Read one record and take it as far as the reader goes: what is answered at
/// once is sent here; what SEQUENCE admitted comes back to be run. `None` also
/// after a stop.
fn take<I: Inbound, T: Transport>(
    role: &mut Role<I>,
    serving: &Serving<'_, T>,
    on_auth: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<Option<Taken>> {
    // Taken only for a record that is arriving. A connection that is
    // waiting holds none of the export's buffer bytes, however many wait.
    let mut request = serving.buffers.take();
    let mut out = serving.frame();
    serving.receive(&mut role.input, &mut request)?;
    // Admission point. A stop after this check lets this RPC finish,
    // including its send, but never dispatches another buffered record.
    if serving.stop.load(Ordering::Acquire) {
        return Ok(None);
    }
    let mut x = Input(&request.0);
    let xid = x.word().map_err(malformed)?;
    match x.word().map_err(malformed)? {
        0 => {}
        1 => {
            backchannel_reply(xid, x.0, serving.export, &mut role.bindings)?;
            return Ok(None);
        }
        _ => return Err(crate::invalid(BAD_RECORD)),
    }
    let mut link = Link {
        source: role.source,
        principal: role.principal.clone(),
        on_auth,
    };
    match call_record(
        &mut request,
        xid,
        &mut out,
        serving,
        &mut role.bindings,
        &mut link,
    )? {
        // Dropping the frame takes with it the grant entered for a
        // reply that never comes.
        Step::Silent => Ok(None),
        Step::Reply => serving.send(&mut out).map(|()| None),
        Step::Admitted(admitted) => Ok(Some(Taken {
            admitted,
            request,
            out,
        })),
    }
}

/// Run an admitted request on the thread that has the role. It comes back if
/// it may not wait and would have to.
fn inline<I: Inbound, T: Transport>(
    role: &mut Role<I>,
    serving: &Serving<'_, T>,
    admitted: crate::nfs::Admitted,
    record: &Buffer,
    out: &mut ReplyFrame,
    wait: bool,
) -> io::Result<Option<crate::nfs::Admitted>> {
    let conn = crate::nfs::Connection {
        bindings: &mut role.bindings,
    };
    make_room(&admitted, out, serving.replies.share());
    match admitted.run(&record.0, out, serving.export, Some(conn), wait) {
        Ok(unrun) => {
            if unrun.is_none() {
                if role.input.backlog() != 0 {
                    role.placement.overlapped();
                }
                serving.send(out)?;
            }
            Ok(unrun)
        }
        Err(_) => {
            out.garbage_args();
            serving.send(out)?;
            Ok(None)
        }
    }
}

/// A follower's turn with the role: requests that cost nothing are run here;
/// the first that may block is returned, to run once the role has moved on.
/// Nothing in it waits for the peer.
fn lead(role: &mut Role, serving: &Serving<'_, Arc<Socket>>) -> io::Result<follow::Next> {
    let mut first = true;
    loop {
        if serving.stop.load(Ordering::Acquire) || serving.replies.stalled() {
            return Ok(follow::Next::Home);
        }
        serving.replies.failure()?;
        role.bindings
            .back
            .flush(&mut role.callback, &mut Records(serving))?;
        if !serving.replies.has_room(serving.buffers)? {
            return Ok(follow::Next::Home);
        }
        match stream::arrived(&mut role.input)? {
            stream::Arrived::Record => {}
            // Woken and nothing there: end of stream, or an error to meet.
            stream::Arrived::Nothing if !first => return Ok(follow::Next::Release),
            stream::Arrived::Nothing | stream::Arrived::Part => return Ok(follow::Next::Home),
        }
        first = false;
        role.heard = Instant::now();
        let Some(mut taken) = take(role, serving, &mut || Ok(()))? else {
            continue;
        };
        let needs = taken.admitted.needs();
        let (backlog, running) = (role.input.backlog(), serving.replies.running()? != 0);
        role.placement
            .place(needs, backlog, running, taken.out.protects_results());
        if !needs.blocks() {
            // What only the connection's reader can run has its bindings here.
            let unrun = inline(
                role,
                serving,
                taken.admitted,
                &taken.request,
                &mut taken.out,
                true,
            )?;
            debug_assert!(unrun.is_none(), "a request that may wait came back");
            continue;
        }
        let calm = backlog == 0 && !running && role.placement.calm();
        let job = serving.job(taken.admitted, &mut taken.request, &mut taken.out)?;
        return Ok(follow::Next::Run { job, calm });
    }
}

/// What the listener's flavor made of one call.
pub(crate) enum Checked {
    /// The reply is complete.
    Answered,
    /// The call is discarded: no reply.
    #[cfg_attr(not(feature = "krb5i"), allow(dead_code))]
    Silent,
    /// Authenticated: run its procedure.
    Run(Verified),
}

/// A call its flavor has authenticated. What is left is the same for all.
pub(crate) struct Verified {
    pub(crate) program: u32,
    pub(crate) version: u32,
    pub(crate) procedure: u32,
    /// Where the arguments start in the record; they end with it.
    pub(crate) args: usize,
    /// What protects the results (RPCSEC_GSS).
    #[cfg(feature = "krb5i")]
    pub(crate) seal: Option<krb5i::Seal>,
}

/// Answer one call record, as far as the reader goes: the whole reply, or the
/// admitted COMPOUND whose operations are left to run. Calls are
/// authenticated here, in the order they arrive (RFC 2203 §5.3.3.1's window).
fn call_record<T: Transport>(
    record: &mut Buffer,
    xid: u32,
    out: &mut ReplyFrame,
    serving: &Serving<'_, T>,
    bindings: &mut crate::session::Bindings,
    link: &mut Link<'_>,
) -> io::Result<Step> {
    let export = serving.export;
    out.begin(xid);
    bindings.principal.clone_from(&link.principal);
    //= rfc8881.txt#section-18.36.3
    //# This size represents the XDR encoded size of the
    //# request, including the RPC headers (including security flavor
    //# credentials and verifiers) but excludes any RPC transport
    //# framing headers.
    let mut call = crate::nfs::Call::unauthenticated(record.0.len(), bindings);
    call.source = link.source;
    call.defer = true;
    #[cfg(feature = "krb5i")]
    let checked = match &export.integrity {
        Some(acceptor) => {
            // The reply carries the permit, so the revocation barrier holds
            // until it has left, a replayed one too. Idle readers and partial
            // records never hold it.
            let Some(permit) = acceptor.grant.enter() else {
                out.words(&[1, 1, 1]);
                return Ok(Step::Reply);
            };
            out.hold(permit);
            acceptor.authenticate_record(&mut record.0, out, &mut call)
        }
        None => plain(&record.0, out, &mut call),
    };
    #[cfg(not(feature = "krb5i"))]
    let checked = plain(&record.0, out, &mut call);
    if call.authenticated {
        (link.on_auth)()?;
    }
    Ok(match checked {
        Checked::Answered => Step::Reply,
        Checked::Silent => Step::Silent,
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
    #[cfg(feature = "krb5i")]
    if let Some(seal) = verified.seal {
        out.seal_with(seal);
    }
    let mut args = Input(record.get(verified.args..).unwrap_or_default());
    let result = match verified.procedure {
        0 => args.end(),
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

/// A reply carries no call, so it never meets the revocation barrier in
/// [`drive`]. It changes callback state, so it enters the same way: after
/// revocation the connection closes.
fn backchannel_reply(
    xid: u32,
    payload: &[u8],
    sessions: &crate::export::Export,
    bindings: &mut crate::session::Bindings,
) -> io::Result<()> {
    #[cfg(feature = "krb5i")]
    let _permit = sessions
        .integrity
        .as_ref()
        .map(|acceptor| {
            acceptor
                .grant
                .enter()
                .ok_or(io::ErrorKind::PermissionDenied)
        })
        .transpose()?;
    bindings
        .back
        .reply(xid, payload, sessions)
        .map_err(malformed)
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
        args: record.len() - input.0.len(),
        #[cfg(feature = "krb5i")]
        seal: None,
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

#[cfg(test)]
mod tests;

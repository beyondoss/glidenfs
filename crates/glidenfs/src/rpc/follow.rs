//! Leader and followers: how an overlapped connection runs its requests in
//! parallel without a queue between the thread that reads and the thread that
//! runs.
//!
//! The reading side of a connection is one owned value, [`Role`]: whoever has
//! it reads, authenticates and admits, so those stay in the order the requests
//! arrive. A connection starts with it on its own thread, its *home*, which
//! reads blocking as long as requests come one at a time. On the first overlap
//! the home hands its request to a worker, puts the role in the connection's
//! [`Slot`], arms the socket in the export's one `epoll` set and sleeps. It
//! runs nothing while the role is lent, so what a follower may not do never
//! waits behind a request.
//!
//! The export's *followers* wait in that set. The socket is registered
//! one-shot, so bytes wake one of them; it takes the role and admits every
//! request that has wholly arrived, in order, giving each one that may block to
//! a free worker while more waits behind it. Then it puts the role back,
//! re-arms the socket and runs the last one itself. Re-arming
//! is `EPOLL_CTL_MOD`, which looks at readiness itself: bytes that arrived
//! between the last read and the re-arm wake another follower at once and are
//! not lost. The role is put back **before** the re-arm, so whoever is woken
//! finds it.
//!
//! A follower never waits for the peer: it reads only a record that has wholly
//! arrived in a small buffer. Anything else (half a record, a large one, end of
//! stream, a full socket, a callback to send, no room in the connection's
//! budget, a stop, a connection that is calm again) calls the home, which has
//! the deadlines, and runs the reader's loop unchanged.
use super::{
    Conn, Hand, Hands, Job, Records, Role, Serving, Staff, Work, inline, stream, stream::Inbound,
    stream::socket::Socket, take,
};
use crate::{
    limits::{CONNECTION_REPLIES, WORKER_QUIET},
    sync::lock_io,
    wake::Wake,
};
use rustix::event::{PollFd, PollFlags, Timespec, epoll, poll};
use rustix::io::Errno;
use std::{
    collections::HashMap,
    io,
    mem::MaybeUninit,
    os::fd::OwnedFd,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

/// The token of the descriptor that ends every follower.
const CLOSE: u64 = 0;
/// The longest a home sleeps before it looks at the stop flag again.
const LOOK: Duration = Duration::from_secs(1);

struct Set {
    epoll: OwnedFd,
    close: Wake,
}

/// One export's followers: the set they wait in and the connections in it.
#[derive(Default)]
pub(crate) struct Followers {
    set: OnceLock<Option<Set>>,
    connections: Mutex<HashMap<u64, Arc<Conn>>>,
    last: AtomicU64,
    /// Followers waiting in the set, or started and on their way to it.
    waiting: AtomicUsize,
    closed: AtomicBool,
    /// Runs when the role is back and the socket not yet armed: the window a
    /// test writes into.
    #[cfg(test)]
    pub(super) before_arm: Mutex<Option<Box<dyn FnMut() + Send>>>,
}

/// Where a lent connection's role is kept.
#[derive(Default)]
pub(super) struct Slot {
    /// `None` while the home or a follower has it.
    pub(super) role: Option<Box<Role>>,
    /// Set when the home has to take the role back.
    called: bool,
    /// Why a follower ended the connection.
    failed: Option<io::Error>,
    /// When a record was last read.
    pub(super) heard: Option<Instant>,
}

impl Followers {
    fn set(&self) -> Option<&Set> {
        self.set
            .get_or_init(|| {
                let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).ok()?;
                let close = Wake::default();
                epoll::add(
                    &epoll,
                    close.fd()?,
                    epoll::EventData::new_u64(CLOSE),
                    epoll::EventFlags::IN,
                )
                .ok()?;
                Some(Set { epoll, close })
            })
            .as_ref()
    }

    /// Followers waiting for a connection, which hold no request.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }

    /// End every follower once it has run what it took.
    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(Some(set)) = self.set.get() {
            set.close.notify();
        }
    }

    /// Put `conn` in the set, disarmed until [`Followers::arm`]. `None` when
    /// the machine gives no descriptor: the home keeps the role.
    pub(super) fn register(&self, conn: Arc<Conn>) -> Option<u64> {
        let set = self.set()?;
        conn.wake.fd()?;
        let token = self.last.fetch_add(1, Ordering::Relaxed) + 1;
        lock_io(&self.connections)
            .ok()?
            .insert(token, Arc::clone(&conn));
        let added = epoll::add(
            &set.epoll,
            conn.socket.descriptor(),
            epoll::EventData::new_u64(token),
            epoll::EventFlags::ONESHOT,
        );
        if added.is_err() {
            lock_io(&self.connections).ok()?.remove(&token);
            return None;
        }
        Some(token)
    }

    pub(super) fn forget(&self, token: u64, conn: &Conn) {
        if let Some(set) = self.set() {
            // Fails only for a socket that is already gone.
            epoll::delete(&set.epoll, conn.socket.descriptor()).ok();
        }
        if let Ok(mut connections) = lock_io(&self.connections) {
            connections.remove(&token);
        }
    }

    fn interest(&self, token: u64, conn: &Conn, events: epoll::EventFlags) -> io::Result<()> {
        let set = self.set().ok_or(io::ErrorKind::Other)?;
        Ok(epoll::modify(
            &set.epoll,
            conn.socket.descriptor(),
            epoll::EventData::new_u64(token),
            events | epoll::EventFlags::ONESHOT,
        )?)
    }

    /// Wake one follower for what arrives, or has arrived. `buffered`: bytes
    /// of the stream already read into the role, of which the socket says
    /// nothing; a socket with room to write is ready at once.
    pub(super) fn arm(&self, token: u64, conn: &Conn, buffered: bool) -> io::Result<()> {
        let mut events = epoll::EventFlags::IN | epoll::EventFlags::RDHUP;
        events.set(epoll::EventFlags::OUT, buffered);
        self.interest(token, conn, events)
    }

    /// Make sure a follower waits, starting one if none does; `false` when the
    /// export has no thread to spare.
    pub(super) fn staffed(&self, staff: Hand<'_, '_>) -> bool {
        if self.set().is_none() {
            return false;
        }
        if self.waiting.load(Ordering::Acquire) != 0 {
            return true;
        }
        self.waiting.fetch_add(1, Ordering::AcqRel);
        let started = staff.offer(Work::Follow).is_ok();
        if !started {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
        }
        started
    }

    /// A follower's thread, until it has been quiet for [`WORKER_QUIET`] and
    /// another waits.
    pub(super) fn follow(&self, staff: Hand<'_, '_>) {
        let Some(set) = self.set() else {
            return;
        };
        let quiet = Timespec::try_from(WORKER_QUIET).ok();
        loop {
            if self.closed.load(Ordering::Acquire) {
                break;
            }
            let mut events = [MaybeUninit::<epoll::Event>::uninit(); 1];
            let token = match epoll::wait(&set.epoll, &mut events, quiet.as_ref()) {
                Ok((got, _)) => got.first().map(|event| event.data.u64()),
                Err(Errno::INTR) => continue,
                Err(e) => {
                    crate::report::report(format_args!("follower: {e}"));
                    break;
                }
            };
            match token {
                Some(CLOSE) => break,
                Some(token) => {
                    self.waiting.fetch_sub(1, Ordering::AcqRel);
                    let conn = lock_io(&self.connections)
                        .ok()
                        .and_then(|all| all.get(&token).cloned());
                    if let Some(conn) = conn {
                        self.lead(staff, token, &conn);
                    }
                    self.waiting.fetch_add(1, Ordering::AcqRel);
                }
                // The last one stays while a connection is in the set.
                None => {
                    let watched = lock_io(&self.connections).is_ok_and(|all| !all.is_empty());
                    // One step, so two that give up together leave one.
                    let left =
                        self.waiting
                            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                                (n > 1 || !watched).then(|| n.saturating_sub(1))
                            });
                    if left.is_ok() {
                        return;
                    }
                }
            }
        }
        self.waiting.fetch_sub(1, Ordering::AcqRel);
    }

    /// Hold the role of `conn` for one turn, hand the role on, then run what
    /// the turn kept.
    fn lead(&self, staff: Hand<'_, '_>, token: u64, conn: &Conn) {
        let role = lock_io(&conn.slot)
            .ok()
            .and_then(|mut slot| slot.role.take());
        let Some(mut role) = role else {
            return;
        };
        let serving = Serving {
            export: staff.export,
            stop: staff.stop,
            replies: &conn.replies,
            buffers: &staff.capacity.buffers,
            workers: Some(&staff),
            lends: false,
        };
        let step = turn(&mut role, &serving);
        if let Ok(mut slot) = lock_io(&conn.slot) {
            slot.heard = Some(role.heard);
        }
        match step {
            Ok(Next::Release) => self.release(token, conn, role),
            Ok(Next::Home) => self.call(conn, role, None),
            Ok(Next::Run { job, calm }) => {
                // The role goes on before this request runs.
                if !calm && self.staffed(staff) {
                    self.release(token, conn, role);
                } else {
                    self.call(conn, role, None);
                }
                job.run(staff.export);
            }
            Err(e) => self.call(conn, role, Some(e)),
        }
    }

    /// The idle clock as the home leaves it.
    pub(super) fn lent(&self, conn: &Conn, heard: Instant) -> io::Result<()> {
        lock_io(&conn.slot)?.heard = Some(heard);
        Ok(())
    }

    /// The role back in its place, then the socket armed: nobody is woken
    /// unless bytes are there. A home that is owed a wake is called instead.
    pub(super) fn release(&self, token: u64, conn: &Conn, role: Box<Role>) {
        if role.bindings.back.pending() || conn.replies.stalled() {
            return self.call(conn, role, None);
        }
        let buffered = !role.input.buffer().is_empty();
        let Ok(mut slot) = lock_io(&conn.slot) else {
            return conn.wake.notify();
        };
        slot.role = Some(role);
        drop(slot);
        #[cfg(test)]
        if let Ok(mut hook) = self.before_arm.lock()
            && let Some(hook) = hook.as_mut()
        {
            hook();
        }
        if let Err(e) = self.arm(token, conn, buffered) {
            if let Ok(mut slot) = lock_io(&conn.slot) {
                slot.called = true;
                slot.failed = Some(e);
            }
            conn.wake.notify();
        }
    }

    fn call(&self, conn: &Conn, role: Box<Role>, failed: Option<io::Error>) {
        if let Ok(mut slot) = lock_io(&conn.slot) {
            slot.role = Some(role);
            slot.called = true;
            slot.failed = failed;
        }
        conn.wake.notify();
    }

    /// The home's sleep while the role is lent: until a follower calls it, a
    /// callback or a full socket waits for it, the export stops, or the peer
    /// has been idle too long.
    pub(super) fn park(&self, token: u64, conn: &Conn, stop: &AtomicBool) -> io::Result<Box<Role>> {
        let fd = conn.wake.fd().ok_or(io::ErrorKind::Other)?;
        let idle = conn.socket.timeouts().0;
        // Why the home can sleep no longer. A follower may have the role then,
        // and the home leaves only with it: its connection's bindings are
        // closed through it.
        let mut broken = None;
        loop {
            let heard = lock_io(&conn.slot)?.heard;
            let left = match (idle, heard) {
                (Some(idle), Some(heard)) => idle.saturating_sub(heard.elapsed()),
                _ => LOOK,
            };
            let timeout = Timespec::try_from(left.min(LOOK).max(Duration::from_millis(1))).ok();
            let mut fds = [PollFd::new(fd, PollFlags::IN)];
            let woken = match poll(&mut fds, timeout.as_ref()) {
                Ok(_) | Err(Errno::INTR) => conn.wake.drain(),
                Err(e) => Err(e.into()),
            };
            if let Err(e) = woken {
                broken.get_or_insert(e);
            }
            let stalled = conn.replies.stalled();
            let failure = conn.replies.failure().is_err();
            let stopping = stop.load(Ordering::Acquire);
            let mut slot = lock_io(&conn.slot)?;
            let expired = idle
                .zip(slot.heard)
                .is_some_and(|(idle, heard)| heard.elapsed() >= idle);
            let wanted = slot.called
                || broken.is_some()
                || stalled
                || failure
                || stopping
                || expired
                || slot
                    .role
                    .as_ref()
                    .is_some_and(|r| r.bindings.back.pending());
            if !wanted {
                continue;
            }
            let Some(role) = slot.role.take() else {
                continue;
            };
            slot.called = false;
            let failed = broken.take().or_else(|| slot.failed.take());
            drop(slot);
            let taken = failed
                .map_or(Ok(()), Err)
                .and_then(|()| self.take_back(token, conn, idle.filter(|_| expired && !stopping)));
            if let Err(e) = taken {
                // Put back: the caller finds it here.
                lock_io(&conn.slot)?.role = Some(role);
                return Err(e);
            }
            return Ok(role);
        }
    }

    /// The home has the role again: disarm the socket, and end a connection
    /// that was idle for `expired` with nothing running.
    fn take_back(&self, token: u64, conn: &Conn, expired: Option<Duration>) -> io::Result<()> {
        // Nobody wakes for bytes the home is about to read itself.
        self.interest(token, conn, epoll::EventFlags::empty())?;
        match expired {
            Some(idle) if conn.replies.running()? == 0 => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                stream::Idle(idle),
            )),
            _ => Ok(()),
        }
    }
}

/// The home's side of a connection: the reader's loop, lending the role each
/// time the loop gives back a request to run elsewhere. `lent` is the token of
/// a connection that joined the followers' set.
pub(super) fn home(
    role: &mut Option<Box<Role>>,
    conn: &Arc<Conn>,
    lent: &mut Option<u64>,
    serving: &Serving<'_, Arc<Socket>>,
    staff: &Staff<'_, '_>,
    on_auth: &mut dyn FnMut() -> io::Result<()>,
) -> io::Result<()> {
    let hand = staff.0;
    let followers = &hand.capacity.followers;
    while let Some(held) = role.as_mut() {
        let Some(job) = super::drive(held, serving, on_auth)? else {
            break;
        };
        if lent.is_none() {
            *lent = followers.register(Arc::clone(conn));
        }
        // The home never runs a request while its role is lent: it is where a
        // follower sends what it may not do itself. So the request goes to a
        // worker, and without one nothing is lent.
        let Some(token) = lent.filter(|_| followers.staffed(hand)) else {
            serving.hand_over(&hand, job);
            continue;
        };
        if let Err(job) = Hands::offer(&hand, job) {
            job.run(hand.export);
            continue;
        }
        if let Some(heard) = role.as_ref().map(|role| role.heard) {
            // Before the role leaves `role`, which keeps it if this fails.
            followers.lent(conn, heard)?;
        }
        if let Some(away) = role.take() {
            followers.release(token, conn, away);
        }
        *role = Some(followers.park(token, conn, hand.stop)?);
    }
    Ok(())
}

/// A follower's turn with the role: every record that has already arrived is
/// admitted, in order. What costs nothing is run here. What may block goes to
/// a free worker while bytes wait behind it; the last one, or the first that no
/// worker is free for, is returned, to run once the role has moved on. Nothing
/// in it waits for the peer.
///
/// A turn takes at most [`CONNECTION_REPLIES`] records, however fast they are
/// answered: re-arming then puts this connection behind the others that have
/// bytes.
fn turn(role: &mut Role, serving: &Serving<'_, Arc<Socket>>) -> io::Result<Next> {
    let mut taken_records = 0;
    loop {
        // A holder's connection is read by one thread, its home.
        let home = role.bindings.owner_calls || serving.replies.stalled();
        if home || serving.stop.load(Ordering::Acquire) {
            return Ok(Next::Home);
        }
        serving.replies.failure()?;
        role.bindings
            .back
            .flush(&mut role.callback, &mut Records(serving))?;
        if !serving.replies.has_room(serving.buffers)? {
            return Ok(Next::Home);
        }
        if taken_records == CONNECTION_REPLIES {
            return Ok(Next::Release);
        }
        match stream::arrived(&mut role.input)? {
            stream::Arrived::Record => {}
            // Woken and nothing there: end of stream, or an error to meet.
            stream::Arrived::Nothing if taken_records != 0 => return Ok(Next::Release),
            stream::Arrived::Nothing | stream::Arrived::Part => return Ok(Next::Home),
        }
        taken_records += 1;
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
        // Offered only while this thread has more to take: the last is its own.
        let more = backlog != 0 && taken_records < CONNECTION_REPLIES;
        let kept = match serving.workers {
            Some(workers) if more => workers.offer(job),
            _ => Err(job),
        };
        if let Err(job) = kept {
            return Ok(Next::Run { job, calm });
        }
    }
}

/// What a follower found.
pub(super) enum Next {
    /// Nothing more has arrived.
    Release,
    /// The home's business.
    Home,
    /// A request to run. `calm`: the connection has stopped overlapping.
    Run {
        job: Box<Job<Arc<Socket>>>,
        calm: bool,
    },
}

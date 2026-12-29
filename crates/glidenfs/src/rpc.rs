//! RFC 5531 record marking and the two RFC 8881 procedures.
//!
//! # The path of one request, socket to reply
//!
//! 1. The event loop ([`event`]) wakes a thread for a connection ([`conn`]),
//!    which reads what has arrived into a pooled buffer ([`record`]); a record
//!    still in part stays with the connection and the thread goes on.
//! 2. `dispatch` asks the volume for a slot ([`served`]), authenticates the
//!    call by the listener's flavor, then hands it to `nfs::compound`.
//! 3. `nfs::compound` decodes the operations. SEQUENCE takes the slot
//!    (`Session::begin`); a replay is answered from it.
//! 4. What SEQUENCE admitted is one value, `nfs::Admitted`. It runs at once if
//!    it cannot wait for the disk; otherwise the connection is armed again
//!    first, so that another thread reads the next record meanwhile.
//! 5. `Admitted::run` executes the operations in order (`nfs/request.rs`,
//!    `volume`), records the reply in the slot and releases the session.
//! 6. The reply, a [`ReplyFrame`], is posted to the [`stream::ReplyStream`]:
//!    the stream writes it and then drops it: the lease unpins, the buffer
//!    returns and the revocation barrier opens.
mod conn;
mod dispatch;
mod event;
mod frame;
mod lend;
mod record;
mod served;
pub(crate) mod stream;

use crate::{
    buffers::{Buffer, Buffers, Share},
    export::Export,
    session::Bindings,
    xdr::Output,
};
pub(crate) use conn::{CarriedConn, configure};
pub(crate) use event::Listening;
pub(crate) use event::{Loop, Served};
pub(crate) use frame::ReplyFrame;
use glidenfs_kernels::admission::Principal;
#[cfg(test)]
pub(crate) use lend::owner_results;
use record::LAST;
pub(crate) use served::park;
use served::{Kind, Ticket, Verdict, Volume};
use std::{
    io::{self, Write},
    sync::Arc,
};
use stream::{ReplyStream, Running, Transport};

pub(crate) const IDLE: std::time::Duration = std::time::Duration::from_secs(180);

/// What a connection's calls are judged and answered by, beside its bytes.
struct Role {
    bindings: Bindings,
    callback: Output,
    /// The attested peer, for listeners that admit at accept.
    principal: Option<Arc<Principal>>,
    /// A peer this export does not take calls from: it is only told why.
    denied: bool,
}

impl Role {
    fn new(denied: bool) -> Self {
        Self {
            bindings: Bindings::default(),
            callback: Output::default(),
            principal: None,
            denied,
        }
    }
}

/// An admitted request away from its connection: everything it needs to run
/// and be answered.
struct Job<T: Transport> {
    admitted: crate::nfs::Admitted,
    record: Buffer,
    reply: ReplyFrame,
    /// The connection's charge for it, and the way to answer.
    running: Running<T>,
    /// The volume's slot for it.
    ticket: Option<Ticket>,
}

impl<T: Transport> Job<T> {
    fn run(self, export: &Export) {
        let Job {
            admitted,
            record,
            mut reply,
            running,
            ticket,
        } = self;
        let during = ticket.as_ref().map(Ticket::enter);
        make_room(&admitted, &mut reply, running.share());
        let ran = export.fence.run("compound", || {
            if admitted
                .run(&record.0, &mut reply, export, None, true)
                .is_err()
            {
                reply.garbage_args();
            }
        });
        drop(record);
        // The slot first: the client may send its next request on the reply.
        drop(during);
        drop(ticket);
        // A fenced volume sends nothing it made.
        if ran.is_some() {
            running.answer(reply);
        }
    }
}

/// What became of one record.
enum Dispatched<T: Transport> {
    /// Answered, or nothing to answer.
    Done,
    /// Its volume has no slot: the connection keeps it.
    Held(Buffer),
    /// To run once the connection is armed again.
    Run(Box<Job<T>>),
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

/// What one connection's calls are taken with.
struct Serving<'a, T: Transport> {
    export: &'a Export,
    replies: &'a Arc<ReplyStream<T>>,
    buffers: &'a Arc<Buffers>,
    /// The volume that bounds what runs, and the connection's name in the
    /// loop; none for an in-memory transport.
    volume: Option<(&'a Arc<Volume>, u64)>,
}

impl<T: Transport> Serving<'_, T> {
    fn frame(&self) -> ReplyFrame {
        ReplyFrame::new(self.buffers.take())
    }

    fn admit(&self, kind: Kind, holder: bool) -> (Verdict, Option<Ticket>) {
        match self.volume {
            Some((volume, token)) => volume.admit(kind, holder, token),
            None => (Verdict::Run, None),
        }
    }

    /// Post the reply.
    fn send(&self, out: ReplyFrame) -> io::Result<()> {
        // Another thread's panic may have fenced the volume meanwhile.
        if !self.export.fence.down() {
            self.replies.post(out);
        }
        self.replies.failure()
    }

    fn records(&self) -> Records<'_, T> {
        Records {
            replies: self.replies,
            buffers: self.buffers,
        }
    }
}

/// Callback records join the replies' stream (RFC 8881 §2.10.3.1).
struct Records<'a, T: Transport> {
    replies: &'a ReplyStream<T>,
    buffers: &'a Arc<Buffers>,
}

impl<T: Transport> Write for Records<'_, T> {
    fn write(&mut self, record: &[u8]) -> io::Result<usize> {
        let mut frame = ReplyFrame::new(self.buffers.take());
        frame.0.clear();
        frame.0.extend_from_slice(record);
        self.replies.post(frame);
        self.replies.failure()?;
        Ok(record.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `span` after `from`; `from` itself, which is already due, if the clock
/// cannot say.
pub(crate) fn after(from: std::time::Instant, span: std::time::Duration) -> std::time::Instant {
    from.checked_add(span).unwrap_or(from)
}

pub(crate) fn send(out: &mut Output, socket: &mut impl Write) -> io::Result<()> {
    let len = u32::try_from(out.0.len().saturating_sub(4))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    out.patch(0, LAST | len)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
    socket.write_all(&out.0)
}

/// A connection over an in-memory transport: every request runs on the
/// calling thread, until the input ends or `stop` is raised.
#[cfg(test)]
pub(crate) fn connection(
    mut input: &[u8],
    socket: impl Write + Send,
    export: &Export,
    stop: &std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    use std::sync::atomic::Ordering;
    let replies = Arc::new(ReplyStream::new(stream::Memory(std::sync::Mutex::new(
        socket,
    ))));
    let mut role = Role::new(false);
    role.principal = Some(Arc::new(crate::session::test_principal()));
    let buffers = Arc::default();
    let serving = Serving {
        export,
        replies: &replies,
        buffers: &buffers,
        volume: None,
    };
    let result = (|| {
        while !stop.load(Ordering::Acquire) {
            replies.failure()?;
            role.bindings
                .back
                .flush(&mut role.callback, &mut serving.records())?;
            let mut record = buffers.take();
            read_record(&mut input, &mut record)?;
            // Admission point. A stop after this check lets this RPC finish,
            // including its send, but never dispatches another record.
            if stop.load(Ordering::Acquire) {
                break;
            }
            if let Dispatched::Run(job) =
                dispatch::dispatch(&serving, &mut role, record, || Ok(false))?
            {
                job.run(export);
            }
        }
        Ok(())
    })();
    replies.failure().and(result)
}

/// One whole record from an in-memory stream.
#[cfg(test)]
fn read_record(input: &mut &[u8], record: &mut Buffer) -> io::Result<()> {
    use record::{Assembler, Step};
    let mut assembler = Assembler::new(false);
    record.0.clear();
    loop {
        let space = assembler.space(record);
        let n = io::Read::read(input, space)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let step = match assembler.filled(n, record)? {
            Step::Large if record.enlarge(&Arc::default()) => assembler.fit(record)?,
            step => step,
        };
        if step == Step::Done {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests;

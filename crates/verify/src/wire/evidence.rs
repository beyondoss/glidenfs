//! Row evidence recorder. A paired case runs one COMPOUND sequence against Linux nfsd and GlideNFS
//! through this type. It writes the capture (`client.wire`, transport.rs framing) and `evidence.json`,
//! which names the audit rows each exchange answers, their Duvet offsets and the build hash.
//! `verify/duvet/rowev.py` decides the rows from those bytes alone; this code never judges an outcome.
//! See verify/EVIDENCE.md.
#[cfg(feature = "krb5i")]
use super::integrity::{Session, compound_of};
use super::*;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::path::Path;

/// Slots a recorded session offers; a case that needs a slot beyond the table uses a larger index.
pub(super) const SLOTS: u32 = 4;
pub(super) const OP_PUTROOTFH: u32 = 24;

/// The capture file a recorder writes next to `evidence.json`.
pub(super) const CAPTURE: &str = "client.wire";
/// The capture of the second export's connection.
pub(super) const CAPTURE_B: &str = "client-b.wire";
/// The capture of a second connection to the same export (RFC 8881 §2.10.3.1).
pub(super) const CAPTURE_C: &str = "client-c.wire";

/// The export a COMPOUND goes to. Export B has its own listener on GlideNFS and its own fsid on Linux
/// (verify/EVIDENCE.md "Two exports"); each has a connection and a capture of its own.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Export {
    A,
    B,
}

/// Audit rows an exchange answers: `(row id, Duvet offsets)`.
pub(super) type Rows<'r> = &'r [(&'static str, &'static [u64])];

pub(super) struct Sent {
    pub(super) request: Vec<u8>,
    pub(super) reply: Vec<u8>,
}

struct Mark {
    capture: &'static str,
    id: &'static str,
    step: &'static str,
    xid: u32,
    offsets: &'static [u64],
    /// The exchange is a callback the server started (its XID is in the server's own XID space).
    back: bool,
    /// The server closed the connection instead of answering (verify/EVIDENCE.md "Closed connections").
    closed: bool,
}

/// Bit 31 of a capture frame's length word marks a server-originated exchange (verify/duvet/wirecap.py `BACK`).
const BACK: u32 = 1 << 31;
/// The callback program number CREATE_SESSION offers (RFC 8881 §18.36.3 `csa_cb_program`).
pub(super) const CB_PROGRAM: u32 = 0x4000_0101;
const OP_CB_RECALL: u32 = 4;
const OP_CB_RECALL_SLOT: u32 = 10;
const OP_CB_SEQUENCE: u32 = 11;
/// Longest callback credential, verifier or file handle the recorder reads.
const CB_FIELD_LIMIT: usize = 512;

/// A callback the server sent that no step has claimed yet.
struct Pending {
    xid: u32,
    request: Vec<u8>,
}

/// How a case stops the server between two exchanges. The guest does it, never the client:
/// `Restart` is an orderly stop and start (GlideNFS SIGTERM, Linux nfsd threads to 0 and back),
/// `Crash` an unclean one (GlideNFS SIGKILL; Linux nfsd and its client-tracking daemon killed).
#[derive(Clone, Copy)]
pub(crate) enum Stop {
    Restart,
    Crash,
}

/// Stops the peer's server, starts it again and returns a fresh connection to it.
pub(super) type Control<'c> = &'c mut dyn FnMut(Stop) -> Result<TcpStream>;

/// Seconds added to a lease before a case treats it as expired: Linux's laundromat expires clients
/// on its own timer, up to a second or two after the lease ends.
const LEASE_SLACK_SECS: u64 = 3;
const OP_GETATTR: u32 = 9;
/// `lease_time` is attribute 10, in the first word of an attribute bitmap (RFC 8881 §5.8.1.11).
const LEASE_TIME_BIT: u32 = 1 << 10;

struct Lane<'a> {
    stream: &'a mut TcpStream,
    /// The connection after the latest `restart` or `crash`; every later step on this lane uses it.
    fresh: Option<TcpStream>,
    capture: &'a mut File,
    name: &'static str,
    /// The server closed this connection: nothing may follow on it (verify/EVIDENCE.md "Closed connections").
    closed: bool,
}

pub(super) struct Recorder<'a> {
    lanes: Vec<Lane<'a>>,
    on: usize,
    /// RPCSEC_GSS contexts of each lane's connection, one per principal (empty: AUTH_SYS), and the
    /// one that signs the next call. Several principals share one connection and one capture.
    #[cfg(feature = "krb5i")]
    contexts: Vec<Vec<Session>>,
    #[cfg(feature = "krb5i")]
    who: usize,
    control: Option<Control<'a>>,
    case: &'static str,
    peer: Peer,
    build: String,
    xid: u32,
    marks: Vec<Mark>,
    callbacks: VecDeque<Pending>,
    /// The program number the server must use in callbacks: the one CREATE_SESSION offered.
    program: u32,
}

#[cfg(feature = "krb5i")]
fn mark(
    marks: &mut Vec<Mark>,
    (capture, step, xid): (&'static str, &'static str, u32),
    rows: Rows<'_>,
) {
    for &(id, offsets) in rows {
        marks.push(Mark {
            capture,
            id,
            step,
            xid,
            offsets,
            back: false,
            closed: false,
        });
    }
}

fn token(text: &str) -> Result<&str> {
    ensure(
        !text.is_empty()
            && text
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)),
        "evidence names are plain tokens",
    )?;
    Ok(text)
}

impl<'a> Recorder<'a> {
    pub(super) fn new(
        (stream, capture): (&'a mut TcpStream, &'a mut File),
        case: &'static str,
        peer: Peer,
        build: &str,
    ) -> Self {
        Self {
            lanes: vec![Lane {
                stream,
                fresh: None,
                closed: false,
                capture,
                name: CAPTURE,
            }],
            on: 0,
            #[cfg(feature = "krb5i")]
            contexts: vec![Vec::new()],
            #[cfg(feature = "krb5i")]
            who: 0,
            control: None,
            case,
            peer,
            build: build.to_owned(),
            xid: 0,
            marks: Vec::new(),
            callbacks: VecDeque::new(),
            program: CB_PROGRAM,
        }
    }

    /// Add the connection to export B. Every later call goes to the export last chosen with `to`.
    pub(super) fn with_export_b(
        mut self,
        (stream, capture): (&'a mut TcpStream, &'a mut File),
    ) -> Self {
        self.lanes.push(Lane {
            stream,
            fresh: None,
            closed: false,
            capture,
            name: CAPTURE_B,
        });
        #[cfg(feature = "krb5i")]
        self.contexts.push(Vec::new());
        self
    }

    /// The callback program number the session offers (RFC 8881 §18.36.3 `csa_cb_program`).
    pub(super) fn set_callback_program(&mut self, program: u32) {
        self.program = program;
    }

    /// Add a second connection to the same export. `second_connection` sends the next calls on it.
    pub(super) fn with_second_connection(
        mut self,
        (stream, capture): (&'a mut TcpStream, &'a mut File),
    ) -> Self {
        self.lanes.push(Lane {
            stream,
            fresh: None,
            closed: false,
            capture,
            name: CAPTURE_C,
        });
        #[cfg(feature = "krb5i")]
        self.contexts.push(Vec::new());
        self
    }

    /// Send the next calls on the connection `with_second_connection` added; `to` goes back.
    pub(super) fn second_connection(&mut self) -> Result<()> {
        self.on = self.lanes.len().checked_sub(1).ok_or("no connection")?;
        ensure(self.on > 0, "no second connection")
    }

    /// Create an RPCSEC_GSS (RFC 2203) context for each principal on the current connection,
    /// recording every INIT exchange. Index `i` of `principals` is what `as_principal(i)` selects; later
    /// calls on this connection are integrity protected under that principal's context.
    #[cfg(feature = "krb5i")]
    pub(super) fn sign(&mut self, principals: &[&str]) -> Result<()> {
        for who in principals {
            self.xid = self.xid.checked_add(1).ok_or("XID exhausted")?;
            let lane = self.lanes.get_mut(self.on).ok_or("no connection")?;
            let stream = lane.fresh.as_mut().unwrap_or(&mut *lane.stream);
            let (session, wire) = Session::connect(stream, Some(*who), self.xid)?;
            transport::write_frame(&mut *lane.capture, &wire.request, 0)?;
            transport::write_frame(&mut *lane.capture, &wire.reply, 0)?;
            self.contexts
                .get_mut(self.on)
                .ok_or("no connection")?
                .push(session);
        }
        Ok(())
    }

    /// Sign the next calls with the context of principal `who` (an index given to `sign`).
    #[cfg(feature = "krb5i")]
    pub(super) fn as_principal(&mut self, who: usize) {
        self.who = who;
    }

    /// Send the next calls to `export` (the first export until this is called).
    pub(super) fn to(&mut self, export: Export) -> Result<()> {
        self.on = match export {
            Export::A => 0,
            Export::B => 1,
        };
        ensure(self.on < self.lanes.len(), "export B has no connection")
    }

    /// Let the case stop and start the server (`restart`, `crash`). Without it those steps fail.
    pub(super) fn controlled(mut self, control: Control<'a>) -> Self {
        self.control = Some(control);
        self
    }

    /// Stop the server cleanly and start it again. Steps after it run on a new connection and
    /// are captured in the same file, with the same step labels and XID sequence.
    pub(super) fn restart(&mut self) -> Result<()> {
        self.stop(Stop::Restart)
    }

    /// Stop the server uncleanly (no shutdown path runs) and start it again, as `restart`.
    pub(super) fn crash(&mut self) -> Result<()> {
        self.stop(Stop::Crash)
    }

    fn stop(&mut self, how: Stop) -> Result<()> {
        let control = self
            .control
            .as_mut()
            .ok_or("this case has no server control")?;
        let fresh = control(how)?;
        self.lanes.get_mut(self.on).ok_or("no connection")?.fresh = Some(fresh);
        Ok(())
    }

    /// Send `COMPOUND(minorversion 1, ops)`, record both frames and the rows `step` answers.
    pub(super) fn call(
        &mut self,
        step: &'static str,
        rows: Rows<'_>,
        count: u32,
        ops: &Call,
    ) -> Result<Sent> {
        let mut request = compound(count)?;
        request.0.extend_from_slice(&ops.0);
        self.send(step, rows, request.0)
    }

    /// Like `call`, for a COMPOUND with its own minor version and tag (RFC 8881 §16.2.3).
    pub(super) fn call_header(
        &mut self,
        step: &'static str,
        rows: Rows<'_>,
        (minor, tag, count): (u32, &[u8], u32),
        ops: &Call,
    ) -> Result<Sent> {
        let mut request = compound_minor(minor, count, tag)?;
        request.0.extend_from_slice(&ops.0);
        self.send(step, rows, request.0)
    }

    /// Send an earlier request again under a new XID (RFC 8881 §2.10.6.1: a retransmission).
    pub(super) fn resend(
        &mut self,
        step: &'static str,
        rows: Rows<'_>,
        request: &[u8],
    ) -> Result<Sent> {
        self.send(step, rows, request.to_vec())
    }

    fn send(&mut self, step: &'static str, rows: Rows<'_>, request: Vec<u8>) -> Result<Sent> {
        self.exchange(step, rows, request, false)?
            .ok_or_else(|| format!("{step}: the server closed the connection"))
    }

    /// `call`, for a request a server may answer by closing the connection (RFC 8881 §2.10.6.4 asks for
    /// REQ_TOO_BIG; a server whose transport rejects the record first closes it). `None` is recorded as a
    /// closed exchange; the connection is unusable afterwards, so this is the last step on it.
    pub(super) fn call_or_closed(
        &mut self,
        step: &'static str,
        rows: Rows<'_>,
        count: u32,
        ops: &Call,
    ) -> Result<Option<Sent>> {
        let mut request = compound(count)?;
        request.0.extend_from_slice(&ops.0);
        self.exchange(step, rows, request.0, true)
    }

    fn exchange(
        &mut self,
        step: &'static str,
        rows: Rows<'_>,
        mut request: Vec<u8>,
        may_close: bool,
    ) -> Result<Option<Sent>> {
        self.xid = self.xid.checked_add(1).ok_or("XID exhausted")?;
        request
            .get_mut(..4)
            .ok_or("missing XID")?
            .copy_from_slice(&self.xid.to_be_bytes());
        #[cfg(feature = "krb5i")]
        let signed = self
            .contexts
            .get_mut(self.on)
            .and_then(|c| c.get_mut(self.who));
        let lane = self.lanes.get_mut(self.on).ok_or("no connection")?;
        ensure(
            !lane.closed,
            "a step after the server closed the connection",
        )?;
        let stream = lane.fresh.as_mut().unwrap_or(&mut *lane.stream);
        #[cfg(feature = "krb5i")]
        if let Some(session) = signed {
            // RPCSEC_GSS: the capture holds the signed frames; the caller reads the same results it
            // would read from an unsigned reply, so they come back under a plain accepted header.
            let wire = session
                .protected(stream, self.xid, Some(compound_of(&request)?))
                .map_err(|e| format!("{step}: {e}"))?;
            transport::write_frame(&mut *lane.capture, &wire.request, 0)?;
            transport::write_frame(&mut *lane.capture, &wire.reply, 0)?;
            eprintln!(
                "{:?} {step}: COMPOUND status word {:?}",
                self.peer,
                wire.body.get(..4)
            );
            let mut reply = Call::default();
            reply.words(&[self.xid, 1, 0, 0, 0, 0]);
            reply.0.extend_from_slice(&wire.body);
            mark(&mut self.marks, (lane.name, step, self.xid), rows);
            return Ok(Some(Sent {
                request,
                reply: reply.0,
            }));
        }
        transport::write_frame(&mut *lane.capture, &request, 0)?;
        let mut closed = false;
        let mut reply = Vec::new();
        match transport::send_call_io(stream, &request) {
            Ok(()) => {}
            // The server may close while the call is still being written; the read below decides whether
            // that was a close (end of stream or reset before any reply byte) or something else.
            Err(e) if may_close && transport::peer_closed(&e) => {}
            Err(e) => return Err(format!("{step}: sending the call: {e}")),
        }
        // A callback may arrive while this reply is pending (RFC 8881 §2.10.3.1): answer it and keep waiting.
        loop {
            match transport::record_or_closed(&mut *stream, &mut *lane.capture)
                .map_err(|e| format!("{step}: {e}"))?
            {
                transport::Next::Closed => {
                    ensure(
                        may_close,
                        &format!("{step}: the server closed the connection"),
                    )?;
                    closed = true;
                    break;
                }
                transport::Next::Record(record) if record.get(4..8) == Some(&[0u8; 4][..]) => {
                    Self::answer_stream(
                        (&mut *lane.capture, &mut *stream),
                        &mut self.callbacks,
                        (self.program, record),
                    )
                    .map_err(|e| format!("{step}: {e}"))?;
                }
                transport::Next::Record(record) => {
                    reply = record;
                    break;
                }
            }
        }
        if closed {
            lane.closed = true;
        } else {
            transport::write_frame(&mut *lane.capture, &reply, 0)?;
            ensure(
                reply.get(..4) == Some(&self.xid.to_be_bytes()[..]),
                "reply XID differs from the call",
            )?;
        }
        let capture = lane.name;
        for &(id, offsets) in rows {
            self.marks.push(Mark {
                capture,
                id,
                step,
                xid: self.xid,
                offsets,
                back: false,
                closed,
            });
        }
        Ok((!closed).then_some(Sent { request, reply }))
    }

    /// Send any RPC message (an RPC-level call that is not a COMPOUND) and record it under `step`.
    pub(super) fn raw(
        &mut self,
        step: &'static str,
        rows: Rows<'_>,
        request: Vec<u8>,
    ) -> Result<Sent> {
        self.send(step, rows, request)
    }

    /// Answer a callback CALL as a client that accepts everything (RFC 8881 §19, §20), record both
    /// frames in the server's direction and queue it for `callback`.
    fn answer_stream(
        (capture, stream): (&mut File, &mut TcpStream),
        callbacks: &mut VecDeque<Pending>,
        (program, request): (u32, Vec<u8>),
    ) -> Result<()> {
        let reply = callback_reply(program, &request)?;
        transport::write_frame(capture, &request, BACK)?;
        transport::send_call(stream, &reply)?;
        transport::write_frame(capture, &reply, BACK)?;
        let xid = Xdr(&request).word()?;
        callbacks.push_back(Pending { xid, request });
        Ok(())
    }

    /// Claim the next callback the server sent (waiting for it when none has arrived) for the rows
    /// `step` answers, and return its CALL bytes.
    pub(super) fn callback(&mut self, step: &'static str, rows: Rows<'_>) -> Result<Vec<u8>> {
        let lane = self.lanes.get_mut(self.on).ok_or("no connection")?;
        ensure(
            !lane.closed,
            "a callback wait after the server closed the connection",
        )?;
        if self.callbacks.is_empty() {
            let stream = lane.fresh.as_mut().unwrap_or(&mut *lane.stream);
            let record = transport::record(&mut *stream)
                .map_err(|e| format!("{step}: no callback arrived: {e}"))?;
            ensure(
                record.get(4..8) == Some(&[0u8; 4][..]),
                "a reply where a callback was due",
            )?;
            Self::answer_stream(
                (&mut *lane.capture, &mut *stream),
                &mut self.callbacks,
                (self.program, record),
            )
            .map_err(|e| format!("{step}: {e}"))?;
        }
        let capture = lane.name;
        let Pending { xid, request } = self.callbacks.pop_front().ok_or("no callback")?;
        for &(id, offsets) in rows {
            self.marks.push(Mark {
                capture,
                id,
                step,
                xid,
                offsets,
                back: true,
                closed: false,
            });
        }
        Ok(request)
    }

    /// Write `evidence.json` into `dir`, once. The capture is complete only after this succeeds.
    #[cfg_attr(not(feature = "krb5i"), expect(unused_mut))]
    pub(super) fn finish(mut self, dir: &Path) -> Result<()> {
        // Destroy every context (RFC 2203 §5.4), recording each exchange, before the manifest names
        // the build: a server that keeps the context past the call is not what the capture shows.
        #[cfg(feature = "krb5i")]
        for (lane, contexts) in self.lanes.iter_mut().zip(self.contexts.iter_mut()) {
            for session in contexts.iter_mut() {
                self.xid = self.xid.checked_add(1).ok_or("XID exhausted")?;
                let stream = lane.fresh.as_mut().unwrap_or(&mut *lane.stream);
                let wire = session.protected(stream, self.xid, None)?;
                transport::write_frame(&mut *lane.capture, &wire.request, 0)?;
                transport::write_frame(&mut *lane.capture, &wire.reply, 0)?;
            }
        }
        let peer = match self.peer {
            Peer::Linux => "linux",
            Peer::GlideNfs => "glidenfs",
        };
        ensure(
            self.build.len() == 64 && self.build.bytes().all(|c| c.is_ascii_hexdigit()),
            "build hash",
        )?;
        let names: Vec<String> = self
            .lanes
            .iter()
            .map(|lane| format!("\"{}\"", lane.name))
            .collect();
        let mut text = format!(
            "{{\"case\":\"{}\",\"peer\":\"{peer}\",\"build_sha256\":\"{}\",\"captures\":[{}],\"rows\":[",
            token(self.case)?,
            self.build,
            names.join(",")
        );
        for (i, mark) in self.marks.iter().enumerate() {
            let offsets: Vec<String> = mark.offsets.iter().map(u64::to_string).collect();
            if i > 0 {
                text.push(',');
            }
            text.push_str(&format!(
                "{{\"id\":\"{}\",\"step\":\"{}\",\"capture\":\"{}\",\"xid\":{},\"offsets\":[{}]{}{}}}",
                token(mark.id)?,
                token(mark.step)?,
                token(mark.capture)?,
                mark.xid,
                offsets.join(","),
                if mark.back { ",\"back\":true" } else { "" },
                if mark.closed { ",\"closed\":true" } else { "" }
            ));
        }
        text.push_str("]}\n");
        for lane in self.lanes {
            lane.capture.flush().map_err(|e| e.to_string())?;
        }
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join("evidence.json"))
            .map_err(|e| e.to_string())?;
        out.write_all(text.as_bytes()).map_err(|e| e.to_string())
    }
}

/// The reply of a client that accepts a callback: CB_NULL succeeds, and every operation of a
/// CB_COMPOUND answers NFS4_OK, echoing CB_SEQUENCE (RFC 8881 §20.9.2). An operation this recorder does
/// not know is an error, never a guess.
fn callback_reply(program: u32, request: &[u8]) -> Result<Vec<u8>> {
    let mut call = Xdr(request);
    let xid = call.word()?;
    for (field, value) in [("CALL", 0), ("RPC version", 2)] {
        call.expect(field, value)?;
    }
    call.expect("callback program", program)?;
    call.expect("callback version", 1)?;
    let procedure = call.word()?;
    call.word()?; // credential flavor
    call.opaque(CB_FIELD_LIMIT)?;
    call.word()?; // verifier flavor
    call.opaque(CB_FIELD_LIMIT)?;
    let mut reply = Call::default();
    // REPLY, MSG_ACCEPTED, AUTH_NONE verifier, SUCCESS.
    reply.words(&[xid, 1, 0, 0, 0, 0]);
    match procedure {
        0 => call.end()?,
        1 => {
            call.opaque(CB_FIELD_LIMIT)?; // tag
            call.word()?; // minorversion
            call.word()?; // callback_ident
            let count = call.word()?;
            reply.words(&[0, 0, count]);
            for _ in 0..count {
                let op = call.word()?;
                reply.words(&[op, 0]);
                match op {
                    OP_CB_SEQUENCE => {
                        let session: [u8; 16] = call.fixed()?;
                        let (sequence, slot, highest) = (call.word()?, call.word()?, call.word()?);
                        call.boolean()?; // csa_cachethis
                        for _ in 0..call.word()? {
                            call.take(16)?; // rcl_sessionid
                            for _ in 0..call.word()? {
                                call.take(8)?; // rc_sequenceid and rc_slotid
                            }
                        }
                        reply.0.extend_from_slice(&session);
                        reply.words(&[sequence, slot, highest, highest]);
                    }
                    OP_CB_RECALL => {
                        call.take(16)?; // stateid
                        call.boolean()?;
                        call.opaque(CB_FIELD_LIMIT)?;
                    }
                    OP_CB_RECALL_SLOT => {
                        call.word()?;
                    }
                    other => return Err(format!("unexpected callback operation {other}")),
                }
            }
            call.end()?;
        }
        other => return Err(format!("unexpected callback procedure {other}")),
    }
    Ok(reply.0)
}

pub(super) fn ops(words: &[u32]) -> Call {
    let mut call = Call::default();
    call.words(words);
    call
}

pub(super) fn sequence(session: &Id, seq: u32, slot: u32, cache: bool) -> Call {
    let mut call = ops(&[53]);
    call.0.extend_from_slice(session);
    call.words(&[seq, slot, slot, u32::from(cache)]);
    call
}

pub(super) fn then(mut first: Call, second: &Call) -> Call {
    first.0.extend_from_slice(&second.0);
    first
}

pub(super) fn exchange_id(nonce: u64) -> Result<Call> {
    exchange_id_as(nonce, nonce)
}

/// EXCHANGE_ID for the client owned by `owner` that presents `verifier`: the same owner with another
/// verifier is a new incarnation of that client (RFC 8881 §18.35.3).
pub(super) fn exchange_id_as(owner: u64, verifier: u64) -> Result<Call> {
    let mut call = ops(&[42]);
    call.quad(verifier);
    call.opaque(format!("rows-{owner}").as_bytes())?;
    call.words(&[0, 0, 0]);
    Ok(call)
}

/// The fore channel sizes a recorded CREATE_SESSION offers (RFC 8881 §18.36.3): 1 MiB request and
/// response, 4 KiB cached reply.
const OFFERED_REQUEST: u32 = 1_048_576;
const OFFERED_CACHED: u32 = 4096;

pub(super) fn create_session(client: u64, seq: u32) -> Call {
    create_session_offering(
        client,
        seq,
        Offer {
            max_request: OFFERED_REQUEST,
            max_response: OFFERED_REQUEST,
            cached: OFFERED_CACHED,
        },
    )
}

/// The fore channel sizes a CREATE_SESSION offers (RFC 8881 §18.36.3); the server may lower each.
#[derive(Clone, Copy)]
pub(super) struct Offer {
    pub(super) max_request: u32,
    pub(super) max_response: u32,
    pub(super) cached: u32,
}

/// CREATE_SESSION offering `offer` as the fore channel's `ca_maxrequestsize`, `ca_maxresponsesize` and
/// `ca_maxresponsesize_cached`; a case that needs a limit its server would not choose offers it.
pub(super) fn create_session_offering(client: u64, seq: u32, offer: Offer) -> Call {
    let mut call = ops(&[43]);
    call.quad(client);
    // Fore channel: no pad, 16 ops, SLOTS slots, no RDMA IRD; back channel 4 KiB, 2 ops, 1 request;
    // no callback program; one AUTH_NONE parm.
    call.words(&[
        seq,
        0,
        0,
        offer.max_request,
        offer.max_response,
        offer.cached,
        16,
        SLOTS,
        0,
        0,
        4096,
        4096,
        0,
        2,
        1,
        0,
        0,
        1,
        0,
    ]);
    call
}

/// What CREATE_SESSION granted the fore channel (RFC 8881 §18.36.3). The server MAY lower each value
/// it was offered, so every large request or reply of a case is sized from these, never a constant.
#[derive(Clone, Copy)]
pub(super) struct Granted {
    /// `ca_maxrequestsize`: the whole RPC call, headers included, without record marking (§18.36.3).
    pub(super) max_request: u32,
    /// `ca_maxresponsesize`: the whole RPC reply, headers included.
    pub(super) max_response: u32,
}

/// Bytes of the RPC call header and COMPOUND header the recorder puts before the operations.
pub(super) fn call_header_len() -> Result<usize> {
    Ok(compound(1)?.0.len())
}

/// The bytes of data (a multiple of four, so XDR adds no padding) a request made of `others` can carry
/// before the whole call is `limit` bytes. `others` holds the operations with the data field empty.
pub(super) fn data_fitting(limit: u32, others: &Call) -> Result<usize> {
    let used = call_header_len()? + others.0.len();
    let limit = usize::try_from(limit).map_err(|e| e.to_string())?;
    Ok(limit
        .checked_sub(used)
        .ok_or("limit below the empty call")?
        & !3)
}

/// Bytes of an accepted RPC reply and COMPOUND result header (AUTH_NONE verifier, empty tag), then
/// SEQUENCE (op, status and the 36-byte body), PUTFH (op, status) and READ's op, status, eof and
/// data length: what precedes the data of `SEQUENCE, PUTFH, READ` (RFC 5531 §9, RFC 8881 §18.46.2,
/// §18.22.2).
pub(super) const READ_REPLY_FIXED: u32 = 24 + 12 + 44 + 8 + 16;

/// Skip the RPC accepted-reply header, check the COMPOUND status word and return what follows the
/// operation count. The decoder in rowev.py judges every status; this only feeds later requests.
pub(super) fn compound_results(reply: &[u8]) -> Result<Xdr<'_>> {
    let mut res = Xdr(reply);
    res.word()?;
    for (field, value) in [
        ("REPLY", 1),
        ("ACCEPTED", 0),
        ("verifier", 0),
        ("length", 0),
        ("SUCCESS", 0),
    ] {
        res.expect(field, value)?;
    }
    res.word()?; // COMPOUND status
    res.opaque(256)?; // tag
    res.word()?; // count
    Ok(res)
}

pub(super) fn setup(rec: &mut Recorder<'_>, nonce: u64, rows: Rows<'_>) -> Result<(u64, u32)> {
    let sent = rec.call("exchange-id", rows, 1, &exchange_id(nonce)?)?;
    let mut res = compound_results(&sent.reply)?;
    res.op(42)?;
    Ok((res.quad()?, res.word()?))
}

/// Read the server's lease from the root's `lease_time` (recorded as step `lease-time` with `rows`, and
/// renewing the lease). Returns the lease in seconds.
pub(super) fn read_lease(
    rec: &mut Recorder<'_>,
    session: &Id,
    seq: u32,
    rows: Rows<'_>,
) -> Result<u32> {
    let mut attribute = ops(&[OP_GETATTR]);
    attribute.words(&[1, LEASE_TIME_BIT]);
    let call = then(
        then(sequence(session, seq, 0, false), &ops(&[OP_PUTROOTFH])),
        &attribute,
    );
    let sent = rec.call("lease-time", rows, 3, &call)?;
    let mut res = compound_results(&sent.reply)?;
    res.op(53)?;
    res.take(super::commit_rows::SEQUENCE_BODY)?;
    res.op(OP_PUTROOTFH)?;
    res.op(OP_GETATTR)?;
    ensure(res.word()? == 1, "lease_time bitmap length")?;
    ensure(res.word()? == LEASE_TIME_BIT, "lease_time not returned")?;
    let value = res.opaque(4)?;
    let lease = u32::from_be_bytes(value.try_into().map_err(|_| "lease_time is one word")?);
    ensure(lease > 0, "zero lease")?;
    Ok(lease)
}

/// Read the lease (which renews it), then wait until that lease and a margin have passed with no
/// request. Each peer waits its own configured lease. Returns the lease in seconds.
pub(super) fn wait_lease(rec: &mut Recorder<'_>, session: &Id, seq: u32) -> Result<u32> {
    let lease = read_lease(rec, session, seq, &[])?;
    std::thread::sleep(std::time::Duration::from_secs(
        u64::from(lease) + LEASE_SLACK_SECS,
    ));
    Ok(lease)
}

pub(super) fn open_session(
    rec: &mut Recorder<'_>,
    client: u64,
    first: u32,
    rows: Rows<'_>,
) -> Result<Id> {
    open_session_sized(rec, client, first, rows).map(|(id, _)| id)
}

/// `open_session`, also returning what the server granted the fore channel.
pub(super) fn open_session_sized(
    rec: &mut Recorder<'_>,
    client: u64,
    first: u32,
    rows: Rows<'_>,
) -> Result<(Id, Granted)> {
    let sent = rec.call("create-session", rows, 1, &create_session(client, first))?;
    granted(&sent.reply)
}

/// `open_session` offering the fore channel sizes `offer` (a case with many live sessions offers small ones, so
/// a server that bounds the memory its sessions hold is not asked for more than a slot each needs).
pub(super) fn open_session_offering(
    rec: &mut Recorder<'_>,
    (client, first): (u64, u32),
    offer: Offer,
) -> Result<Id> {
    let call = create_session_offering(client, first, offer);
    let sent = rec.call("create-session", &[], 1, &call)?;
    granted(&sent.reply).map(|(id, _)| id)
}

/// The session id and fore channel sizes of a successful CREATE_SESSION reply.
pub(super) fn granted(reply: &[u8]) -> Result<(Id, Granted)> {
    let mut res = compound_results(reply)?;
    res.op(43)?;
    let session = res.fixed()?;
    res.word()?; // csr_sequence
    res.word()?; // csr_flags
    res.word()?; // ca_headerpadsize
    let sizes = Granted {
        max_request: res.word()?,
        max_response: res.word()?,
    };
    Ok((session, sizes))
}

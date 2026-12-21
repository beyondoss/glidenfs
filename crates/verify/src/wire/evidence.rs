//! Row evidence recorder. A paired case runs one COMPOUND sequence against Linux nfsd and GlideNFS
//! through this type. It writes the capture (`client.wire`, transport.rs framing) and `evidence.json`,
//! which names the audit rows each exchange answers, their Duvet offsets and the build hash.
//! `verify/duvet/rowev.py` decides the rows from those bytes alone; this code never judges an outcome.
//! See verify/EVIDENCE.md.
use super::*;
use std::fs::{File, OpenOptions};
use std::path::Path;

/// Slots a recorded session offers; a case that needs a slot beyond the table uses a larger index.
pub(super) const SLOTS: u32 = 4;
pub(super) const OP_PUTROOTFH: u32 = 24;

/// The capture file a recorder writes next to `evidence.json`.
pub(super) const CAPTURE: &str = "client.wire";
/// The capture of the second export's connection.
pub(super) const CAPTURE_B: &str = "client-b.wire";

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
}

struct Lane<'a> {
    stream: &'a mut TcpStream,
    capture: &'a mut File,
    name: &'static str,
}

pub(super) struct Recorder<'a> {
    lanes: Vec<Lane<'a>>,
    on: usize,
    case: &'static str,
    peer: Peer,
    build: String,
    xid: u32,
    marks: Vec<Mark>,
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
                capture,
                name: CAPTURE,
            }],
            on: 0,
            case,
            peer,
            build: build.to_owned(),
            xid: 0,
            marks: Vec::new(),
        }
    }

    /// Add the connection to export B. Every later call goes to the export last chosen with `to`.
    pub(super) fn with_export_b(
        mut self,
        (stream, capture): (&'a mut TcpStream, &'a mut File),
    ) -> Self {
        self.lanes.push(Lane {
            stream,
            capture,
            name: CAPTURE_B,
        });
        self
    }

    /// Send the next calls to `export` (the first export until this is called).
    pub(super) fn to(&mut self, export: Export) -> Result<()> {
        self.on = match export {
            Export::A => 0,
            Export::B => 1,
        };
        ensure(self.on < self.lanes.len(), "export B has no connection")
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

    fn send(&mut self, step: &'static str, rows: Rows<'_>, mut request: Vec<u8>) -> Result<Sent> {
        self.xid = self.xid.checked_add(1).ok_or("XID exhausted")?;
        request
            .get_mut(..4)
            .ok_or("missing XID")?
            .copy_from_slice(&self.xid.to_be_bytes());
        let lane = self.lanes.get_mut(self.on).ok_or("no connection")?;
        transport::write_frame(&mut *lane.capture, &request, 0)?;
        transport::send_call(lane.stream, &request).map_err(|e| format!("{step}: {e}"))?;
        let reply = transport::record(&mut *lane.stream).map_err(|e| format!("{step}: {e}"))?;
        transport::write_frame(&mut *lane.capture, &reply, 0)?;
        let capture = lane.name;
        ensure(
            reply.get(..4) == Some(&self.xid.to_be_bytes()[..]),
            "reply XID differs from the call",
        )?;
        for &(id, offsets) in rows {
            self.marks.push(Mark {
                capture,
                id,
                step,
                xid: self.xid,
                offsets,
            });
        }
        Ok(Sent { request, reply })
    }

    /// Write `evidence.json` into `dir`, once. The capture is complete only after this succeeds.
    pub(super) fn finish(self, dir: &Path) -> Result<()> {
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
                "{{\"id\":\"{}\",\"step\":\"{}\",\"capture\":\"{}\",\"xid\":{},\"offsets\":[{}]}}",
                token(mark.id)?,
                token(mark.step)?,
                token(mark.capture)?,
                mark.xid,
                offsets.join(",")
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
    let mut call = ops(&[42]);
    call.quad(nonce);
    call.opaque(format!("rows-{nonce}").as_bytes())?;
    call.words(&[0, 0, 0]);
    Ok(call)
}

pub(super) fn create_session(client: u64, seq: u32) -> Call {
    let mut call = ops(&[43]);
    call.quad(client);
    // Fore channel: no pad, 1 MiB request and response, 4 KiB cached reply, 16 ops, SLOTS slots, no
    // RDMA IRD; back channel 4 KiB, 2 ops, 1 request; no callback program; one AUTH_NONE parm.
    call.words(&[
        seq, 0, 0, 1_048_576, 1_048_576, 4096, 16, SLOTS, 0, 0, 4096, 4096, 0, 2, 1, 0, 0, 1, 0,
    ]);
    call
}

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

pub(super) fn open_session(
    rec: &mut Recorder<'_>,
    client: u64,
    first: u32,
    rows: Rows<'_>,
) -> Result<Id> {
    let sent = rec.call("create-session", rows, 1, &create_session(client, first))?;
    let mut res = compound_results(&sent.reply)?;
    res.op(43)?;
    res.fixed()
}

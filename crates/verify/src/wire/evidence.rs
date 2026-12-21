//! Row evidence recorder. A paired case runs one COMPOUND sequence against Linux nfsd and GlideNFS
//! through this type. It writes the capture (`client.wire`, transport.rs framing) and `evidence.json`,
//! which names the audit rows each exchange answers, their Duvet offsets and the build hash.
//! `verify/duvet/rowev.py` decides the rows from those bytes alone; this code never judges an outcome.
//! See verify/EVIDENCE.md.
use super::*;
use std::fs::{File, OpenOptions};
use std::path::Path;

/// The capture file a recorder writes next to `evidence.json`.
pub(crate) const CAPTURE: &str = "client.wire";

/// Audit rows an exchange answers: `(row id, Duvet offsets)`.
pub(crate) type Rows<'r> = &'r [(&'static str, &'static [u64])];

pub(crate) struct Sent {
    pub(crate) xid: u32,
    pub(crate) request: Vec<u8>,
    pub(crate) reply: Vec<u8>,
}

struct Mark {
    id: &'static str,
    step: &'static str,
    xid: u32,
    offsets: &'static [u64],
}

pub(crate) struct Recorder<'a> {
    stream: &'a mut TcpStream,
    capture: &'a mut File,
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
    pub(crate) fn new(
        (stream, capture): (&'a mut TcpStream, &'a mut File),
        case: &'static str,
        peer: Peer,
        build: &str,
    ) -> Self {
        Self {
            stream,
            capture,
            case,
            peer,
            build: build.to_owned(),
            xid: 0,
            marks: Vec::new(),
        }
    }

    /// Send `COMPOUND(minorversion 1, ops)`, record both frames and the rows `step` answers.
    pub(crate) fn call(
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

    /// Send an earlier request again under a new XID (RFC 8881 §2.10.6.1: a retransmission).
    pub(crate) fn resend(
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
        transport::write_frame(&mut *self.capture, &request, 0)?;
        transport::send_call(self.stream, &request)?;
        let reply = transport::record(&mut *self.stream)?;
        transport::write_frame(&mut *self.capture, &reply, 0)?;
        ensure(
            reply.get(..4) == Some(&self.xid.to_be_bytes()[..]),
            "reply XID differs from the call",
        )?;
        for &(id, offsets) in rows {
            self.marks.push(Mark {
                id,
                step,
                xid: self.xid,
                offsets,
            });
        }
        Ok(Sent {
            xid: self.xid,
            request,
            reply,
        })
    }

    /// Write `evidence.json` into `dir`, once. The capture is complete only after this succeeds.
    pub(crate) fn finish(self, dir: &Path) -> Result<()> {
        let peer = match self.peer {
            Peer::Linux => "linux",
            Peer::GlideNfs => "glidenfs",
        };
        ensure(
            self.build.len() == 64 && self.build.bytes().all(|c| c.is_ascii_hexdigit()),
            "build hash",
        )?;
        let mut text = format!(
            "{{\"case\":\"{}\",\"peer\":\"{peer}\",\"build_sha256\":\"{}\",\"captures\":[\"{CAPTURE}\"],\"rows\":[",
            token(self.case)?,
            self.build
        );
        for (i, mark) in self.marks.iter().enumerate() {
            let offsets: Vec<String> = mark.offsets.iter().map(u64::to_string).collect();
            if i > 0 {
                text.push(',');
            }
            text.push_str(&format!(
                "{{\"id\":\"{}\",\"step\":\"{}\",\"capture\":\"{CAPTURE}\",\"xid\":{},\"offsets\":[{}]}}",
                token(mark.id)?,
                token(mark.step)?,
                mark.xid,
                offsets.join(",")
            ));
        }
        text.push_str("]}\n");
        self.capture.flush().map_err(|e| e.to_string())?;
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join("evidence.json"))
            .map_err(|e| e.to_string())?;
        out.write_all(text.as_bytes()).map_err(|e| e.to_string())
    }
}

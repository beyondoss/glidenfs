//! Cross-export attacks on Kerberos listeners over real TCP and a real
//! RPCSEC_GSS client (verify/isolation-design.md T1.3, T1.4). Run under
//! `verify/kerberos.sh`; without the realm no listener starts and the tests
//! fail.
#![cfg(feature = "krb5i")]

mod support;

use std::{
    io::{BufRead, BufReader, Error, Read, Result, Write},
    net::TcpStream,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::atomic::Ordering,
    time::Duration,
};
use support::{STOP, Signed, eventually, free_port, fresh_root, record, send, start};

/// What a server sends for one call on a fresh connection to `port`: the
/// reply record, or nothing when the connection is closed unanswered.
fn probe(port: u16, call: &[u8]) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(1)))?;
    let len = u32::try_from(call.len()).map_err(Error::other)?;
    stream.write_all(&(0x8000_0000 | len).to_be_bytes())?;
    stream.write_all(call)?;
    let mut reply = Vec::new();
    // A refusal is a reject record, or a close or reset with no bytes.
    let _ = stream.read_to_end(&mut reply);
    Ok(reply)
}

/// T1.3 (M1): a context handle minted on A, with the context's own keys,
/// is replayed on B. B answers exactly as it answers a handle nobody ever
/// minted (RFC 2203 section 5.3.3.3 gives no oracle for another export's
/// contexts), and neither export's contexts are disturbed (liveness).
#[test]
fn a_context_handle_minted_on_one_export_is_rejected_on_another() -> Result<()> {
    let (pa, pb) = (free_port()?, free_port()?);
    let server = start("krb5-handle-replay", &[pa, pb])?;
    let work = || -> Result<()> {
        let mut on_a = eventually(pa, Duration::from_secs(10))?;
        let replayed = Signed::null_call(&mut on_a.ctx, &on_a.handle, 3)?;
        let unknown = Signed::null_call(&mut on_a.ctx, &[0x5a; 16], 3)?;
        let (foreign, never) = (probe(pb, &replayed)?, probe(pb, &unknown)?);
        assert!(
            foreign == never,
            "B told an A handle from an unminted one: {foreign:?} vs {never:?}"
        );
        // Not accepted: an accepted reply has the (xid, REPLY, MSG_ACCEPTED,
        // verifier flavor, length 0 or more) shape with accept_stat SUCCESS.
        assert_ne!(foreign.get(8..12), Some(&[0, 0, 0, 0][..]), "B accepted it");
        // Neither export lost a context: A still serves, B still admits.
        on_a.null(3)?;
        eventually(pb, Duration::from_secs(10))?.null(3)?;
        Ok(())
    };
    let result = work();
    STOP.store(true, Ordering::Release);
    server
        .join()
        .map_err(|_| Error::other("server thread panicked"))??;
    result
}

/// A server process whose controller pipe the test holds.
struct Controlled {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Controlled {
    fn start(ports: &[u16]) -> Result<Self> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_glidenfs"));
        command.args(["--krb5i", "nfs/localhost@GLIDENFS.TEST", "--control-stdin"]);
        for (n, port) in ports.iter().enumerate() {
            let root = fresh_root(&format!("krb5-revoke-{n}"))?;
            command.arg("127.0.0.1").arg(port.to_string());
            command.arg(root).arg("alice@GLIDENFS.TEST");
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| Error::other("stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| Error::other("stdout"))?;
        let mut server = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        };
        server.expect("READY")?;
        Ok(server)
    }

    fn expect(&mut self, line: &str) -> Result<()> {
        let mut got = String::new();
        self.stdout.read_line(&mut got)?;
        if got.trim_end() == line {
            Ok(())
        } else {
            Err(Error::other(format!("expected {line:?}, got {got:?}")))
        }
    }

    fn revoke(&mut self, port: u16) -> Result<()> {
        writeln!(self.stdin, "REVOKE {port}")?;
        self.stdin.flush()?;
        self.expect(&format!("REVOKED {port}"))
    }
}

impl Drop for Controlled {
    fn drop(&mut self) {
        // Only the process this test started.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// T1.4 (M5): export A is revoked while an authenticated connection is
/// mid-pipeline. Calls admitted before the revoke complete; the next call
/// gets no reply and A admits no new context. B, granted the same principal,
/// keeps serving its open connection and new ones (liveness).
#[test]
fn revoking_one_export_cuts_off_its_open_connection_and_leaves_the_other() -> Result<()> {
    let (pa, pb) = (free_port()?, free_port()?);
    let mut server = Controlled::start(&[pa, pb])?;
    let mut on_a = eventually(pa, Duration::from_secs(10))?;
    let mut on_b = eventually(pb, Duration::from_secs(10))?;
    // A second admitted connection, which will send an RPC REPLY record.
    let mut replier = eventually(pa, Duration::from_secs(10))?;
    // Mid-pipeline: three calls sent back to back, replies not yet read.
    for seq in 3..6 {
        on_a.send_null(seq)?;
    }
    for seq in 3..6 {
        on_a.read_null(seq)?;
    }
    server.revoke(pa)?;
    // The very next call on the open connection is refused.
    on_a.send_null(6).ok();
    assert!(on_a.read_null(6).is_err(), "A answered after the revoke");
    assert!(
        Signed::connect(pa).is_err(),
        "A admitted a new context after the revoke"
    );
    // RFC 5531 section 9: a REPLY record (msg_type 1) carries no call, so it
    // never meets the revocation check; the connection is still closed and
    // nothing is written back.
    send(
        &mut replier.stream,
        &[9, 1, 0, 0, 0].map(u32::to_be_bytes).concat(),
    )?;
    assert!(
        record(&mut replier.stream).is_err(),
        "a revoked connection answered a REPLY record"
    );
    // B is untouched.
    on_b.null(3)?;
    eventually(pb, Duration::from_secs(10))?.null(3)?;
    Ok(())
}

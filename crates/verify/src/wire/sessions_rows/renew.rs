//! A client that uses its session at half-lease intervals still has its session after two leases (RFC 8881
//! §2.10.2.2, §18.46.3). Each peer runs its own lease (Linux 12 s, GlideNFS 90 s), read from the server first.
//! `verify/evidence/sessions.toml` decides the rows from the capture.
use super::*;
use crate::wire::evidence::read_lease;
use std::time::Duration;

/// Requests the client sends between the first lease read and the last check, each half a lease apart: two
/// leases pass in all.
const RENEWALS: u32 = 4;
const RENEWAL_STEPS: [&str; RENEWALS as usize] = ["renew-1", "renew-2", "renew-3", "renew-4"];

pub(crate) fn check(
    case: &'static str,
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build);
    let (client, first) = setup(&mut rec, nonce, &[])?;
    let session = open_session(&mut rec, client, first, &[])?;
    let lease = read_lease(&mut rec, &session, 1, &[])?;
    let mut serial = 1;
    for name in RENEWAL_STEPS {
        std::thread::sleep(Duration::from_secs(u64::from(lease) / 2));
        serial += 1;
        step(
            &mut rec,
            name,
            &[],
            1,
            &sequence(&session, serial, 0, false),
        )?;
    }
    serial += 1;
    step(
        &mut rec,
        "after-two-leases",
        &[SS9, SQ7],
        1,
        &sequence(&session, serial, 0, false),
    )?;
    rec.finish(dir)
}

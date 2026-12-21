//! Sessions rows decided by the channel sizes CREATE_SESSION grants (RFC 8881 §18.36.3, §2.10.6.4). Every
//! large request and reply is sized from what the server granted, never from a constant: a request that
//! fills `ca_maxrequestsize` exactly, a request one word over it, and a READ whose reply a small session
//! cannot hold or cache. `verify/evidence/sessions.toml` decides each row from the capture.
use super::*;
use crate::wire::commit_rows::{locate, putfh};
use crate::wire::evidence::{
    Offer, create_session_offering, data_fitting, granted, open_session_sized,
};
use crate::wire::io_recovery_rows::{ANONYMOUS, UNSTABLE4, read, write};

/// What the small session offers as `ca_maxrequestsize` (below the 69,632 bytes a transport takes, so the
/// session enforces it), `ca_maxresponsesize` and `ca_maxresponsesize_cached`: a READ of `READ_COUNT`
/// bytes cannot fit the second or be cached in the third.
const SMALL_REQUEST: u32 = 65_536;
const SMALL_RESPONSE: u32 = 8192;
const SMALL_CACHED: u32 = 1024;
const READ_COUNT: u32 = 65_536;
/// One XDR word beyond a request that exactly fills `ca_maxrequestsize`.
const OVER_BY: usize = 4;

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
    let (session, sizes) = open_session_sized(&mut rec, client, first, &[CS4])?;
    let mut seq = 0;
    let mut next = |cache: bool| {
        seq += 1;
        sequence(&session, seq, 0, cache)
    };
    let (_, file) = locate(&mut rec, &mut next)?;

    // A WRITE of zeros (the fixture file stays byte-identical) that makes the whole call exactly
    // ca_maxrequestsize bytes: the session accepts what it granted (§18.36.3 "ca_maxrequestsize").
    let probe = then(
        then(sequence(&session, 0, 0, false), &putfh(&file)?),
        &write(&ANONYMOUS, 0, UNSTABLE4, &[])?,
    );
    let fit = data_fitting(sizes.max_request, &probe)?;
    let at_max = then(
        then(next(false), &putfh(&file)?),
        &write(&ANONYMOUS, 0, UNSTABLE4, &vec![0; fit])?,
    );
    step(&mut rec, "request-at-max", &[CS4], 3, &at_max)?;

    // A second session that offers less than the transport takes, so the request limit is the server's
    // to enforce: a READ reply that cannot fit or be cached (§2.10.6.4), and a request one word over.
    let sent = rec.call(
        "create-session-small",
        &[SL29, SL30],
        1,
        &create_session_offering(
            client,
            first.wrapping_add(1),
            Offer {
                max_request: SMALL_REQUEST,
                max_response: SMALL_RESPONSE,
                cached: SMALL_CACHED,
            },
        ),
    )?;
    let (small, small_sizes) = granted(&sent.reply)?;
    let read_all = then(putfh(&file)?, &read(&ANONYMOUS, 0, READ_COUNT));
    step(
        &mut rec,
        "read-exceeds-response",
        &[SL29],
        3,
        &then(sequence(&small, 1, 0, false), &read_all),
    )?;
    let uncacheable = rec.call(
        "read-exceeds-cache",
        &[SL30],
        3,
        &then(sequence(&small, 2, 0, true), &read_all),
    )?;
    rec.resend("read-exceeds-cache-replay", &[SL30], &uncacheable.request)?;
    let probe = then(
        then(sequence(&small, 0, 0, false), &putfh(&file)?),
        &write(&ANONYMOUS, 0, UNSTABLE4, &[])?,
    );
    let small_fit = data_fitting(small_sizes.max_request, &probe)?;
    let write_small = |seq, extra| -> Result<Call> {
        Ok(then(
            then(sequence(&small, seq, 0, false), &putfh(&file)?),
            &write(&ANONYMOUS, 0, UNSTABLE4, &vec![0; small_fit + extra])?,
        ))
    };
    step(
        &mut rec,
        "request-at-max-small",
        &[CS4],
        3,
        &write_small(3, 0)?,
    )?;
    step(
        &mut rec,
        "request-over-max-small",
        &[CS4, SL28],
        3,
        &write_small(4, OVER_BY)?,
    )?;

    // One word more than the transport's own limit, which the session granted as its maximum: RFC 8881
    // §2.10.6.4 asks for REQ_TOO_BIG; a server that closes the connection is recorded as closed. Last,
    // because nothing can follow on a closed connection.
    let over = then(
        then(next(false), &putfh(&file)?),
        &write(&ANONYMOUS, 0, UNSTABLE4, &vec![0; fit + OVER_BY])?,
    );
    rec.call_or_closed("request-over-max", &[SL28], 3, &over)?;
    rec.finish(dir)
}

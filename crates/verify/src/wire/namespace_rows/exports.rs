//! Namespace rows that need two exports (RFC 8881 §15.1.2.1, §18.9.3): a filehandle minted by export A
//! is not a filehandle of export B, so it neither resolves there nor links across. GlideNFS serves each
//! export as its own server; Linux's one nfsd gives both exports one handle space, which the table declares.
use super::*;
use crate::wire::evidence::{Export, create_session, exchange_id};

/// Keeps export B's client owner apart from export A's.
const EXPORT_B_SALT: u64 = 0x6e73_2d62;

/// EXCHANGE_ID, CREATE_SESSION and RECLAIM_COMPLETE on export B; returns the session as a `Walk` needs it.
fn session_on_b(rec: &mut Recorder<'_>, nonce: u64) -> Result<Id> {
    rec.to(Export::B)?;
    let sent = rec.call(
        "exchange-id-b",
        &[],
        1,
        &exchange_id(nonce ^ EXPORT_B_SALT)?,
    )?;
    let mut res = crate::wire::evidence::compound_results(&sent.reply)?;
    res.op(42)?;
    let (client, first) = (res.quad()?, res.word()?);
    let sent = rec.call("create-session-b", &[], 1, &create_session(client, first))?;
    let mut res = crate::wire::evidence::compound_results(&sent.reply)?;
    res.op(43)?;
    res.fixed()
}

/// The handle at `names` below the root of the export `rec` talks to (Linux serves export B below `b`).
fn handle_at(
    w: &mut Walk<'_, '_>,
    step: &'static str,
    below: Option<&str>,
    names: &[&str],
) -> Result<Vec<u8>> {
    let mut walk = ops(&[OP_PUTROOTFH]);
    let mut middle = vec![OP_PUTROOTFH];
    for name in below.into_iter().chain(names.iter().copied()) {
        walk = then(walk, &lookup(name)?);
        middle.push(OP_LOOKUP);
    }
    walk = then(walk, &ops(&[OP_GETFH]));
    let count = u32::try_from(middle.len() + 2).map_err(|e| e.to_string())?;
    w.seq += 1;
    let call = then(sequence(&w.session, w.seq, 0, false), &walk);
    let sent = w.rec.call(step, &[], count, &call)?;
    handle_after(&sent, &middle)
}

pub(crate) fn run(
    [(mut stream, mut capture), (mut stream_b, mut capture_b)]: [(TcpStream, std::fs::File); 2],
    case: &'static str,
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build)
        .with_export_b((&mut stream_b, &mut capture_b));
    let (client, first) = setup(&mut rec, nonce, &[])?;
    let session_a = open_session(&mut rec, client, first, &[])?;
    let mut w = Walk {
        rec: &mut rec,
        session: session_a,
        seq: 0,
    };
    let mut reclaim = ops(&[OP_RECLAIM_COMPLETE]);
    reclaim.words(&[0]);
    w.go("reclaim-complete", &[], &[&reclaim])?;
    let file_a = handle_at(&mut w, "walk-a", None, &["v000", "d000", "item"])?;
    let session_b = session_on_b(w.rec, nonce)?;
    let (session_a, seq_a) = (std::mem::replace(&mut w.session, session_b), w.seq);
    w.seq = 0;
    w.go("reclaim-complete-b", &[], &[&reclaim])?;
    let below = matches!(peer, Peer::Linux).then_some("b");
    let file_b = handle_at(&mut w, "walk-b", below, &["v000", "d000", "item"])?;
    let dir_b = handle_at(&mut w, "walk-dir-b", below, &["v000", "d000"])?;

    // Export A's handle on export B: GlideNFS, which serves each export as its own server, refuses it.
    let (in_a, in_b, in_dir_b) = (putfh(&file_a)?, putfh(&file_b)?, putfh(&dir_b)?);
    w.go(
        "foreign-handle-b",
        &[NF30],
        &[&in_a, &getattr(&[ATTR_TYPE])],
    )?;
    let link = named(OP_LINK, b"ns-xlink")?;
    let savefh = ops(&[OP_SAVEFH]);
    w.go("link-across", &[NL28], &[&in_a, &savefh, &in_dir_b, &link])?;
    // And the reverse, on export A.
    w.rec.to(Export::A)?;
    w.session = session_a;
    w.seq = seq_a;
    w.go(
        "foreign-handle-a",
        &[NF30],
        &[&in_b, &getattr(&[ATTR_TYPE])],
    )?;
    rec.finish(dir)
}

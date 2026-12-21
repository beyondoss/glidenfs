//! Namespace rows decided across a server restart (RFC 8881 §4.2.2, §5.8.1.4): a filehandle made before the
//! restart is accepted after it and names the same object, and a `change` value is not repeated for a different
//! state. The case works in a directory it creates inside the export and removes again.
use super::scratch::make_file;
use super::*;
use crate::wire::evidence::{Control, open_session};

/// `change` (attribute 3) and `fileid` (attribute 20), word 0 of a bitmap.
const CHANGE_AND_FILEID: u32 = (1 << 3) | (1 << 20);
const MODE_GROUP_READ: u32 = 0o640;
const MODE_OWNER_ONLY: u32 = 0o600;
const WORK: &str = "rs";
const FILE: &str = "rs-f";

pub(crate) fn run(
    case: &'static str,
    (mut stream, mut capture): (TcpStream, std::fs::File),
    nonce: u64,
    peer: Peer,
    build: &str,
    dir: &Path,
    control: Control<'_>,
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build).controlled(control);
    let (client, first) = setup(&mut rec, nonce, &[])?;
    let session = open_session(&mut rec, client, first, &[])?;
    let mut w = Walk {
        rec: &mut rec,
        session,
        seq: 0,
    };
    let mut reclaim = ops(&[OP_RECLAIM_COMPLETE]);
    reclaim.words(&[0]);
    w.go("reclaim-complete", &[], &[&reclaim])?;
    let (root, getfh) = (ops(&[OP_PUTROOTFH]), ops(&[OP_GETFH]));
    let walk = [&root, &lookup("v000")?, &lookup("d000")?, &getfh];
    let sent = w.go("walk-dir", &[], &walk)?;
    let in_dir = putfh(&handle_after(&sent, &[OP_PUTROOTFH, OP_LOOKUP, OP_LOOKUP])?)?;
    let sent = w.go("mkdir", &[], &[&in_dir, &create_dir(WORK)?, &getfh])?;
    let in_work = putfh(&handle_after(&sent, &[22, OP_CREATE])?)?;
    make_file(&mut w, client, &in_work, ("open-f", "close-f"), &[], FILE)?;
    let sent = w.go("lookup-f", &[NF11], &[&in_work, &lookup(FILE)?, &getfh])?;
    let in_file = putfh(&handle_after(&sent, &[22, OP_LOOKUP])?)?;

    let mode = [0, ATTR_MODE_WORD1];
    let values = getattr(&[CHANGE_AND_FILEID]);
    w.go("change-1", &[NF11, NA14B], &[&in_file, &values])?;
    w.go(
        "mutate-1",
        &[],
        &[&in_file, &setattr(&mode, &[MODE_GROUP_READ])?],
    )?;
    w.go("change-2", &[NA14B], &[&in_file, &values])?;

    w.rec.restart()?;
    let (client, first) = setup(w.rec, nonce, &[])?;
    w.session = open_session(w.rec, client, first, &[])?;
    w.seq = 0;
    w.go("reclaim-complete-after", &[], &[&reclaim])?;
    w.go("persist-getattr", &[NF11], &[&in_file, &values])?;
    w.go(
        "persist-lookup",
        &[NF11],
        &[&in_work, &lookup(FILE)?, &getfh],
    )?;
    w.go(
        "mutate-2",
        &[],
        &[&in_file, &setattr(&mode, &[MODE_OWNER_ONLY])?],
    )?;
    w.go("change-3", &[NA14B], &[&in_file, &values])?;

    w.go("remove-f", &[], &[&in_work, &remove(FILE)?])?;
    w.go("remove-work", &[], &[&in_dir, &remove(WORK)?])?;
    rec.finish(dir)
}

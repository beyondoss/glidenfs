//! Stop after the acknowledged operation. No replay, CLOSE or teardown.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cut {
    FileSync,
    Commit,
    RangeCommit,
    EofCommit,
    Create,
    Fifo,
    Socket,
    Rename,
    Remove,
    AfterLoad,
    GroupCommit,
    FirstCommit,
    AfterMount,
}

pub(crate) fn acknowledge(
    stream: &mut TcpStream,
    capture: &mut impl Write,
    nonce: u64,
    cut: Cut,
) -> Result<Report> {
    ensure(
        !matches!(
            cut,
            Cut::AfterLoad | Cut::AfterMount | Cut::GroupCommit | Cut::FirstCommit
        ),
        "expected a single-session cut",
    )?;
    let mut trace = Trace::new(Channel::Live { stream, capture }, nonce, "case".into());
    let (client, owner, dir) = trace.setup()?;
    trace.check_replays = false;
    if cut == Cut::Rename {
        let req = trace.rename_request(&dir, "item", "moved")?;
        let reply = trace.rpc(req)?;
        trace.rename_result(&reply, None)?;
    } else if cut == Cut::Remove {
        trace.remove(&dir, "item")?;
    } else if cut == Cut::Create {
        trace.open(&dir, client, &owner, "newcase", true, None)?;
    } else if matches!(cut, Cut::Fifo | Cut::Socket) {
        let kind = if cut == Cut::Fifo { 7 } else { 6 };
        let mut req = trace.sequence("CREATE special", 3, true)?;
        req.args.putfh(&dir)?;
        req.args.words(&[6, kind]);
        req.args.opaque(b"special")?;
        req.args.words(&[2, 0, 2, 4, 0o666]);
        let reply = trace.rpc(req)?;
        let mut res = Xdr(&reply);
        res.op(22)?;
        res.op(6)?;
        trace.change(&mut res, true)?;
        let words = res.word()?;
        ensure(
            matches!(words, 2 | 3)
                && res.word()? == 0
                && res.word()? == 2
                && (words == 2 || res.word()? == 0),
            "wrong special CREATE attrset",
        )?;
        res.end()?;
    } else {
        let file = trace.open(&dir, client, &owner, "data", false, None)?;
        if matches!(cut, Cut::RangeCommit | Cut::EofCommit) {
            // A gap and an unaligned extension exercise size as well as data.
            let start = FILE + 37;
            let mut payload = [0x5a; BLOCK];
            payload[..8].copy_from_slice(&nonce.to_be_bytes());
            ensure(
                trace.write_payload(&file, start, 1, &payload)? == 0,
                "range cut requires UNSTABLE4",
            )?;
            trace.report.data.resize(start, 0);
            trace.report.data.extend_from_slice(&payload);
            let count = if cut == Cut::RangeCommit {
                size(BLOCK)?
            } else {
                0
            };
            let verifier = trace.verifier.ok_or("missing WRITE verifier")?;
            trace.commit_range(&file.handle, u64::from(size(start)?), count, verifier)?;
            return Ok(trace.report);
        }
        let phase = if cut == Cut::Commit { 1 } else { 2 };
        let seed = u32::try_from(nonce & u64::from(u32::MAX)).map_err(|_| "bad seed")?;
        let bytes = trace.write(&file, seed, BLOCK, phase)?;
        trace.update(BLOCK, &bytes)?;
        if cut == Cut::Commit {
            trace.commit(&file)?;
        }
    }
    Ok(trace.report)
}

pub(crate) struct Group {
    pub image: Vec<u8>,
    pub replies: Vec<Result<std::time::Instant>>,
}

// Hold all 16 OPENs and connections through the cut. Each session gets one
// block in its own 64 KiB extent. No COMMIT until every WRITE is UNSTABLE.
pub(crate) fn group_commit(
    streams: &mut [TcpStream],
    captures: &mut [Vec<u8>],
    nonce: u64,
    on_first: Option<impl FnOnce(usize) -> Result<()> + Send>,
) -> Result<Group> {
    use std::{
        sync::{Mutex, mpsc},
        thread,
        time::Instant,
    };
    const CLIENTS: usize = 16;
    ensure(
        streams.len() == CLIENTS && captures.len() == CLIENTS,
        "expected sixteen writers",
    )?;
    let mut image = vec![0; FILE];
    let trigger = Mutex::new(on_first);
    thread::scope(|scope| {
        let (ready, all) = mpsc::channel();
        let mut writers = Vec::new();
        for (i, (stream, capture)) in streams.iter_mut().zip(captures).enumerate() {
            let ready = ready.clone();
            let trigger = &trigger;
            let id = nonce.wrapping_add(i as u64);
            let offset = i * (FILE / CLIENTS);
            let bytes = id.to_be_bytes().repeat(BLOCK / 8);
            image
                .get_mut(offset..offset + BLOCK)
                .ok_or("invalid stripe")?
                .copy_from_slice(&bytes);
            writers.push(
                thread::Builder::new()
                    .spawn_scoped(scope, move || -> Result<Instant> {
                        let mut trace =
                            Trace::new(Channel::Live { stream, capture }, id, "group".into());
                        trace.check_replays = false;
                        let (client, owner, dir) = trace.setup()?;
                        let file = trace.open(&dir, client, &owner, "data", false, None)?;
                        ensure(
                            trace.write_payload(&file, offset, 1, &bytes)? == 0,
                            "expected UNSTABLE write",
                        )?;
                        let (start, wait) = mpsc::channel();
                        ready
                            .send((
                                client,
                                trace.session,
                                file.handle.clone(),
                                trace.verifier,
                                start,
                            ))
                            .map_err(|_| "writer setup cancelled")?;
                        drop(ready);
                        wait.recv().map_err(|_| "COMMIT cancelled")?;
                        trace.commit(&file)?;
                        let ack = Instant::now();
                        let first = trigger.lock().map_err(|_| "cut trigger poisoned")?.take();
                        if let Some(cut) = first {
                            cut(i)?;
                        }
                        Ok(ack)
                    })
                    .map_err(|e| e.to_string())?,
            );
        }
        drop(ready);
        // Dropping all start senders releases waiting threads on setup failure.
        let mut clients = HashSet::new();
        let mut sessions = HashSet::new();
        let mut targets = HashSet::new();
        let mut gates = Vec::new();
        for (client, session, handle, verifier, start) in all {
            clients.insert(client);
            sessions.insert(session);
            targets.insert((handle, verifier.ok_or("missing WRITE verifier")?));
            gates.push(start);
        }
        ensure(
            clients.len() == CLIENTS && sessions.len() == CLIENTS && targets.len() == 1,
            "expected sixteen distinct writers to one file under one verifier",
        )?;
        for gate in gates {
            gate.send(()).map_err(|_| "lost COMMIT worker")?;
        }
        // A later error cannot cancel the durability obligation established
        // by an earlier successful whole-file COMMIT.
        let replies = writers
            .into_iter()
            .map(|writer| {
                writer
                    .join()
                    .unwrap_or_else(|_| Err("COMMIT worker panicked".into()))
            })
            .collect();
        Ok(Group { image, replies })
    })
}

//! Stop after the acknowledged operation. No replay, CLOSE or teardown.
use super::overlap::{Plan, Racing, Relation};
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cut {
    FileSync,
    Commit,
    Create,
    Fifo,
    Socket,
    Rename,
    Remove,
    AfterLoad,
    GroupCommit,
    FirstCommit,
    CommitOverlap,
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
            Cut::AfterLoad
                | Cut::AfterMount
                | Cut::GroupCommit
                | Cut::FirstCommit
                | Cut::CommitOverlap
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

// One write or COMMIT exchange as the client saw it.
struct Io {
    who: char,
    what: String,
    block: Option<usize>,
    sent: std::time::Instant,
    replied: Option<std::time::Instant>,
    result: std::result::Result<u32, String>,
}

pub(crate) struct Overlap {
    pub plan: Plan,
    /// One line per exchange, ordered by send time, relative to the COMMIT.
    pub timeline: Vec<String>,
    pub facts: Vec<String>,
    /// A write was sent while the COMMIT was in flight.
    pub overlapped: bool,
}

// A tells B when its COMMIT is about to go out and B tells A when it is done.
#[derive(Default)]
struct Flags {
    committing: std::sync::atomic::AtomicBool,
    done: std::sync::atomic::AtomicBool,
}

const A_BLOCKS: usize = 176; // blocks 0..176: the committer's writes, before the COMMIT
const PRE_FIRST: usize = 176; // blocks 176..192: the second session's writes, before the COMMIT
const PRE_BLOCKS: usize = 16;
const FRESH_FIRST: usize = 192; // blocks 192..224: racing writes into zeros
const FRESH_BLOCKS: usize = 32;
const OVERWRITES: usize = 16; // racing rewrites of blocks 7*i+3 of the committer's writes

// 16-byte units that name their owner, class, block and position, so a
// recovered unit identifies which write produced it.
fn pattern(nonce: u64, class: u8, block: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(BLOCK);
    let block = u16::try_from(block).unwrap_or(u16::MAX);
    for unit in (0u32..).take(BLOCK / 16) {
        out.extend_from_slice(&nonce.to_be_bytes());
        out.extend_from_slice(&[class, 0]);
        out.extend_from_slice(&block.to_be_bytes());
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out
}

fn paint(image: &mut [u8], block: usize, bytes: &[u8]) -> Result<()> {
    image
        .get_mut(block * BLOCK..(block + 1) * BLOCK)
        .ok_or("block outside the file")?
        .copy_from_slice(bytes);
    Ok(())
}

fn racing_schedule(nonce: u64) -> Vec<(usize, &'static str, Vec<u8>)> {
    let mut list = Vec::new();
    for i in 0..FRESH_BLOCKS {
        let block = FRESH_FIRST + i;
        list.push((block, "fresh", pattern(nonce, b'F', block)));
        if i < OVERWRITES {
            let block = 7 * i + 3;
            list.push((block, "overwrite", pattern(nonce, b'W', block)));
        }
    }
    list
}

fn timed(
    trace: &mut Trace<'_>,
    who: char,
    what: String,
    block: Option<usize>,
    run: impl FnOnce(&mut Trace<'_>) -> Result<u32>,
) -> Io {
    let before = std::time::Instant::now();
    let result = run(trace);
    let (sent, replied) = match (&result, trace.last_io) {
        (Ok(_), Some((sent, replied))) => (sent, Some(replied)),
        _ => (before, None),
    };
    Io {
        who,
        what,
        block,
        sent,
        replied,
        result,
    }
}

struct Ready {
    client: u64,
    session: Id,
    handle: Vec<u8>,
    verifier: Option<u64>,
    go: std::sync::mpsc::Sender<()>,
}

struct Committer {
    ios: Vec<Io>,
    commit: Io,
    cut: (std::time::Instant, std::time::Instant),
    post_cut: String,
}

// Session A writes blocks and COMMITs the whole file. Session B writes its
// own blocks first, then, once A's COMMIT is about to go out, keeps writing
// until A's reply arrives. `cut` kills storage and returns once it is dead.
// With `skip_commit` A sends no COMMIT: the deliberately non-durable control.
pub(crate) fn commit_overlap(
    streams: &mut [TcpStream],
    captures: &mut [Vec<u8>],
    nonce: u64,
    skip_commit: bool,
    cut: impl FnOnce() -> Result<()> + Send,
) -> Result<Overlap> {
    use std::{
        sync::{
            atomic::Ordering::SeqCst,
            mpsc::{Sender, channel},
        },
        thread,
        time::{Duration, Instant},
    };
    let flags = Flags::default();
    let (ready, all) = channel::<Ready>();
    let ([stream_a, stream_b], [capture_a, capture_b]) = (streams, captures) else {
        return Err("expected two sessions".into());
    };
    let (id_a, id_b) = (nonce, nonce.wrapping_add(1));
    let mut committed = vec![0; FILE];
    for block in 0..A_BLOCKS {
        paint(&mut committed, block, &pattern(nonce, b'A', block))?;
    }
    for block in PRE_FIRST..PRE_FIRST + PRE_BLOCKS {
        paint(&mut committed, block, &pattern(nonce, b'P', block))?;
    }
    let schedule = racing_schedule(nonce);
    thread::scope(|scope| -> Result<Overlap> {
        let flags = &flags;
        let ready_a: Sender<Ready> = ready.clone();
        let a = thread::Builder::new()
            .spawn_scoped(scope, move || -> Result<Committer> {
                let mut trace = Trace::new(
                    Channel::Live {
                        stream: stream_a,
                        capture: capture_a,
                    },
                    id_a,
                    "overlap".into(),
                );
                trace.check_replays = false;
                let (client, owner, dir) = trace.setup()?;
                let file = trace.open(&dir, client, &owner, "data", false, None)?;
                let mut ios = Vec::new();
                for block in 0..A_BLOCKS {
                    let bytes = pattern(nonce, b'A', block);
                    let io = timed(
                        &mut trace,
                        'A',
                        format!("WRITE block={block}"),
                        Some(block),
                        |t| t.write_payload(&file, block * BLOCK, 1, &bytes),
                    );
                    ensure(
                        io.result == Ok(0),
                        &format!("A WRITE block {block} not UNSTABLE: {:?}", io.result),
                    )?;
                    ios.push(io);
                }
                let (go, wait) = channel();
                ready_a
                    .send(Ready {
                        client,
                        session: trace.session,
                        handle: file.handle.clone(),
                        verifier: trace.verifier,
                        go,
                    })
                    .map_err(|_| "writer setup cancelled")?;
                drop(ready_a);
                wait.recv().map_err(|_| "COMMIT cancelled")?;
                flags.committing.store(true, SeqCst);
                let commit = if skip_commit {
                    let now = Instant::now();
                    Io {
                        who: 'A',
                        what: "COMMIT skipped (control)".into(),
                        block: None,
                        sent: now,
                        replied: Some(now),
                        result: Ok(0),
                    }
                } else {
                    timed(
                        &mut trace,
                        'A',
                        "COMMIT offset=0 count=0".into(),
                        None,
                        |t| t.commit(&file).map(|()| 0),
                    )
                };
                flags.done.store(true, SeqCst);
                commit
                    .result
                    .clone()
                    .map_err(|e| format!("COMMIT failed: {e}"))?;
                let requested = Instant::now();
                cut()?;
                let returned = Instant::now();
                // Storage is dead. The verifier cannot have changed (the NFS
                // server was not restarted), so record what the server says.
                let post_cut = if skip_commit {
                    "not attempted".to_owned()
                } else {
                    match trace.commit(&file) {
                        Ok(()) => "COMMIT ok, verifier unchanged".to_owned(),
                        Err(e) => format!("COMMIT refused or unanswered: {e}"),
                    }
                };
                Ok(Committer {
                    ios,
                    commit,
                    cut: (requested, returned),
                    post_cut,
                })
            })
            .map_err(|e| e.to_string())?;
        let b = thread::Builder::new()
            .spawn_scoped(scope, move || -> Result<(Vec<Io>, Vec<Io>)> {
                let mut trace = Trace::new(
                    Channel::Live {
                        stream: stream_b,
                        capture: capture_b,
                    },
                    id_b,
                    "overlap".into(),
                );
                trace.check_replays = false;
                let (client, owner, dir) = trace.setup()?;
                let file = trace.open(&dir, client, &owner, "data", false, None)?;
                let mut before = Vec::new();
                for block in PRE_FIRST..PRE_FIRST + PRE_BLOCKS {
                    let bytes = pattern(nonce, b'P', block);
                    let io = timed(
                        &mut trace,
                        'B',
                        format!("WRITE block={block}"),
                        Some(block),
                        |t| t.write_payload(&file, block * BLOCK, 1, &bytes),
                    );
                    ensure(
                        io.result == Ok(0),
                        &format!("B WRITE block {block} not UNSTABLE: {:?}", io.result),
                    )?;
                    before.push(io);
                }
                let (go, wait) = channel();
                ready
                    .send(Ready {
                        client,
                        session: trace.session,
                        handle: file.handle.clone(),
                        verifier: trace.verifier,
                        go,
                    })
                    .map_err(|_| "writer setup cancelled")?;
                drop(ready);
                wait.recv().map_err(|_| "COMMIT cancelled")?;
                let start = Instant::now();
                while !flags.committing.load(SeqCst) {
                    ensure(
                        start.elapsed() < Duration::from_secs(10),
                        "COMMIT never started",
                    )?;
                    std::hint::spin_loop();
                }
                let mut racing = Vec::new();
                for (block, kind, bytes) in &schedule {
                    if flags.done.load(SeqCst) {
                        break;
                    }
                    let io = timed(
                        &mut trace,
                        'B',
                        format!("WRITE {kind} block={block}"),
                        Some(*block),
                        |t| t.write_payload(&file, block * BLOCK, 1, bytes),
                    );
                    let failed = io.result.is_err();
                    racing.push(io);
                    if failed {
                        break;
                    }
                }
                Ok((before, racing))
            })
            .map_err(|e| e.to_string())?;
        let mut clients = HashSet::new();
        let mut sessions = HashSet::new();
        let mut targets = HashSet::new();
        let mut written = None;
        let mut gates = Vec::new();
        for r in all {
            clients.insert(r.client);
            sessions.insert(r.session);
            let verifier = r.verifier.ok_or("missing WRITE verifier")?;
            written = Some(verifier);
            targets.insert((r.handle, verifier));
            gates.push(r.go);
        }
        ensure(
            clients.len() == 2 && sessions.len() == 2 && targets.len() == 1,
            "expected two distinct writers to one file under one verifier",
        )?;
        for gate in gates {
            gate.send(()).map_err(|_| "lost COMMIT worker")?;
        }
        let a = a
            .join()
            .unwrap_or_else(|_| Err("committer panicked".into()));
        let b = b
            .join()
            .unwrap_or_else(|_| Err("racing writer panicked".into()));
        let committer = a?;
        let (before, racing) = b?;
        assemble(
            nonce,
            written.ok_or("missing WRITE verifier")?,
            committed,
            committer,
            before,
            racing,
        )
    })
}

fn assemble(
    nonce: u64,
    verifier: u64,
    mut committed: Vec<u8>,
    a: Committer,
    before: Vec<Io>,
    racing: Vec<Io>,
) -> Result<Overlap> {
    let origin = a.commit.sent;
    let signed = |t: std::time::Instant| -> i128 {
        let gap = |later: std::time::Instant, earlier: std::time::Instant| {
            i128::try_from(later.duration_since(earlier).as_nanos()).unwrap_or(i128::MAX)
        };
        if t >= origin {
            gap(t, origin)
        } else {
            -gap(origin, t)
        }
    };
    let commit = (
        signed(a.commit.sent),
        signed(a.commit.replied.ok_or("COMMIT has no reply time")?),
    );
    let mut table = Vec::new(); // relation per racing write, in send order
    let mut plan_racing = Vec::new();
    // The COMMIT covers a write only if the reply came back before the
    // COMMIT was sent. Apply those first, then everything else is racing.
    let judged: Vec<(&Io, Relation)> = racing
        .iter()
        .map(|io| {
            let relation = Relation::of(commit, signed(io.sent), io.replied.map(signed));
            (io, relation)
        })
        .collect();
    for (io, relation) in &judged {
        if *relation == Relation::Settled && io.result.is_ok() {
            let block = io.block.ok_or("write without a block")?;
            paint(&mut committed, block, &racing_bytes(nonce, block)?)?;
        }
    }
    for (io, relation) in &judged {
        let block = io.block.ok_or("write without a block")?;
        if *relation != Relation::Settled || io.result.is_err() {
            let old = committed
                .get(block * BLOCK..(block + 1) * BLOCK)
                .ok_or("racing block range")?
                .to_vec();
            plan_racing.push(Racing {
                offset: block * BLOCK,
                old,
                new: racing_bytes(nonce, block)?,
            });
        }
        table.push(format!("{} {relation:?}", io.what));
    }
    let overlapped = judged.iter().any(|(_, r)| r.overlaps());
    let count = |wanted: Relation| judged.iter().filter(|(_, r)| *r == wanted).count();
    let mut events: Vec<(i128, String)> = Vec::new();
    for io in a
        .ios
        .iter()
        .chain(before.iter())
        .chain([&a.commit])
        .chain(racing.iter())
    {
        let sent = signed(io.sent);
        let reply = io
            .replied
            .map(|t| format!("{:+}ns", signed(t)))
            .unwrap_or_else(|| "none".into());
        let relation = judged
            .iter()
            .find(|(w, _)| std::ptr::eq(*w, io))
            .map(|(_, r)| format!(" {r:?}"))
            .unwrap_or_default();
        events.push((
            sent,
            format!(
                "{sent:+}ns {} {} reply={reply} result={:?}{relation}",
                io.who, io.what, io.result
            ),
        ));
    }
    events.push((
        signed(a.cut.0),
        format!("{:+}ns cut requested", signed(a.cut.0)),
    ));
    events.push((
        signed(a.cut.1),
        format!("{:+}ns storage dead", signed(a.cut.1)),
    ));
    events.sort_by_key(|e| e.0);
    let facts = vec![
        format!(
            "commit_window_ns={} racing_sent={} nested={} open={} entering={} settled={} after={}",
            commit.1 - commit.0,
            judged.len(),
            count(Relation::Nested),
            count(Relation::Open),
            count(Relation::Entering),
            count(Relation::Settled),
            count(Relation::After)
        ),
        format!(
            "commit_reply_to_cut_request_ns={} cut_to_dead_ns={}",
            signed(a.cut.0) - commit.1,
            signed(a.cut.1) - signed(a.cut.0)
        ),
        format!(
            "write_verifier={verifier:016x} changed_during_window={} (every WRITE and the COMMIT are checked against it)",
            racing
                .iter()
                .any(|io| matches!(&io.result, Err(e) if e.contains("verifier changed")))
        ),
        format!("post_cut={}", a.post_cut),
        format!("racing_relations: {}", table.join("; ")),
    ];
    Ok(Overlap {
        plan: Plan {
            committed,
            racing: plan_racing,
        },
        timeline: events.into_iter().map(|e| e.1).collect(),
        facts,
        overlapped,
    })
}

// The new bytes of the racing write for a block, from the same schedule.
fn racing_bytes(nonce: u64, block: usize) -> Result<Vec<u8>> {
    racing_schedule(nonce)
        .into_iter()
        .find(|(b, _, _)| *b == block)
        .map(|(_, _, bytes)| bytes)
        .ok_or_else(|| format!("block {block} is not a racing block"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlap_layout_keeps_the_classes_apart_and_leaves_a_zero_tail() {
        let schedule = racing_schedule(7);
        let blocks: HashSet<usize> = schedule.iter().map(|(b, _, _)| *b).collect();
        assert_eq!(blocks.len(), schedule.len(), "one racing write per block");
        assert_eq!(schedule.len(), FRESH_BLOCKS + OVERWRITES);
        let fresh = FRESH_FIRST..FRESH_FIRST + FRESH_BLOCKS;
        const { assert!(FRESH_FIRST + FRESH_BLOCKS < FILE / BLOCK) }; // an untouched tail
        const { assert!(A_BLOCKS <= PRE_FIRST && PRE_FIRST + PRE_BLOCKS <= FRESH_FIRST) };
        for (block, kind, bytes) in &schedule {
            assert_eq!(bytes.len(), BLOCK);
            match *kind {
                "fresh" => assert!(fresh.contains(block)),
                _ => assert!(
                    *block < A_BLOCKS,
                    "overwrites target the committer's blocks"
                ),
            }
        }
        // Every unit names its owner, class and block, so none can repeat.
        let (a, b) = (pattern(7, b'A', 1), pattern(7, b'A', 2));
        assert_ne!(a, b);
        assert_ne!(a.get(..16), a.get(16..32));
        assert_ne!(pattern(7, b'F', 1), pattern(8, b'F', 1));
    }
}

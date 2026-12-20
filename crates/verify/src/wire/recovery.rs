//! Stop after the acknowledged operation. Only the blocked case retries before the cut.
use super::*;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cut {
    FileSync,
    Commit,
    RangeCommit,
    LinkedCommit,
    EofCommit,
    BlockedCommit,
    InteriorCommit,
    PrefixCommit,
    SuffixCommit,
    SharedCommit,
    SelectedCommit,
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

impl Cut {
    pub(crate) fn observer_writers(self) -> Option<usize> {
        match self {
            Self::SharedCommit => Some(16),
            Self::SelectedCommit => Some(2),
            _ => None,
        }
    }

    pub(crate) fn extension(self) -> bool {
        matches!(
            self,
            Self::RangeCommit | Self::LinkedCommit | Self::EofCommit | Self::BlockedCommit
        )
    }
}

/// Where a second failure can land while the volume is returning to service
/// after a cut. Ordered by the recovery sequence, so a later stage can only
/// be reached by surviving the earlier ones.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Recovery {
    /// The backing daemon replays its write-ahead log.
    DaemonReplay,
    /// The server has staged its next write-verifier epoch but not published it.
    EpochReservation,
    /// A fresh guest replays the ext4 journal.
    JournalReplay,
}

#[cfg(test)]
impl Recovery {
    pub(crate) const ALL: [Self; 3] = [
        Self::DaemonReplay,
        Self::EpochReservation,
        Self::JournalReplay,
    ];
}

/// Cascading failures (RFC 8881 stable storage: repeated power losses and
/// software failures): one acknowledged-operation cut, then up to `depth`
/// further cuts, each inside a recovery stage no earlier than the previous
/// one. A repeat in the same stage is one more interruption of that stage.
/// Test-only until the recorder runs the plan. The list is exhaustive and deterministic so a recording can name the plan
/// and an evidence reader can reject a missing schedule.
#[cfg(test)]
pub(crate) fn cascades(cuts: &[Cut], depth: usize) -> Vec<(Cut, Vec<Recovery>)> {
    fn extend(prefix: &mut Vec<Recovery>, depth: usize, out: &mut Vec<Vec<Recovery>>) {
        out.push(prefix.clone());
        if prefix.len() == depth {
            return;
        }
        let floor = prefix.last().copied();
        for stage in Recovery::ALL {
            if floor.is_none_or(|last| stage >= last) {
                prefix.push(stage);
                extend(prefix, depth, out);
                prefix.pop();
            }
        }
    }
    let mut tails = Vec::new();
    extend(&mut Vec::new(), depth, &mut tails);
    cuts.iter()
        .flat_map(|cut| tails.iter().map(move |tail| (*cut, tail.clone())))
        .collect()
}

#[cfg(test)]
mod cascade_tests {
    use super::*;

    // Kept: tests the verification harness's own planner, which has no server behind it.
    #[test]
    fn every_nondecreasing_interruption_sequence_is_planned_once() {
        let plan = cascades(&[Cut::FileSync, Cut::Commit], 2);
        // Sequences over 3 stages: 1 empty + 3 of length 1 + 6 non-decreasing of length 2.
        assert_eq!(plan.len(), 2 * (1 + 3 + 6));
        let unique: std::collections::HashSet<_> =
            plan.iter().cloned().map(|(c, t)| (c as u8, t)).collect();
        assert_eq!(unique.len(), plan.len());
        assert!(plan.contains(&(
            Cut::Commit,
            vec![Recovery::DaemonReplay, Recovery::JournalReplay]
        )));
        assert!(!plan.contains(&(
            Cut::Commit,
            vec![Recovery::JournalReplay, Recovery::DaemonReplay]
        )));
        assert!(plan.contains(&(Cut::FileSync, vec![])));
    }

    // Kept: tests the verification harness's own planner, which has no server behind it.
    #[test]
    fn depth_zero_is_the_single_cut_trials() {
        assert_eq!(cascades(&[Cut::Rename], 0), vec![(Cut::Rename, vec![])]);
    }
}

pub(crate) enum SyncStep<'a> {
    Linked,
    Hold,
    Sent(&'a [u8]),
    Reconnected(u16, u16),
    Delayed,
    Polled(RetryStats),
}

const RETRY_WINDOW: Duration = Duration::from_secs(3);
#[derive(Debug, Default)]
pub(crate) struct RetryStats {
    pub(crate) polls: usize,
    pub(crate) delays: usize,
    pub(crate) elapsed: Duration,
}
impl RetryStats {
    fn run(
        &mut self,
        elapsed: impl Fn() -> Duration,
        mut poll: impl FnMut(Duration) -> Result<bool>,
    ) -> Result<()> {
        loop {
            self.elapsed = elapsed();
            ensure(
                self.elapsed < RETRY_WINDOW,
                "COMMIT retry remained in progress",
            )?;
            self.polls += 1;
            let reply = poll(RETRY_WINDOW - self.elapsed);
            self.elapsed = elapsed();
            if reply? {
                return ensure(
                    !self.elapsed.is_zero() && self.elapsed < RETRY_WINDOW,
                    "COMMIT retry validated outside deadline",
                );
            }
            self.delays += 1;
            std::thread::sleep(
                Duration::from_millis(10).min(RETRY_WINDOW.saturating_sub(self.elapsed)),
            );
        }
    }
}

// change, size, fileid, mode, numlinks, time_metadata, time_modify.
const LINK_ATTRS: [u32; 2] = [0x10_0018, 0x30_000a];

#[derive(Clone, Copy)]
struct LinkedFile {
    change: u64,
    ino: u64,
    ctime: (i64, u32),
    mtime: (i64, u32),
}

impl LinkedFile {
    fn read(reply: &[u8], len: usize, links: u32) -> Result<Self> {
        let mut res = Xdr(reply);
        res.op(22)?;
        res.op(9)?;
        res.expect("linked bitmap length", 2)?;
        for word in LINK_ATTRS {
            res.expect("linked bitmap", word)?;
        }
        let mut attrs = Xdr(res.opaque(56)?);
        res.end()?;
        let change = attrs.quad()?;
        ensure(attrs.quad()? == u64::from(size(len)?), "linked size")?;
        let ino = attrs.quad()?;
        ensure(ino != 0, "zero linked fileid")?;
        attrs.expect("linked mode", 0o644)?;
        attrs.expect("linked numlinks", links)?;
        let (ctime, mtime) = attrs.metadata_and_modify()?;
        attrs.end()?;
        Ok(Self {
            change,
            ino,
            ctime,
            mtime,
        })
    }

    fn check_link(self, linked: Self) -> Result<()> {
        ensure(
            self.ino == linked.ino && self.change != linked.change && self.mtime == linked.mtime,
            "LINK changed identity or time_modify, or reused change",
        )
    }

    fn check_write(self, linked: Self, written: Self) -> Result<()> {
        // The two operations may share a time_metadata tick. Require an
        // observable change over the trial and a distinct WRITE change.
        ensure(
            linked.ino == written.ino
                && linked.change != written.change
                && self.change != written.change
                && self.ctime != written.ctime
                && linked.mtime != written.mtime,
            "linked WRITE changed identity or lacked a metadata transition",
        )
    }
}

// Sample the original connection while the guest has observed the
// sync entry and the storage VM is paused. This checks only bytes
// available to the client at that instant.
pub(super) fn require_pending(stream: &TcpStream) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    stream.set_nonblocking(true)?;
    let result = stream.peek(&mut [0]);
    stream.set_nonblocking(false)?;
    match result {
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(()),
        Err(e) => Err(e),
        Ok(0) => Err(Error::other("EOF while COMMIT sync held")),
        Ok(_) => Err(Error::other("reply queued while COMMIT sync held")),
    }
}

impl Trace<'_> {
    fn linked_attrs(&mut self, handle: &[u8], len: usize, links: u32) -> Result<LinkedFile> {
        let mut req = self.sequence("GETATTR linked data", 3, false)?;
        req.args.putfh(handle)?;
        req.args.words(&[9, 2]);
        req.args.words(&LINK_ATTRS);
        LinkedFile::read(&self.rpc(req)?, len, links)
    }

    fn blocked_commit(
        &mut self,
        handle: &[u8],
        verifier: u64,
        mut step: impl FnMut(SyncStep<'_>) -> Result<()>,
    ) -> Result<()> {
        use std::net::Shutdown;

        let mut req = self.commit_request(handle, 0, 0)?;
        let Channel::Live { stream, .. } = &mut self.channel else {
            return Err("blocked COMMIT requires a live connection".into());
        };
        let io = |e: std::io::Error| e.to_string();
        let addr = stream.peer_addr().map_err(io)?;
        let old = stream.local_addr().map_err(io)?.port();
        step(SyncStep::Hold)?;
        transport::send_call(stream, &req.args.0)?;
        step(SyncStep::Sent(&req.args.0))?;
        require_pending(stream).map_err(io)?;
        stream.shutdown(Shutdown::Both).map_err(io)?;
        let timeout = RETRY_WINDOW;
        **stream = TcpStream::connect_timeout(&addr, timeout).map_err(io)?;
        stream.set_nodelay(true).map_err(io)?;
        stream.set_read_timeout(Some(timeout)).map_err(io)?;
        stream.set_write_timeout(Some(timeout)).map_err(io)?;
        let new = stream.local_addr().map_err(io)?.port();
        ensure(old != new, "expected distinct TCP ports")?;
        step(SyncStep::Reconnected(old, new))?;

        // §2.10.6.2 recommends DELAY. A misordered response cannot
        // establish the in-progress DELAY behavior this fixture tests.
        let mut delay = Call::default();
        delay.words(&[1, 0, 0, 0, 0, 10008, 0, 1, 53, 10008]);
        let first = self.exchange(&mut req, true)?;
        ensure(
            first == delay.0,
            &format!("blocked COMMIT expected SEQUENCE DELAY, got {first:02x?}"),
        )?;
        step(SyncStep::Delayed)?;

        // Slot publication can lag resumption. §15.1.1.3 requires the
        // entire original request on a SEQUENCE-only DELAY.
        let started = Instant::now();
        let mut stats = RetryStats::default();
        let result = stats.run(
            || started.elapsed(),
            |budget| {
                let Channel::Live { stream, .. } = &mut self.channel else {
                    return Err("retry requires a live connection".into());
                };
                stream.set_read_timeout(Some(budget)).map_err(io)?;
                stream.set_write_timeout(Some(budget)).map_err(io)?;
                let reply = self.exchange(&mut req, true)?;
                if reply == delay.0 {
                    return Ok(false);
                }
                let body = self.response(&reply, &req, 0, 4)?;
                self.commit_success(body, handle, verifier)?;
                Ok(true)
            },
        );
        // Forward diagnostics on failure too, preserving the original error.
        result.and(step(SyncStep::Polled(stats)))
    }
}

fn overwrite_block(byte: u8, nonce: u64) -> [u8; BLOCK] {
    let mut payload = [byte; BLOCK];
    // A zero high byte of the nonce must not hide loss of byte zero.
    payload[1..9].copy_from_slice(&nonce.to_be_bytes());
    payload
}

pub(crate) fn acknowledge(
    stream: &mut TcpStream,
    capture: &mut impl Write,
    nonce: u64,
    cut: Cut,
    mut step: impl FnMut(SyncStep<'_>) -> Result<()>,
) -> Result<Report> {
    ensure(
        !matches!(
            cut,
            Cut::AfterLoad | Cut::AfterMount | Cut::GroupCommit | Cut::FirstCommit
        ) && cut.observer_writers().is_none(),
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
        // Compare a prefix at zero with an unaligned suffix through EOF.
        //= rfc8881.txt#section-18.3.3
        //= type=test
        //# The offset specifies the position within the file where the flush is
        //# to begin.  An offset value of zero means to flush data starting at
        //# the beginning of the file.  The count specifies the number of bytes
        //# of data to flush.  If the count is zero, a flush from the offset to
        //# the end of the file is done.
        let overwrite = match cut {
            Cut::PrefixCommit => Some((0, 0, BLOCK + 37)),
            Cut::SuffixCommit => {
                let base = FILE - 2 * BLOCK;
                Some((base, base + 37, 0))
            }
            _ => None,
        };
        if let Some((base, offset, count)) = overwrite {
            // Observe WRITE's time_modify without an independent SETATTR barrier.
            let before = trace.size_attrs(&file.handle)?;
            for (position, byte) in [(base, 0x41), (base + BLOCK, 0x42)] {
                let payload = overwrite_block(byte, nonce);
                ensure(
                    trace.write_payload(&file, position, 1, &payload)? == 0,
                    "overwrite cut requires two UNSTABLE4 replies",
                )?;
                trace.update(position, &payload)?;
            }
            let after = trace.size_attrs(&file.handle)?;
            ensure(
                before.ino == after.ino
                    && before.len == after.len
                    && after.len == u64::from(size(FILE)?),
                "overwrite changed fileid or size",
            )?;
            ensure(
                before.mtime != after.mtime,
                "overwrite did not change time_modify",
            )?;
            let verifier = trace.verifier.ok_or("missing WRITE verifier")?;
            trace.commit_range(
                &file.handle,
                u64::from(size(offset)?),
                size(count)?,
                verifier,
            )?;
            return Ok(trace.report);
        }
        // Check the requested interval independently of client eviction.
        //= rfc8881.txt#section-18.3.4
        //= type=test
        //# COMMIT differs from fsync() in that it is possible for the client to
        //# flush a range of the file (most likely triggered by a buffer-
        //# reclamation scheme on the client before the file has been completely
        //# written).
        if cut == Cut::InteriorCommit {
            // Cross the WRITE boundary with uncommitted bytes on both sides.
            let start = FILE / 2;
            for (offset, byte) in [(start, 0x41), (start + BLOCK, 0x42)] {
                let mut payload = [byte; BLOCK];
                payload[..8].copy_from_slice(&nonce.to_be_bytes());
                ensure(
                    trace.write_payload(&file, offset, 1, &payload)? == 0,
                    "interior cut requires two UNSTABLE4 replies",
                )?;
                trace.update(offset, &payload)?;
            }
            let verifier = trace.verifier.ok_or("missing WRITE verifier")?;
            trace.commit_range(
                &file.handle,
                u64::from(size(start + 37)?),
                size(BLOCK)?,
                verifier,
            )?;
            return Ok(trace.report);
        }
        if cut.extension() {
            let snapshots = if cut == Cut::LinkedCommit {
                let before = trace.linked_attrs(&file.handle, FILE, 1)?;
                trace.link_item(&dir, &file.handle, 0)?;
                let linked = trace.linked_attrs(&file.handle, FILE, 2)?;
                before.check_link(linked)?;
                // Keep LINK's own persistence work outside the COMMIT trace.
                step(SyncStep::Linked)?;
                Some((before, linked))
            } else {
                None
            };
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
            if let Some((before, linked)) = snapshots {
                let written = trace.linked_attrs(&file.handle, start + BLOCK, 2)?;
                before.check_write(linked, written)?;
            }
            let count = if matches!(cut, Cut::RangeCommit | Cut::LinkedCommit) {
                size(BLOCK)?
            } else {
                0
            };
            let verifier = trace.verifier.ok_or("missing WRITE verifier")?;
            if cut == Cut::BlockedCommit {
                trace.blocked_commit(&file.handle, verifier, step)?;
            } else {
                // Check the server response for the extension. Buffer reuse is client policy.
                //= rfc8881.txt#section-18.3.4
                //= type=test
                //# The client implementation of COMMIT is a little more complex.  There
                //# are two reasons for wanting to commit a client buffer to stable
                //# storage.  The first is that the client wants to reuse a buffer.  In
                //# this case, the offset and count of the buffer are sent to the server
                //# in the COMMIT request.  The server then flushes any modified data
                //# based on the offset and count, and flushes any modified metadata
                //# associated with the file.  It then returns the status of the flush
                //# and the write verifier.  The second reason for the client to generate
                //# a COMMIT is for a full file flush, such as may be done at close.  In
                //# this case, the client would gather all of the buffers for this file
                //# that contain uncommitted data, do the COMMIT operation with an offset
                //# of zero and count of zero, and then free all of those buffers.  Any
                //# other dirty buffers would be sent to the server in the normal
                //# fashion.
                trace.commit_range(&file.handle, u64::from(size(start)?), count, verifier)?;
            }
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

// Only the observer issues COMMIT. The caller owns all TCP connections
// through the cut, so no writer needs a CLOSE or an implicit disconnect.
pub(crate) fn observer_commit(
    streams: &mut [TcpStream],
    capture: &mut impl Write,
    writers: &mut [Vec<u8>],
    nonce: u64,
    cut: Cut,
) -> Result<Report> {
    let count = cut.observer_writers().ok_or("expected observer cut")?;
    let (stream, streams) = streams.split_first_mut().ok_or("missing observer")?;
    ensure(
        streams.len() == count && writers.len() == count,
        "wrong number of writers for observer COMMIT",
    )?;
    let mut observer = Trace::new(Channel::Live { stream, capture }, nonce, "case".into());
    observer.check_replays = false;
    let (client, owner, dir) = observer.setup()?;
    let target = observer.open(&dir, client, &owner, "data", false, None)?;
    let before = observer.size_attrs(&target.handle)?;
    let mut clients = HashSet::from([client]);
    let mut sessions = HashSet::from([observer.session]);
    let mut common = None;
    for (i, (stream, capture)) in streams.iter_mut().zip(writers).enumerate() {
        let id = nonce.wrapping_add(i as u64 + 1);
        let item = cut == Cut::SelectedCommit && i == 1;
        ensure(item || id != 0, "writer payload would match the zero seed")?;
        let mut writer = Trace::new(Channel::Live { stream, capture }, id, "case".into());
        writer.check_replays = false;
        let (client, owner, dir) = writer.setup()?;
        ensure(
            clients.insert(client) && sessions.insert(writer.session),
            "observer COMMIT reused a client or session",
        )?;
        //= rfc8881.txt#section-18.3.3
        //= type=test
        //# The COMMIT operation forces or flushes uncommitted, modified data to
        //# stable storage for the file specified by the current filehandle.  The
        //# flushed data is that which was previously written with one or more
        //# WRITE operations that had the "committed" field of their results
        //# field set to UNSTABLE4.
        let (file, offset, payload) = if item {
            let file = writer.open(&dir, client, &owner, "item", false, None)?;
            ensure(file.handle != target.handle, "item aliases data")?;
            (file, 0, vec![b'Y'; 31])
        } else {
            let file = writer.open(&dir, client, &owner, "data", false, Some(&target.handle))?;
            (file, i * (FILE / count), id.to_be_bytes().repeat(BLOCK / 8))
        };
        ensure(
            writer.write_payload(&file, offset, 1, &payload)? == 0,
            "observer COMMIT requires UNSTABLE4",
        )?;
        let verifier = writer.verifier.ok_or("missing WRITE verifier")?;
        ensure(
            *common.get_or_insert(verifier) == verifier,
            "writers disagree on WRITE verifier",
        )?;
        if !item {
            observer.update(offset, &payload)?;
        }
    }
    let after = observer.size_attrs(&target.handle)?;
    ensure(
        before.ino == after.ino && before.len == after.len && after.len == u64::from(size(FILE)?),
        "writes changed fileid or size",
    )?;
    ensure(
        before.mtime != after.mtime,
        "writes did not change time_modify",
    )?;
    // Only the observer requests a flush, always on data.
    //= rfc8881.txt#section-18.3.4
    //= type=test
    //# The server implementation of COMMIT is reasonably simple.  If the
    //# server receives a full file COMMIT request, that is, starting at
    //# offset zero and count zero, it should do the equivalent of applying
    //# fsync() to the entire file.  Otherwise, it should arrange to have the
    //# modified data in the range specified by offset and count to be
    //# flushed to stable storage.  In both cases, any metadata associated
    //# with the file must be flushed to stable storage before returning.  It
    //# is not an error for there to be nothing to flush on the server.  This
    //# means that the data and metadata that needed to be flushed have
    //# already been flushed or lost during the last server failure.
    observer.commit_range(
        &target.handle,
        0,
        0,
        common.ok_or("missing WRITE verifier")?,
    )?;
    Ok(observer.report)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn held_stream_rejects_a_queued_reply_and_eof() -> std::io::Result<()> {
        use std::net::{Ipv4Addr, Shutdown, TcpListener};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let stream = TcpStream::connect(listener.local_addr()?)?;
        let (mut server, _) = listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        assert!(require_pending(&stream).is_ok());
        // Wait for each condition with a blocking peek before probing it.
        server.write_all(b"x")?;
        assert_eq!(stream.peek(&mut [0])?, 1);
        assert!(require_pending(&stream).is_err());
        let mut reader = &stream;
        let mut byte = [0];
        reader.read_exact(&mut byte)?;
        assert_eq!(byte, *b"x");
        server.shutdown(Shutdown::Write)?;
        assert_eq!(stream.peek(&mut [0])?, 0);
        assert!(require_pending(&stream).is_err());
        Ok(())
    }

    #[test]
    fn linked_commit_requires_metadata_transitions() -> Result<()> {
        assert!(Cut::LinkedCommit.extension());
        let seed = LinkedFile {
            change: 1,
            ino: 14,
            ctime: (21, 2),
            mtime: (20, 1),
        };
        // LINK and WRITE can share a clock tick. Change must distinguish them.
        let linked = LinkedFile {
            change: 2,
            ctime: (22, 1),
            ..seed
        };
        let written = LinkedFile {
            change: 3,
            mtime: (22, 1),
            ..linked
        };
        seed.check_link(linked)?;
        seed.check_write(linked, written)?;
        assert!(seed.check_link(seed).is_err());
        assert!(seed.check_link(written).is_err());
        for wrong in [
            LinkedFile { ino: 15, ..written },
            LinkedFile {
                change: seed.change,
                ..written
            },
            LinkedFile {
                change: linked.change,
                ..written
            },
            LinkedFile {
                ctime: seed.ctime,
                ..written
            },
            LinkedFile {
                mtime: linked.mtime,
                ..written
            },
        ] {
            assert!(seed.check_write(linked, wrong).is_err());
        }
        Ok(())
    }

    #[test]
    fn linked_commit_rejects_wrong_snapshot_fields() -> Result<()> {
        let mut reply = Call::default();
        reply.words(&[22, 0, 9, 0, 2, 0x10_0018, 0x30_000a, 56]);
        reply.quad(2);
        reply.quad(1 << 20);
        reply.quad(14);
        reply.words(&[0o644, 2, 0, 22, 1, 0, 20, 1]);
        LinkedFile::read(&reply.0, FILE, 2)?;
        assert!(LinkedFile::read(&reply.0, FILE, 1).is_err());
        assert!(LinkedFile::read(&reply.0, FILE + 1, 2).is_err());
        for (offset, bad) in [
            (20, 0),
            (56, 0o600),
            (72, 1_000_000_000),
            (84, 1_000_000_000),
        ] {
            let mut changed = reply.0.clone();
            changed
                .get_mut(offset..offset + 4)
                .ok_or("field")?
                .copy_from_slice(&u32::to_be_bytes(bad));
            assert!(LinkedFile::read(&changed, FILE, 2).is_err());
        }
        reply.words(&[0]);
        assert!(LinkedFile::read(&reply.0, FILE, 2).is_err());
        Ok(())
    }

    #[test]
    fn prefix_nonce_preserves_nonzero_endpoints() {
        for byte in [0x41, 0x42] {
            let payload = overwrite_block(byte, 0x0001_0203_0405_0607);
            assert_eq!(payload.first(), Some(&byte));
            assert_eq!(payload.get(1..9), Some([0, 1, 2, 3, 4, 5, 6, 7].as_slice()));
            assert_eq!(payload.get(36), Some(&byte));
            assert_eq!(payload.get(37), Some(&byte));
            assert_eq!(payload.last(), Some(&byte));
        }
    }

    #[test]
    fn retry_must_finish_before_deadline() {
        for (elapsed, accepted) in [
            (Duration::ZERO, false),
            (RETRY_WINDOW - Duration::from_nanos(1), true),
            (RETRY_WINDOW, false),
            (RETRY_WINDOW + Duration::from_nanos(1), false),
        ] {
            let clock = Cell::new(Duration::ZERO);
            let mut stats = RetryStats::default();
            let result = stats.run(
                || clock.get(),
                |budget| {
                    assert_eq!(budget, RETRY_WINDOW);
                    clock.set(elapsed);
                    Ok(true)
                },
            );
            assert_eq!(result.is_ok(), accepted, "{stats:?}");
            assert_eq!((stats.polls, stats.delays, stats.elapsed), (1, 0, elapsed));
        }
    }
    #[test]
    fn failed_retry_keeps_counts_and_original_error() {
        let mut stats = RetryStats::default();
        assert!(stats.run(|| RETRY_WINDOW, |_| Ok(true)).is_err());
        assert_eq!(stats.polls, 0);
        let clock = Cell::new(Duration::ZERO);
        let result = stats.run(
            || clock.get(),
            |budget| {
                if budget == RETRY_WINDOW {
                    clock.set(Duration::from_millis(100));
                    return Ok(false);
                }
                assert_eq!(budget, Duration::from_millis(2900));
                clock.set(RETRY_WINDOW);
                Err("incomplete RPC".into())
            },
        );
        assert_eq!(result, Err("incomplete RPC".into()));
        assert_eq!(
            (stats.polls, stats.delays, stats.elapsed),
            (2, 1, RETRY_WINDOW)
        );
    }
}

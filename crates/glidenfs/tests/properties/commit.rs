//! Check two-client visibility, filehandles, reply limits and COMMIT replay.
use super::{
    Res, check,
    generators::{CommitTail, Extent, commit_budget, extents},
    settings,
    wire::{Client, Dec, Enc, How, Open, Reply, ReplyLimits, fail, nfs},
};
use hegel::TestCase;

fn success(reply: &Reply, count: u32) -> Res<Dec<'_>> {
    let header = &reply.compound;
    if header.status != nfs::OK || !header.tag.is_empty() || header.count != count {
        return fail("unexpected COMPOUND result");
    }
    let mut d = Dec(&reply.rest);
    d.ok(nfs::PUTFH)?;
    Ok(d)
}

fn handle(mut d: Dec<'_>, file: &Open) -> Res<()> {
    d.ok(nfs::GETFH)?;
    if d.opaque(128)? != file.fh {
        return fail("GETFH changed");
    }
    d.end()
}

// Keep each READ inside the session's cached response budget.
fn visible(reader: &mut Client, file: &Open, expected: &[u8]) -> Res<()> {
    let mut pos = 0_usize;
    loop {
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH)
            .opaque(&file.fh)
            .word(nfs::READ)
            .stateid(file.id)
            .quad(u64::try_from(pos).map_err(|e| e.to_string())?)
            .word(1536);
        let reply = reader.run(&ops, 2)?;
        let mut d = success(&reply, 3)?;
        d.ok(nfs::READ)?;
        let eof = d.boolean()?;
        let bytes = d.opaque(1536)?;
        d.end()?;
        let end = pos + bytes.len();
        if expected.get(pos..end) != Some(bytes) || eof != (end == expected.len()) {
            return fail(format!(
                "READ mismatch at {pos}..{end}, expected length {}",
                expected.len()
            ));
        }
        if eof {
            return Ok(());
        }
        if bytes.is_empty() {
            return fail("READ made no progress");
        }
        pos = end;
    }
}

fn commit(client: &mut Client, file: &Open, offset: u16, count: u32, verifier: [u8; 8]) -> Res<()> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(&file.fh)
        .word(nfs::COMMIT)
        .quad(u64::from(offset))
        .words(&[count, nfs::GETFH]);
    let reply = client.run(&ops, 3)?;
    let mut d = success(&reply, 4)?;
    d.ok(nfs::COMMIT)?;
    if d.fixed::<8>()? != verifier {
        return fail("COMMIT verifier changed");
    }
    handle(d, file)
}

fn write(client: &mut Client, file: &Open, range: &Extent, data: &[u8]) -> Res<[u8; 8]> {
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH)
        .opaque(&file.fh)
        .word(nfs::WRITE)
        .stateid(file.id)
        .quad(u64::from(range.offset))
        .word(range.stability)
        .opaque(data)
        .word(nfs::GETFH);
    let reply = client.run(&ops, 3)?;
    let mut d = success(&reply, 4)?;
    d.ok(nfs::WRITE)?;
    // The local fixture is expected to accept each small write in full.
    if d.word()? != u32::from(range.length) {
        return fail("unexpected WRITE count");
    }
    const LEVELS: [(u32, u32); 6] = include!("../../../../verify/fixtures/write-stability.in");
    if !LEVELS.contains(&(range.stability, d.word()?)) {
        return fail("invalid WRITE stability");
    }
    let verifier = d.fixed::<8>()?;
    handle(d, file)?;
    Ok(verifier)
}

#[hegel::test(settings())]
fn overlapping_writes_preserve_bytes(tc: TestCase) {
    let ranges = tc.draw(extents());
    check(|| {
        let mut a = Client::new(1)?;
        let mut b = Client::new(1)?;
        let first = a.open(3, 0, b"a", How::Create(b"shared"))?;
        b.dir.clone_from(&a.dir);
        let second = b.open(3, 0, b"b", How::Existing(b"shared"))?;
        if first.fh != second.fh || a.clientid == b.clientid || a.session == b.session {
            return fail("expected distinct opens of the same file");
        }
        let mut expected = Vec::new();
        let mut verifier = None;
        for (turn, extent) in (1_u8..).zip(&ranges) {
            let (writer, file, reader, other) = if turn % 2 == 1 {
                (&mut a, &first, &mut b, &second)
            } else {
                (&mut b, &second, &mut a, &first)
            };
            // Distinct at every position within a write and on every overwrite.
            let [low, _] = extent.offset.to_le_bytes();
            let base = low.wrapping_add(turn.wrapping_mul(37));
            let data: Vec<_> = (0..extent.length).map(|i| base.wrapping_add(i)).collect();
            let current = write(writer, file, extent, &data)?;
            if *verifier.get_or_insert(current) != current {
                return fail("WRITE verifier changed");
            }
            if !data.is_empty() {
                let start = usize::from(extent.offset);
                let end = start + data.len();
                expected.resize(expected.len().max(end), 0);
                expected
                    .get_mut(start..end)
                    .ok_or("model extent")?
                    .copy_from_slice(&data);
            }
            visible(reader, other, &expected)?;
            let count = if extent.through_eof {
                0
            } else {
                u32::from(extent.length)
            };
            commit(writer, file, extent.offset, count, current)?;
            visible(reader, other, &expected)?;
        }
        commit(&mut a, &first, 0, 0, verifier.ok_or("no writes")?)?;
        visible(&mut b, &second, &expected)?;
        if a.close(&first)? != nfs::OK || b.close(&second)? != nfs::OK {
            return fail("CLOSE failed");
        }
        Ok(())
    });
}

// AUTH_NONE RPC reply (24), COMPOUND with empty tag (12), SEQUENCE (44).
const HEADER: u32 = 24 + 12 + 44;

fn budget_reply(
    c: &Client,
    reply: &Reply,
    serial: u32,
    status: u32,
    count: u32,
    expected: &Enc,
) -> Res<()> {
    let header = &reply.compound;
    let mut seq = Dec(&header.results);
    seq.ok(nfs::SEQUENCE)?;
    if seq.fixed::<16>()? != c.session || seq.word()? != serial || seq.word()? != 0 {
        return fail("SEQUENCE echo mismatch");
    }
    if header.status != status
        || !header.tag.is_empty()
        || header.count != count
        || reply.raw.len() != HEADER as usize + expected.0.len()
        || reply.rest != expected.0
    {
        return fail(format!(
            "expected {count} results, status {status}, {} bytes, got {}, {}, {} bytes",
            HEADER as usize + expected.0.len(),
            header.count,
            header.status,
            reply.raw.len()
        ));
    }
    Ok(())
}

// On the loopback fixture a full READ is available. GlideNFS reports
// overflow at the first operation whose result cannot fit (§2.10.6.4).
// Other servers may reject at SEQUENCE or shorten the READ instead.
#[hegel::test(settings())]
fn reply_budget(tc: TestCase) {
    use std::os::unix::fs::FileExt;

    let (limits, padding, tail) = tc.draw(commit_budget());
    check(|| {
        let mut c = Client::with_limits(1, limits)?;
        let file = c.open(3, 0, b"a", How::Create(b"budget"))?;
        let mut data = [0x5a; 255];
        let extent = Extent {
            offset: 0,
            length: 255,
            stability: 0,
            through_eof: true,
        };
        let verifier = write(&mut c, &file, &extent, &data)?;
        let backing = std::fs::File::options()
            .write(true)
            .open(c.host_dir().join("budget"))
            .map_err(|e| e.to_string())?;
        let ReplyLimits { response, cached } = c.limits;
        if cached < 256 || response < cached + 24 || !cached.is_multiple_of(4) {
            return fail("need distinct reply limits and an exact cache fit");
        }
        for (cache, limit, error) in [
            (true, cached, nfs::REP_TOO_BIG_TO_CACHE),
            (false, response, nfs::REP_TOO_BIG),
        ] {
            let mut suffix = Enc::default();
            let mut failure = Enc::default();
            match tail {
                CommitTail::Last => (),
                CommitTail::Getfh => {
                    suffix.word(nfs::GETFH);
                    failure.words(&[nfs::GETFH, error]);
                }
                CommitTail::Setattr => {
                    // SETATTR(size=0) needs an attrsset bitmap even on error.
                    suffix
                        .word(nfs::SETATTR)
                        .stateid(file.id)
                        .words(&[1, 16, 8])
                        .quad(0);
                    failure.words(&[nfs::SETATTR, error, 0]);
                }
            }
            // RPC, COMPOUND, SEQUENCE, PUTFH, READ header, COMMIT success.
            const FIXED: u32 = HEADER + 8 + 16 + 16;
            let reserve = u32::try_from(failure.0.len()).map_err(|e| e.to_string())?;
            let fit = (limit - FIXED - reserve) & !3;
            for overflow in [true, false] {
                let read = fit + 4 * u32::from(overflow) - padding;
                let bytes = data.get(..read as usize).ok_or("READ beyond fixture")?;
                let mut ops = Enc::default();
                ops.word(nfs::PUTFH)
                    .opaque(&file.fh)
                    .word(nfs::READ)
                    .stateid(file.id)
                    .quad(0)
                    .word(read)
                    .word(nfs::COMMIT)
                    .quad(0)
                    .word(0)
                    .append(&suffix);
                let count = 3 + u32::from(tail != CommitTail::Last);
                let serial = c.seq.first().ok_or("no slot")?.wrapping_add(1);
                let seq = (serial, 0, 0, cache);
                let reply = c.call(0, seq, &ops, count)?;
                let mut expected = Enc::default();
                expected
                    .words(&[nfs::PUTFH, 0, nfs::READ, 0, 0])
                    .opaque(bytes);
                if reply.raw.len() > limit as usize {
                    return fail(format!("reply exceeded the {limit}-byte limit"));
                }
                if overflow {
                    expected.words(&[nfs::COMMIT, error]);
                    budget_reply(&c, &reply, serial, error, 4, &expected)?;
                } else {
                    expected
                        .words(&[nfs::COMMIT, 0])
                        .fixed(&verifier)
                        .append(&failure);
                    let status = if tail == CommitTail::Last {
                        nfs::OK
                    } else {
                        error
                    };
                    budget_reply(&c, &reply, serial, status, count + 1, &expected)?;
                }
                // Make re-execution of the READ observable even for an error.
                let first = data.first_mut().ok_or("empty data")?;
                *first += 1;
                backing
                    .write_all_at(&[*first], 0)
                    .map_err(|e| e.to_string())?;
                let retry = c.call(0, seq, &ops, count)?;
                if !cache && retry.compound.status == nfs::RETRY_UNCACHED_REP {
                    let mut error = Enc::default();
                    error.words(&[nfs::PUTFH, nfs::RETRY_UNCACHED_REP]);
                    budget_reply(&c, &retry, serial, nfs::RETRY_UNCACHED_REP, 2, &error)?;
                } else if retry.without_xid() != reply.without_xid() {
                    return fail("wrong COMMIT retry");
                }
            }
        }
        // The slot advanced and no rejected SETATTR truncated the file.
        visible(&mut c, &file, &data)?;
        if c.close(&file)? != nfs::OK {
            return fail("CLOSE failed");
        }
        Ok(())
    });
}

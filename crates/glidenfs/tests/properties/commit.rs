//! Check sequential visibility and filehandle preservation across two clients.
use super::{
    Res, check,
    generators::{Extent, extents},
    settings,
    wire::{Client, Dec, Enc, How, Open, Reply, fail, nfs},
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

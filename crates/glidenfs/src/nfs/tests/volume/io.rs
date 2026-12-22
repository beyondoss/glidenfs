//! READ and WRITE through COMPOUND (RFC 8881 §18.22, §18.32).
use super::*;
use crate::status::{FBIG, ISDIR, SYMLINK, WRONG_TYPE};

// RFC 8881 18.22.3: "The server may choose to return fewer bytes than
// specified" and (18.22.4) a short read leaves eof FALSE so the client reads
// again. The reply must never exceed the negotiated space (2.10.6.4), so a
// READ larger than the largest transfer, or than the session's response
// size, comes back short and not at end of file.
#[test]
fn read_is_capped_by_the_wire_and_the_reply_budget() -> Result<()> {
    const WIRE_MAX: usize = 1 << 20;
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), vec![9; WIRE_MAX + 70_000])?;
    for (response, exactly) in [
        (1_052_672, Some(WIRE_MAX)),
        (69_632, None),
        (1_000, None),
        (4_000, None),
        (40_000, None),
    ] {
        let mut peer = f.caller_sized(true, 8192, response)?;
        let ask = u32::try_from(WIRE_MAX + 70_000).map_err(|_| BAD_XDR)?;
        let reply = f.expect(&mut peer, b"file", &read(ANONYMOUS, 0, ask), 0, "READ")?;
        let mut x = Input(&reply.body);
        let eof = x.word()?;
        let n = x.opaque(usize::MAX)?.len();
        assert_eq!(eof, 0, "response {response}: a short read is not eof");
        assert!(n > 0 && n < WIRE_MAX + 70_000, "response {response}: n {n}");
        assert!(
            reply.bytes <= response as usize,
            "response {response}: reply {}",
            reply.bytes
        );
        if let Some(want) = exactly {
            assert_eq!(n, want, "response {response}");
        }
    }
    Ok(())
}

// W-16 and R-06. RFC 8881 18.22.3 and 18.32.4: "If the current filehandle is
// not an ordinary file, an error will be returned to the client. In the case
// that the current filehandle represents an object of type NF4DIR,
// NFS4ERR_ISDIR is returned. If the current filehandle designates a symbolic
// link, NFS4ERR_SYMLINK is returned. In all other cases, NFS4ERR_WRONG_TYPE
// is returned." With the anonymous stateid that is the only answer. The RFC
// does not order the type error against stateid validation (8.2.4: a stateid
// belongs to one file), so a valid open stateid of another file may instead
// get BAD_STATEID; it never gets data or success, and nothing is written.
#[test]
fn w_16_r_06_read_and_write_name_the_type_error_of_the_current_filehandle() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), b"original")?;
    fs::create_dir(f.root.join("dir"))?;
    std::os::unix::fs::symlink("file", f.root.join("link"))?;
    assert!(
        std::process::Command::new("mkfifo")
            .arg(f.root.join("fifo"))
            .status()?
            .success()
    );
    let mut p = f.caller_sized(true, 8192, 8192)?;
    let grant = f
        .expect(&mut p, b"file", &open_fh(3, 0, b"o")?, 0, "OPEN")?
        .stateid()?;
    for (name, want) in [
        (&b"dir"[..], ISDIR.0),
        (b"link", SYMLINK.0),
        (b"fifo", WRONG_TYPE.0),
    ] {
        for id in [ANONYMOUS, grant] {
            // A grant is for another file, so BAD_STATEID is also lawful.
            let lawful = |got: u32| got == want || (id == grant && got == BAD_STATEID);
            let got = f.on(&mut p, name, &read(id, 0, 16))?.status;
            assert!(lawful(got), "READ {name:?} with {id:?}: {got}");
            for stable in 0..3 {
                let got = f.on(&mut p, name, &write(id, 0, stable, b"x")?)?.status;
                assert!(
                    lawful(got),
                    "WRITE {name:?} stable {stable} with {id:?}: {got}"
                );
                if id == ANONYMOUS {
                    assert_eq!(got, want, "WRITE {name:?} stable {stable}");
                }
            }
            if id == ANONYMOUS {
                assert_eq!(
                    f.on(&mut p, name, &read(id, 0, 16))?.status,
                    want,
                    "READ {name:?}"
                );
            }
        }
    }
    assert_eq!(fs::read(f.root.join("file"))?, b"original");
    Ok(())
}

// RFC 8881 18.32.3: "If so, the actual number of bytes written starting at
// location, offset, is returned." This server writes at most its advertised
// maximum transfer, 1,048,576 bytes: a larger WRITE is short at exactly that
// count, the file then holds exactly the first count bytes at the offset, and
// the RFC names no BADXDR for the larger count.
//= rfc8881.txt#section-18.32.3
//# The server MAY write fewer bytes than requested by the client.
#[test]
fn w_24_a_write_above_the_advertised_maximum_is_a_short_write() -> Result<()> {
    const WIRE_MAX: usize = 1 << 20;
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), b"")?;
    let data: Vec<u8> = (0..(WIRE_MAX as u32 + 2_000))
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let mut p = f.caller_sized(true, 1_052_672, 8192)?;
    for stable in [0, 2] {
        let reply = f.expect(
            &mut p,
            b"file",
            &write(ANONYMOUS, 0, stable, &data)?,
            0,
            "WRITE",
        )?;
        assert_eq!(
            Input(&reply.body).word()?,
            u32::try_from(WIRE_MAX).map_err(|_| BAD_XDR)?,
            "stable {stable}"
        );
        f.expect(&mut p, b"file", &commit(), 0, "COMMIT")?;
        assert_eq!(
            fs::read(f.root.join("file"))?.as_slice(),
            data.get(..WIRE_MAX).ok_or(BAD_XDR)?
        );
    }
    Ok(())
}

/// (eof, data) of a READ reply.
fn read_reply(reply: &Reply) -> Result<(bool, Vec<u8>)> {
    let mut x = Input(&reply.body);
    let eof = x.boolean()?;
    Ok((eof, x.opaque(usize::MAX >> 1)?.to_vec()))
}

// RFC 8881 18.22.3: "If offset is greater than or equal to the size of the
// file, the status NFS4_OK is returned with a data length set to zero and eof
// is set to TRUE." Count zero succeeds with zero bytes. eof is TRUE when
// offset + count reaches the size, otherwise FALSE; an empty file is always
// TRUE. The expected tuple is (data length, eof), derived from those words;
// the server reads at most 1 MiB at a time.
#[test]
fn read_offset_count_and_eof_table() -> Result<()> {
    const SIZES: [usize; 4] = [0, 1, 8, 4096];
    const WIRE_MAX: u64 = 1 << 20;
    for size in SIZES {
        let f = Fixture::new()?;
        let content: Vec<u8> = (0..size)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        fs::write(f.root.join("file"), &content)?;
        let mut p = f.caller_sized(true, 8192, 69_632)?;
        let size = size as u64;
        let offsets = [
            0,
            1,
            size.saturating_sub(1),
            size,
            size + 1,
            1 << 40,
            1 << 63,
            u64::MAX,
        ];
        let counts = [0u64, 1, 2, size.saturating_sub(1), size, size + 1, WIRE_MAX];
        for id in [ANONYMOUS, BYPASS] {
            for offset in offsets {
                for count in counts {
                    let label = format!("size {size} offset {offset} count {count} {id:?}");
                    let count32 = u32::try_from(count).map_err(|_| BAD_XDR)?;
                    let reply = f.expect(&mut p, b"file", &read(id, offset, count32), 0, &label)?;
                    let (eof, data) = read_reply(&reply)?;
                    let expected = count.min(size.saturating_sub(offset)).min(WIRE_MAX);
                    assert_eq!(data.len() as u64, expected, "{label}");
                    assert_eq!(eof, offset.saturating_add(expected) >= size, "{label}");
                    let start = usize::try_from(offset.min(size)).map_err(|_| BAD_XDR)?;
                    assert_eq!(
                        Some(data.as_slice()),
                        content.get(start..start + data.len()),
                        "{label}: bytes"
                    );
                }
            }
        }
    }
    Ok(())
}

// RFC 8881 18.22.3 (READ): "The server MAY return fewer bytes than
// requested" is the only licence to shorten a read; and "If the READ
// operation extends beyond the size of the file ... eof is returned as TRUE;
// otherwise, it is FALSE." So a read of more than the server's limit returns
// a prefix of the file, never more than asked for, and eof is FALSE while
// bytes remain beyond what was returned.
#[test]
fn r_04_a_large_read_returns_a_prefix_and_eof_only_when_nothing_remains() -> Result<()> {
    let f = Fixture::new()?;
    let data: Vec<u8> = (0..300_000_u32)
        .map(|i| u8::try_from(i % 249).unwrap_or(0))
        .collect();
    fs::write(f.root.join("file"), &data)?;
    let mut p = f.caller_sized(true, 8192, 69_632)?;
    for count in [70_000_u32, 300_000, 1_000_000] {
        let reply = f.expect(&mut p, b"file", &read(ANONYMOUS, 0, count), 0, "READ")?;
        let (eof, got) = read_reply(&reply)?;
        assert!(got.len() <= count as usize);
        assert_eq!(Some(got.as_slice()), data.get(..got.len()), "count {count}");
        assert_eq!(
            eof,
            got.len() >= data.len(),
            "count {count}: eof {eof}, got {}",
            got.len()
        );
    }
    Ok(())
}

// RFC 8881 18.32.3: WRITE beyond EOF extends the file, the gap reads as
// zeros (POSIX hole, 5.8.2.17 size), and the change attribute (5.8.1.4)
// differs after any modifying WRITE. UNSTABLE data is visible to READ.
#[test]
fn write_past_eof_extends_zero_fills_and_bumps_change() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), b"original")?;
    let mut p = f.caller_sized(true, 8192, 69_632)?;
    for stable in 0..3_u32 {
        let before = change_of(&f.expect(&mut p, b"file", &getattr_change(), 0, "GETATTR")?)?;
        let offset = 20 + 100 * u64::from(stable);
        let wrote = f.expect(
            &mut p,
            b"file",
            &write(ANONYMOUS, offset, stable, b"xy")?,
            0,
            "WRITE",
        )?;
        assert_eq!(
            wrote.words().first(),
            Some(&2),
            "stable {stable}: bytes written"
        );
        let after = change_of(&f.expect(&mut p, b"file", &getattr_change(), 0, "GETATTR")?)?;
        assert_ne!(before, after, "stable {stable}: change unchanged");
        let reply = f.expect(&mut p, b"file", &read(ANONYMOUS, 8, 100_000), 0, "READ")?;
        let (eof, data) = read_reply(&reply)?;
        assert!(eof);
        let gap = usize::try_from(offset - 8).map_err(|_| BAD_XDR)?;
        assert_eq!(data.len(), gap + 2, "stable {stable}");
        // The first 12 bytes past the old end are a hole in every round; later
        // rounds also see the earlier "xy" further on.
        assert!(
            data.get(..12).is_some_and(|g| g.iter().all(|b| *b == 0)),
            "the hole reads as zeros"
        );
        assert!(data.ends_with(b"xy"));
    }
    f.expect(&mut p, b"file", &commit(), 0, "COMMIT")?;
    assert_eq!(
        fs::read(f.root.join("file"))?.get(..8),
        Some(&b"original"[..])
    );
    Ok(())
}

// RFC 8881 18.30.3 and 18.32.3: data written UNSTABLE before a size change
// is not lost by the change; truncating drains the pending data first so the
// bytes below the new size survive and the verifier does not change.
#[test]
fn truncate_after_unstable_write_keeps_the_prefix_and_the_verifier() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), b"original")?;
    let mut p = f.caller_sized(true, 8192, 8192)?;
    let wrote = f.expect(
        &mut p,
        b"file",
        &write(ANONYMOUS, 0, 0, b"abcdefghij")?,
        0,
        "WRITE",
    )?;
    let words = wrote.words();
    assert_eq!(words.first(), Some(&10));
    let verifier = words.get(2..4).map(<[u32]>::to_vec);
    f.expect(&mut p, b"file", &truncate(ANONYMOUS, 4)?, 0, "SETATTR size")?;
    assert_eq!(fs::read(f.root.join("file"))?, b"abcd");
    let committed = f.expect(&mut p, b"file", &commit(), 0, "COMMIT")?;
    assert_eq!(committed.words().get(..2).map(<[u32]>::to_vec), verifier);
    Ok(())
}

// RFC 8881 2.4 of nothing but 8.1.5 and 9.1.8: a regular file reached through
// a stateid of a different file is BAD_STATEID, never a read of the other file.
#[test]
fn a_stateid_of_another_file_is_bad_stateid() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), b"original")?;
    fs::write(f.root.join("second"), b"second")?;
    let mut p = f.caller(true)?;
    let id = f
        .expect(&mut p, b"second", &open_fh(3, 0, b"owner")?, 0, "OPEN")?
        .stateid()?;
    f.expect(&mut p, b"file", &read(id, 0, 4), BAD_STATEID, "READ")?;
    f.expect(
        &mut p,
        b"file",
        &write(id, 0, 2, b"x")?,
        BAD_STATEID,
        "WRITE",
    )?;
    Ok(())
}

// RFC 8881 section 18.22.3 (READ): a directory current filehandle gets
// NFS4ERR_ISDIR, and so does WRITE (18.32.4), for the pseudo-root too. The
// sentence carries no requirement keyword, so it is not a Duvet annotation.
#[test]
fn read_and_write_on_the_pseudo_root_are_directory_errors() -> Result<()> {
    let f = Fixture::new()?;
    let mut p = f.caller(true)?;
    let got = f
        .at(&mut p, Place::Pseudo, &read(ANONYMOUS, 0, 4096))?
        .status;
    assert_eq!(got, ISDIR.0, "READ");
    for stable in 0..3 {
        let got = f
            .at(
                &mut p,
                Place::Pseudo,
                &write(ANONYMOUS, 0, stable, b"data")?,
            )?
            .status;
        assert_eq!(got, ISDIR.0, "WRITE stable {stable}");
    }
    // COMMIT's error list (15.2) has ISDIR for the same case, and it does not
    // consume the current filehandle's type check.
    assert_eq!(
        f.at(&mut p, Place::Pseudo, &commit())?.status,
        ISDIR.0,
        "COMMIT"
    );
    Ok(())
}

// RFC 8881 section 15.1.4.4: NFS4ERR_FBIG when a write would grow the file
// beyond the server's limit. Not a requirement sentence, so not a Duvet
// annotation.
#[test]
fn write_beyond_the_maximum_file_size_is_fbig() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), b"original")?;
    let mut p = f.caller(true)?;
    // The limit the server advertises: the maxfilesize attribute (27).
    let mut limit = Output::default();
    limit.words(&[OP_GETATTR, 1, 1 << 27]);
    let max = change_of(&f.expect(&mut p, b"file", &limit, 0, "GETATTR maxfilesize")?)?;
    for (offset, data) in [
        (max, &b"x"[..]),
        (max - 1, b"xy"),
        (1 << 63, b"x"),
        (u64::MAX, b"x"),
        (u64::MAX, b""),
    ] {
        for stable in [0, 2] {
            let got = f
                .on(&mut p, b"file", &write(ANONYMOUS, offset, stable, data)?)?
                .status;
            assert_eq!(got, FBIG.0, "{offset}");
        }
    }
    assert_eq!(fs::read(f.root.join("file"))?, b"original");
    Ok(())
}

// W-25. RFC 8881 18.32.3: "On success, the current filehandle retains its
// value." A following GETFH must still name the file.
#[test]
fn w_25_a_successful_write_leaves_the_current_filehandle_unchanged() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), b"original")?;
    let mut p = f.caller(true)?;
    let handle = f.handle_of(&mut p, b"file")?;
    let mut getfh = Output::default();
    getfh.word(10);
    let mut named = Output::default();
    named.words(&[10, 0]);
    named.opaque(&handle)?;
    for (stable, data) in [(0, &b"u"[..]), (1, b"d"), (2, b"f"), (2, b"")] {
        let write = write(ANONYMOUS, 0, stable, data)?;
        let reply = f.at_all(&mut p, Place::Child(b"file"), &[&write, &getfh])?;
        assert_eq!(reply.status, 0, "stable {stable}");
        assert!(
            reply.results.ends_with(&named.0),
            "stable {stable}: GETFH names the file"
        );
    }
    Ok(())
}

// W-23. RFC 8881 18.32.1 defines stable_how4 as UNSTABLE4 (0), DATA_SYNC4 (1)
// or FILE_SYNC4 (2). 15.1.1.1: a value outside an XDR enum is NFS4ERR_BADXDR,
// and the write must not take effect.
#[test]
fn w_23_a_write_with_an_undefined_stable_how_is_badxdr_and_changes_nothing() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), b"original")?;
    let mut p = f.caller(true)?;
    for stable in [3, 4, 0x8000_0000, u32::MAX] {
        let reply = f.on(&mut p, b"file", &write(ANONYMOUS, 0, stable, b"zzz")?)?;
        assert_eq!(reply.status, BAD_XDR.0, "stable {stable:#x}");
    }
    assert_eq!(fs::read(f.root.join("file"))?, b"original");
    Ok(())
}

// RFC 8881 18.32.3: "If the count is zero, the WRITE will succeed and return
// a count of zero subject to permissions checking", so no data moved; 5.8.1.4:
// change differs only when the object's data or metadata did. A zero-length
// WRITE at any stability level therefore leaves change, modification time,
// size and contents as they were.
#[test]
fn a_zero_length_write_changes_neither_data_nor_metadata() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), b"original")?;
    let mut p = f.caller(true)?;
    for (stable, byte) in [(0, b'a'), (1, b'b'), (2, b'c')] {
        let payload = [byte; 8];
        f.expect(
            &mut p,
            b"file",
            &write(ANONYMOUS, 0, stable, &payload)?,
            0,
            "WRITE",
        )?;
        let change = change_of(&f.expect(&mut p, b"file", &getattr_change(), 0, "GETATTR")?)?;
        let before = fs::metadata(f.root.join("file"))?;
        let empty = f.expect(
            &mut p,
            b"file",
            &write(ANONYMOUS, 0, stable, &[])?,
            0,
            "WRITE empty",
        )?;
        assert_eq!(empty.words().first(), Some(&0), "stable {stable}: count");
        let after_change =
            change_of(&f.expect(&mut p, b"file", &getattr_change(), 0, "GETATTR")?)?;
        assert_eq!(change, after_change, "stable {stable}: change");
        let after = fs::metadata(f.root.join("file"))?;
        assert_eq!(
            before.modified()?,
            after.modified()?,
            "stable {stable}: mtime"
        );
        assert_eq!(before.len(), after.len(), "stable {stable}: size");
        assert_eq!(fs::read(f.root.join("file"))?, payload);
        f.expect(&mut p, b"file", &commit(), 0, "COMMIT")?;
    }
    Ok(())
}

/// How a READ of `count` bytes at `offset` ends when `fill` operations that
/// have a result before it leave a reply (of at most `response` bytes) little
/// room: the COMPOUND's status and the bytes of data returned. None when the
/// operations alone do not fit (then the READ says nothing about its room).
fn read_with_room(
    f: &Fixture,
    peer: &mut Peer,
    fill: &[&Output],
    (offset, count): (u64, u32),
) -> Result<Option<(u32, usize)>> {
    let before = f.at_all(peer, Place::Child(b"file"), fill)?;
    if before.status != 0 {
        return Ok(None);
    }
    let read = read(ANONYMOUS, offset, count);
    let mut all = fill.to_vec();
    all.push(&read);
    let reply = f.at_all(peer, Place::Child(b"file"), &all)?;
    if reply.status != 0 {
        return Ok(Some((reply.status, 0)));
    }
    // opcode, status, eof, length, then the data padded to a word.
    let result = reply.bytes - before.bytes;
    Ok(Some((0, result.saturating_sub(16))))
}

// RFC 8881 §2.10.6.4: a reply never exceeds the negotiated response size;
// NFS4ERR_REP_TOO_BIG is the answer when it would. §18.22.3: "The server may
// choose to return fewer bytes than specified", but a READ that returns OK
// below the end of the file with no data makes no progress, so it must not
// happen: a request that cannot be given data fails with REP_TOO_BIG
// instead. A read that asks for no data, or starts at the end of the file
// ("eof is returned as TRUE"), needs no room for any, so both are answered in
// exactly the sizes their empty result fits, and there are sizes where
// they are and a read that has data to give is not.
#[test]
fn a_read_without_data_to_give_needs_no_room_for_data() -> Result<()> {
    const REP_TOO_BIG: u32 = 10_066;
    const OP_SAVEFH: u32 = 32;
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), vec![9; 100])?;
    let (mut save, change) = (Output::default(), getattr_change());
    save.word(OP_SAVEFH);
    let mut window = 0;
    for response in 256..260 {
        // One client per response size: a principal holds a bounded number.
        let mut peer = f.caller_sized(true, 8192, response)?;
        for (gets, saves) in (0..9).flat_map(|g| (0..5).map(move |s| (g, s))) {
            let mut fill: Vec<&Output> = vec![&change; gets];
            fill.extend(std::iter::repeat_n(&save, saves));
            let mut at = |offset, count| read_with_room(&f, &mut peer, &fill, (offset, count));
            let (Some(data), Some(zero), Some(at_eof)) = (at(0, 100)?, at(0, 0)?, at(100, 100)?)
            else {
                continue;
            };
            let case = format!("response {response}, {gets} GETATTR {saves} SAVEFH");
            assert!(
                data.0 == 0 && data.1 > 0 || data.0 == REP_TOO_BIG,
                "{case}: no progress or another error {data:?}"
            );
            assert_eq!(zero.1, 0, "{case}");
            assert_eq!(zero.0 == 0, at_eof.0 == 0, "{case}: {zero:?} {at_eof:?}");
            assert!([0, REP_TOO_BIG].contains(&zero.0), "{case}: {zero:?}");
            window += usize::from(zero.0 == 0 && data.0 == REP_TOO_BIG);
        }
    }
    assert!(window > 0, "a size with room for an empty read and no data");
    Ok(())
}

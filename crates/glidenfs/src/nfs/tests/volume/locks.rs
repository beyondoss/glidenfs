//! Byte-range lock rows through COMPOUND (RFC 8881 §8.2, §9, §18.10-18.12).
//! Each test names its audit row; every expectation is quoted from the RFC at
//! the test, never taken from what the server returns.
use super::namespace::assert_keeps_the_handle;
use super::*;
use crate::status::{BAD_STATE, DENIED, INVAL, OLD_STATEID, OPENMODE};

const MAX: u64 = u64::MAX;
const MAX_SEQ: u32 = u32::MAX;

/// (locktype, offset, length)
type Span = (u32, u64, u64);

/// READ_LT and WRITE_LT, RFC 8881 §18.10.1.
const READ_LT: u32 = 1;

/// A stateid with sequence `seq` and the twelve bytes `other`.
fn ident(seq: u32, other: [u8; 12]) -> Stateid {
    let word = |i: usize| {
        let mut w = [0; 4];
        if let Some(src) = other.get(4 * i..4 * i + 4) {
            w.copy_from_slice(src);
        }
        u32::from_be_bytes(w)
    };
    [seq, word(0), word(1), word(2)]
}

/// An export with two regular files, a fifo and a socket.
struct Lab {
    f: Fixture,
    _socket: std::os::unix::net::UnixListener,
}

fn lab() -> Result<Lab> {
    let f = Fixture::new()?;
    for name in ["item", "other"] {
        fs::write(f.root.join(name), b"")?;
    }
    let made = std::process::Command::new("mkfifo")
        .arg(f.root.join("fifo"))
        .status()?;
    assert!(made.success());
    let socket = std::os::unix::net::UnixListener::bind(f.root.join("sock"))?;
    Ok(Lab { f, _socket: socket })
}

/// LOCK with `new_lock_owner`: (open_seqid, lock_seqid, owner.clientid).
fn new_owner(span: Span, open: Stateid, ids: (u32, u32, u64), name: &[u8]) -> Result<Output> {
    let (kind, lo, len) = span;
    let (open_seq, lock_seq, clientid) = ids;
    let mut a = Output::default();
    a.words(&[OP_LOCK, kind, 0]);
    a.quad(lo);
    a.quad(len);
    a.words(&[1, open_seq]);
    stateid_words(&mut a, open);
    a.word(lock_seq);
    a.quad(clientid);
    a.opaque(name)?;
    Ok(a)
}

/// LOCK with `exist_lock_owner`.
fn existing(span: Span, lock: Stateid, lock_seq: u32) -> Output {
    let (kind, lo, len) = span;
    let mut a = Output::default();
    a.words(&[OP_LOCK, kind, 0]);
    a.quad(lo);
    a.quad(len);
    a.word(0);
    stateid_words(&mut a, lock);
    a.word(lock_seq);
    a
}

fn probe(span: Span, clientid: u64, name: &[u8]) -> Result<Output> {
    let (kind, lo, len) = span;
    let mut a = Output::default();
    a.words(&[OP_LOCKT, kind]);
    a.quad(lo);
    a.quad(len);
    a.quad(clientid);
    a.opaque(name)?;
    Ok(a)
}

fn unlock_span(span: Span, seqid: u32, state: Stateid) -> Output {
    let (kind, lo, len) = span;
    let mut a = Output::default();
    a.words(&[OP_LOCKU, kind, seqid]);
    stateid_words(&mut a, state);
    a.quad(lo);
    a.quad(len);
    a
}

impl Lab {
    /// OPEN of `name` for `access` by `owner`: the open stateid.
    fn open(&self, p: &mut Peer, name: &[u8], owner: &[u8], access: u32) -> Result<Stateid> {
        let reply = self
            .f
            .at(p, Place::Child(name), &open_fh(access, 0, owner)?)?;
        assert_eq!(reply.status, 0, "OPEN {name:?}");
        reply.stateid()
    }

    /// The status of `op` on `name`.
    fn status(&self, p: &mut Peer, name: &[u8], op: &Output) -> Result<u32> {
        Ok(self.f.on(p, name, op)?.status)
    }

    /// `op` on `name`, which must succeed: the stateid it returns.
    fn granted(&self, p: &mut Peer, name: &[u8], op: &Output) -> Result<Stateid> {
        let reply = self.f.on(p, name, op)?;
        assert_eq!(reply.status, 0, "granted");
        reply.stateid()
    }
}

/// The holder a denial names: (offset, length, clientid, owner).
fn denial(reply: &Reply) -> Result<(u64, u64, u64, Vec<u8>)> {
    let mut x = Input(&reply.results);
    x.word()?;
    assert_eq!(x.word()?, DENIED.0, "a denial");
    let (lo, len) = (x.quad()?, x.quad()?);
    x.word()?;
    Ok((lo, len, x.quad()?, x.opaque(1024)?.to_vec()))
}

/// RFC 8881 §18.10.3, restated for the three operations by §18.11.3 and
/// §18.12.3: NFS4ERR_INVAL when the length is zero, or when it is not
/// all-ones and offset + length exceeds 2^64-1.
fn range_is_valid(lo: u64, len: u64) -> bool {
    len != 0 && (len == MAX || lo.checked_add(len).is_some())
}

// LK-04, LK-05, LK-06. §18.10.3: the 32-bit-server NFS4ERR_BAD_RANGE (10042)
// is inapplicable to a 64-bit server, so every row of the table is OK or
// INVAL, for LOCK, LOCKT and LOCKU alike.
#[test]
fn lk_04_05_06_invalid_ranges_are_inval_for_lock_lockt_locku_and_never_bad_range() -> Result<()> {
    let table = [
        (0, 0),
        (MAX, 0),
        (0, 1),
        (0, MAX),
        (5, MAX),
        (MAX, MAX),
        (MAX, 1),
        (MAX - 1, 1),
        (MAX - 1, 2),
        (MAX - 5, 5),
        (MAX - 5, 6),
        (1 << 63, 1 << 63),
        (1 << 63, (1 << 63) - 1),
        (1, MAX - 1),
        (2, MAX - 1),
    ];
    let l = lab()?;
    let mut p = l.f.caller(true)?;
    let open_a = l.open(&mut p, b"item", b"o", 3)?;
    let open_b = l.open(&mut p, b"other", b"o", 3)?;
    let held = l.granted(
        &mut p,
        b"other",
        &new_owner((2, 0, 1), open_b, (0, 0, 1), b"lk")?,
    )?;
    for (lo, len) in table {
        let want = if range_is_valid(lo, len) { 0 } else { INVAL.0 };
        let label = format!("({lo}, {len})");
        let lockt = l.status(&mut p, b"item", &probe((2, lo, len), 1, b"lk")?)?;
        assert_eq!(lockt, want, "LOCKT {label}");
        let lock = l.status(
            &mut p,
            b"item",
            &new_owner((1, lo, len), open_a, (0, 0, 1), b"lk")?,
        )?;
        assert_eq!(lock, want, "LOCK {label}");
        let locku = l.status(
            &mut p,
            b"other",
            &unlock_span((2, lo, len), 0, ident(0, other_of(held))),
        )?;
        assert_eq!(locku, want, "LOCKU {label}");
    }
    Ok(())
}

/// The twelve `other` bytes of a stateid.
fn other_of(id: Stateid) -> [u8; 12] {
    let mut out = [0; 12];
    for (chunk, word) in out.chunks_exact_mut(4).zip(id.iter().skip(1)) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

// LK-10, LK-29. §18.10.3: open_seqid and lock_seqid "MUST be ignored"; §18.12.3:
// the LOCKU seqid "MUST ignore it".
#[test]
fn lk_10_29_lock_and_open_seqids_are_ignored() -> Result<()> {
    let seqs = [0, 1, 2, 0x7fff_ffff, u32::MAX, 0xdead_beef];
    let l = lab()?;
    let mut p = l.f.caller(true)?;
    let open = l.open(&mut p, b"item", b"o", 3)?;
    for (lo, seq) in (0_u64..).step_by(10).zip(seqs) {
        let name = lo.to_be_bytes();
        let id = l.granted(
            &mut p,
            b"item",
            &new_owner((1, lo, 1), open, (seq, seq, 1), &name)?,
        )?;
        let id = l.granted(&mut p, b"item", &existing((1, lo + 2, 1), id, seq))?;
        l.granted(&mut p, b"item", &unlock_span((1, lo + 2, 1), seq, id))?;
    }
    Ok(())
}

// LK-11, LK-12. §18.10.3 and §18.11.3: the clientid of the lock_owner "MUST be
// ignored"; the server derives the client from the session.
#[test]
fn lk_11_12_the_clientid_inside_a_lock_owner_is_ignored() -> Result<()> {
    let l = lab()?;
    let (mut holder, mut other) = (l.f.caller(true)?, l.f.caller(true)?);
    let open = l.open(&mut holder, b"item", b"o", 3)?;
    // The holder names a bogus client in its lock_owner: still granted.
    l.granted(
        &mut holder,
        b"item",
        &new_owner((2, 0, 10), open, (0, 0, 0xdead), b"a")?,
    )?;
    let theirs = l.open(&mut other, b"item", b"p", 3)?;
    let claims = [0, 1, 2, 0xdead, MAX];
    let mut holder_client = None;
    for claimed in claims {
        // LOCKT and LOCK by the other client conflict whatever clientid it
        // claims, and even under the holder's owner name.
        for name in [&b"a"[..], b"b"] {
            let reply =
                l.f.on(&mut other, b"item", &probe((2, 0, 1), claimed, name)?)?;
            assert_eq!(reply.status, DENIED.0, "LOCKT claiming {claimed}");
            let (_, _, client, owner) = denial(&reply)?;
            // The denial names the holder as the server knows it, every time.
            assert_eq!(*holder_client.get_or_insert(client), client);
            assert_eq!(owner, b"a");
            let got = l.status(
                &mut other,
                b"item",
                &new_owner((2, 0, 1), theirs, (0, 0, claimed), name)?,
            )?;
            assert_eq!(got, DENIED.0, "LOCK claiming {claimed}");
        }
    }
    assert!(
        !claims.contains(&holder_client.ok_or(BAD_XDR)?),
        "the server's client id"
    );
    // The holder never conflicts with itself, whichever client it names.
    for claimed in claims {
        assert_eq!(
            l.status(&mut holder, b"item", &probe((2, 0, 10), claimed, b"a")?)?,
            0
        );
    }
    let reply = l.f.on(&mut other, b"item", &probe((2, 0, 1), 1, b"a")?)?;
    let (lo, len, _, _) = denial(&reply)?;
    assert_eq!((lo, len), (0, 10));
    Ok(())
}

// LK-17. §18.10.3, §18.11.3 and §18.12.3: on success the current filehandle
// retains its value.
#[test]
fn lk_17_the_current_filehandle_survives_lock_lockt_and_locku() -> Result<()> {
    let l = lab()?;
    let mut p = l.f.caller(true)?;
    let open = l.open(&mut p, b"item", b"o", 3)?;
    let lock = new_owner((2, 0, 1), open, (0, 0, 1), b"a")?;
    assert_keeps_the_handle(&l.f, &mut p, b"item", &lock, "LOCK")?;
    // The lock exists now: take its stateid with a second owner's probe-free path.
    assert_keeps_the_handle(&l.f, &mut p, b"item", &probe((2, 5, 1), 1, b"a")?, "LOCKT")?;
    let id = l.granted(
        &mut p,
        b"item",
        &new_owner((2, 7, 1), open, (0, 0, 1), b"b")?,
    )?;
    assert_keeps_the_handle(
        &l.f,
        &mut p,
        b"item",
        &unlock_span((2, 7, 1), 0, id),
        "LOCKU",
    )?;
    Ok(())
}

// LK-27. §18.12.3: the server "MUST accept any legal value for locktype"; it
// has no effect on the unlock.
#[test]
fn lk_27_locku_accepts_every_legal_locktype() -> Result<()> {
    let l = lab()?;
    let (mut a, mut b) = (l.f.caller(true)?, l.f.caller(true)?);
    for held_kind in [1_u32, 2] {
        for kind in 1_u32..=4 {
            let open = l.open(&mut a, b"item", format!("o{held_kind}{kind}").as_bytes(), 3)?;
            let name = format!("l{held_kind}{kind}");
            let id = l.granted(
                &mut a,
                b"item",
                &new_owner((held_kind, 0, 10), open, (0, 0, 1), name.as_bytes())?,
            )?;
            let got = l.status(&mut a, b"item", &unlock_span((kind, 0, 10), 0, id))?;
            assert_eq!(got, 0, "LOCKU of a {held_kind} lock as type {kind}");
            assert_eq!(
                l.status(&mut b, b"item", &probe((2, 0, 10), 2, b"x")?)?,
                0,
                "unlocked"
            );
            l.f.at(&mut a, Place::Child(b"item"), &close(open))?;
        }
    }
    Ok(())
}

// LK-36. §8.2.2: OLD_STATEID below the current seqid, BAD_STATEID above it,
// zero means the current one. §8.2.4: a wrong `other` is BAD_STATEID.
#[test]
fn lk_36_lock_stateid_validation_for_locku_and_lock() -> Result<()> {
    let l = lab()?;
    let mut p = l.f.caller(true)?;
    let open = l.open(&mut p, b"item", b"o", 3)?;
    let first = l.granted(
        &mut p,
        b"item",
        &new_owner((1, 0, 1), open, (0, 0, 1), b"a")?,
    )?;
    let cur = l.granted(&mut p, b"item", &existing((1, 2, 1), first, 0))?;
    assert_eq!(cur.first(), Some(&2));
    let other = other_of(cur);
    let cases = [
        (ident(1, other), OLD_STATEID.0),
        (ident(3, other), BAD_STATE.0),
        (ident(100, other), BAD_STATE.0),
        (ident(2, [9; 12]), BAD_STATE.0),
        (ident(0, [9; 12]), BAD_STATE.0),
    ];
    for (id, want) in cases {
        let locku = l.status(&mut p, b"item", &unlock_span((1, 50, 1), 0, id))?;
        assert_eq!(locku, want, "LOCKU {id:?}");
        let lock = l.status(&mut p, b"item", &existing((1, 60, 1), id, 0))?;
        assert_eq!(lock, want, "LOCK {id:?}");
    }
    // Nothing above changed state: seqid 0 and the exact seqid both work.
    let third = l.granted(&mut p, b"item", &existing((1, 70, 1), ident(0, other), 0))?;
    assert_eq!(third, ident(3, other));
    l.granted(
        &mut p,
        b"item",
        &unlock_span((1, 70, 1), 0, ident(3, other)),
    )?;
    Ok(())
}

// LK-38, LK-43. §8.2.4: "table entry does not match the current filehandle"
// is BAD_STATEID, for lock stateids (LOCKU, LOCK) and for the open stateid of
// a new lock-owner.
#[test]
fn lk_38_43_a_stateid_of_another_file_is_bad_stateid() -> Result<()> {
    let l = lab()?;
    let mut p = l.f.caller(true)?;
    let open_a = l.open(&mut p, b"item", b"o", 3)?;
    let lock_a = l.granted(
        &mut p,
        b"item",
        &new_owner((2, 0, 1), open_a, (0, 0, 1), b"a")?,
    )?;
    let open_b = l.open(&mut p, b"other", b"o2", 3)?;
    let unlock = l.status(&mut p, b"other", &unlock_span((2, 0, 1), 0, lock_a))?;
    assert_eq!(unlock, BAD_STATE.0);
    assert_eq!(
        l.status(&mut p, b"other", &existing((2, 0, 1), lock_a, 0))?,
        BAD_STATE.0
    );
    let got = l.status(
        &mut p,
        b"other",
        &new_owner((2, 0, 1), open_a, (0, 0, 1), b"n")?,
    )?;
    assert_eq!(got, BAD_STATE.0);
    // The same requests with the file's own stateids succeed.
    l.granted(
        &mut p,
        b"other",
        &new_owner((2, 0, 1), open_b, (0, 0, 1), b"n")?,
    )?;
    Ok(())
}

// LK-39. §8.2.4: a stateid that does not represent byte-range locks passed to
// LOCKU or to the non-new-owner case of LOCK, or one that does not represent
// an open passed to CLOSE, OPEN_DOWNGRADE or the open slot of a new
// lock-owner, "MUST" be BAD_STATEID.
#[test]
fn lk_39_a_stateid_of_the_wrong_type_is_bad_stateid() -> Result<()> {
    let l = lab()?;
    let mut p = l.f.caller(true)?;
    let open = l.open(&mut p, b"item", b"o", 3)?;
    let lock = l.granted(
        &mut p,
        b"item",
        &new_owner((2, 0, 1), open, (0, 0, 1), b"a")?,
    )?;
    assert_eq!(
        l.status(&mut p, b"item", &unlock_span((2, 0, 1), 0, open))?,
        BAD_STATE.0
    );
    assert_eq!(
        l.status(&mut p, b"item", &existing((2, 5, 1), open, 0))?,
        BAD_STATE.0
    );
    let got = l.status(
        &mut p,
        b"item",
        &new_owner((2, 5, 1), lock, (0, 0, 1), b"b")?,
    )?;
    assert_eq!(got, BAD_STATE.0);
    assert_eq!(
        l.status(&mut p, b"item", &close(lock))?,
        BAD_STATE.0,
        "CLOSE"
    );
    assert_eq!(
        l.status(&mut p, b"item", &downgrade(lock, 1, 0))?,
        BAD_STATE.0,
        "OPEN_DOWNGRADE"
    );
    Ok(())
}

// LK-40. §8.2.3: an all-zero or all-ones `other` with any seqid but the
// defined combinations is BAD_STATEID; a defined combination not appropriate
// to the operation (anonymous, READ bypass) is BAD_STATEID too; {1, 0} with
// no current stateid is BAD_STATEID; {UINT32_MAX, 0} is invalid.
#[test]
fn lk_40_special_stateids_are_bad_stateid_for_lock_operations() -> Result<()> {
    let specials = [
        ident(0, [0; 12]),
        ident(MAX_SEQ, [0xff; 12]),
        ident(MAX_SEQ, [0; 12]),
        ident(0, [0xff; 12]),
        ident(2, [0; 12]),
        ident(1, [0xff; 12]),
        ident(1, [0; 12]), // current stateid, but this compound has none
    ];
    let l = lab()?;
    let mut p = l.f.caller(true)?;
    for id in specials {
        let locku = l.status(&mut p, b"item", &unlock_span((2, 0, 1), 0, id))?;
        assert_eq!(locku, BAD_STATE.0, "LOCKU {id:?}");
        let lock = l.status(&mut p, b"item", &existing((2, 0, 1), id, 0))?;
        assert_eq!(lock, BAD_STATE.0, "LOCK {id:?}");
        let slot = l.status(&mut p, b"item", &new_owner((2, 0, 1), id, (0, 0, 1), b"a")?)?;
        assert_eq!(slot, BAD_STATE.0, "LOCK open slot {id:?}");
    }
    Ok(())
}

// LK-41. §8.2.3: {seqid 1, other 0} is "the last stateid returned by an
// operation within the COMPOUND", passed with seqid zero. One COMPOUND: OPEN,
// LOCK of a new owner, LOCK again and LOCKU, each on the current stateid.
#[test]
fn lk_41_the_current_stateid_after_open_and_lock_feeds_the_next_lock_operation() -> Result<()> {
    let l = lab()?;
    let mut p = l.f.caller(true)?;
    let current = ident(1, [0; 12]);
    let ops = [
        open_fh(3, 0, b"o")?,
        new_owner((2, 0, 1), current, (0, 0, 1), b"a")?,
        existing((2, 5, 1), current, 0),
        unlock_span((2, 5, 1), 0, current),
    ];
    let reply = l.f.at_all(
        &mut p,
        Place::Child(b"item"),
        &ops.iter().collect::<Vec<_>>(),
    )?;
    assert_eq!(reply.status, 0, "every operation takes the current stateid");
    // Each LOCK and LOCKU result is opcode, status and a stateid: 24 bytes.
    let tail = reply.results.len().checked_sub(72).ok_or(BAD_XDR)?;
    let mut x = Input(reply.results.get(tail..).ok_or(BAD_XDR)?);
    let mut ids = Vec::new();
    for want in [OP_LOCK, OP_LOCK, OP_LOCKU] {
        assert_eq!((x.word()?, x.word()?), (want, 0));
        ids.push([x.word()?, x.word()?, x.word()?, x.word()?]);
    }
    let [first, second, third] = ids[..] else {
        return Err(BAD_XDR);
    };
    assert_eq!((&second[1..], second[0]), (&first[1..], 2));
    assert_eq!((&third[1..], third[0]), (&first[1..], 3));
    // A new COMPOUND has no current stateid.
    let got = l.status(&mut p, b"item", &unlock_span((2, 0, 1), 0, current))?;
    assert_eq!(got, BAD_STATE.0);
    Ok(())
}

// LK-42, LK-60. §15.1.8.8: OPENMODE is an operation "not sanctioned by the
// stateid (e.g., writing to a file opened for read-only access)". §9.1.2:
// READ/WRITE with a lock stateid use the access mode of the associated open;
// WRITE "MUST" be OPENMODE without write access; READ on a write-only open
// "MAY" be allowed.
#[test]
fn lk_42_60_lock_and_io_follow_the_access_mode_of_the_open() -> Result<()> {
    let l = lab()?;
    let mut p = l.f.caller(true)?;
    let io = |l: &Lab, p: &mut Peer, id: Stateid, access: u32| -> Result<u32> {
        let op = if access == 1 {
            read(id, 0, 1)
        } else {
            write(id, 0, 0, b"x")?
        };
        l.status(p, b"item", &op)
    };
    let read_open = l.open(&mut p, b"item", b"r", 1)?;
    let got = l.status(
        &mut p,
        b"item",
        &new_owner((2, 0, 1), read_open, (0, 0, 1), b"w")?,
    )?;
    assert_eq!(got, OPENMODE.0, "a write lock on a read open");
    let read_lock = l.granted(
        &mut p,
        b"item",
        &new_owner((READ_LT, 0, 1), read_open, (0, 0, 1), b"w")?,
    )?;
    assert_eq!(io(&l, &mut p, read_lock, 1)?, 0);
    assert_eq!(io(&l, &mut p, read_lock, 2)?, OPENMODE.0);
    let write_open = l.open(&mut p, b"item", b"x", 2)?;
    let write_lock = l.granted(
        &mut p,
        b"item",
        &new_owner((2, 5, 1), write_open, (0, 0, 1), b"y")?,
    )?;
    assert_eq!(io(&l, &mut p, write_lock, 2)?, 0);
    let read_on_write = l.status(
        &mut p,
        b"item",
        &new_owner((READ_LT, 6, 1), write_open, (0, 0, 1), b"z")?,
    )?;
    assert!(read_on_write == 0 || read_on_write == OPENMODE.0);
    let both = l.open(&mut p, b"item", b"b", 3)?;
    let both_lock = l.granted(
        &mut p,
        b"item",
        &new_owner((2, 9, 1), both, (0, 0, 1), b"v")?,
    )?;
    assert_eq!(io(&l, &mut p, both_lock, 1)?, 0);
    assert_eq!(io(&l, &mut p, both_lock, 2)?, 0);
    // Lock stateids follow the same validation as open stateids.
    let ahead = with_seq(both_lock, both_lock[0] + 1);
    assert_eq!(io(&l, &mut p, ahead, 1)?, BAD_STATE.0);
    Ok(())
}

fn with_seq(id: Stateid, seq: u32) -> Stateid {
    [seq, id[1], id[2], id[3]]
}

// LK-59. §9.1.2: advisory locks "have no effect on READs or WRITEs"; the
// server enforces no mandatory locks (LOCKED is only for share reservations).
#[test]
fn lk_59_advisory_locks_do_not_gate_read_or_write() -> Result<()> {
    let l = lab()?;
    let (mut a, mut b) = (l.f.caller(true)?, l.f.caller(true)?);
    let open = l.open(&mut a, b"item", b"o", 3)?;
    l.granted(
        &mut a,
        b"item",
        &new_owner((2, 0, 100), open, (0, 0, 1), b"a")?,
    )?;
    assert_eq!(
        l.status(&mut b, b"item", &read(ANONYMOUS, 0, 1))?,
        0,
        "READ"
    );
    assert_eq!(
        l.status(&mut b, b"item", &write(ANONYMOUS, 0, 0, b"x")?)?,
        0,
        "WRITE"
    );
    assert_eq!(
        l.status(&mut b, b"item", &read(BYPASS, 0, 1))?,
        0,
        "READ bypass"
    );
    Ok(())
}

// LK-43. §8.2.2 and §18.10.3: the open stateid of a new lock-owner is
// validated like any other: older seqid OLD_STATEID, newer BAD_STATEID,
// another client's or a wrong `other` BAD_STATEID.
#[test]
fn lk_43_new_lock_owner_checks_the_open_stateid_seqid() -> Result<()> {
    let l = lab()?;
    let (mut a, mut b) = (l.f.caller(true)?, l.f.caller(true)?);
    let first = l.open(&mut a, b"item", b"o", 3)?;
    let reply =
        l.f.at(&mut a, Place::Child(b"item"), &downgrade(first, 3, 0))?;
    let second = reply.stateid()?;
    assert_eq!((&second[1..], second[0]), (&first[1..], first[0] + 1));
    let new = |id| new_owner((2, 0, 1), id, (0, 0, 1), b"n");
    assert_eq!(l.status(&mut a, b"item", &new(first)?)?, OLD_STATEID.0);
    for bad in [with_seq(second, second[0] + 1), ident(second[0], [9; 12])] {
        assert_eq!(l.status(&mut a, b"item", &new(bad)?)?, BAD_STATE.0);
    }
    assert_eq!(l.status(&mut b, b"item", &new(second)?)?, BAD_STATE.0);
    l.granted(&mut a, b"item", &new(second)?)?;
    Ok(())
}

// LK-48. §18.48.3: one status per stateid, in order, with the validation of
// §8.2.
#[test]
fn lk_48_test_stateid_reports_each_lock_stateid() -> Result<()> {
    let l = lab()?;
    let mut p = l.f.caller(true)?;
    let open = l.open(&mut p, b"item", b"o", 3)?;
    let first = l.granted(
        &mut p,
        b"item",
        &new_owner((2, 0, 1), open, (0, 0, 1), b"a")?,
    )?;
    let cur = l.granted(&mut p, b"item", &existing((2, 2, 1), first, 0))?;
    let ids = [
        cur,
        with_seq(cur, 0),
        first,
        with_seq(cur, cur[0] + 1),
        ident(cur[0], [9; 12]),
        open,
    ];
    let reply = l.f.at(&mut p, Place::Nothing, &test_stateid(&ids)?)?;
    assert_eq!(reply.status, 0);
    let mut x = Input(&reply.body);
    assert_eq!(x.word()?, 6);
    let got: Vec<u32> = (0..6)
        .map(|_| x.word())
        .collect::<std::result::Result<_, _>>()?;
    assert_eq!(got, [0, 0, OLD_STATEID.0, BAD_STATE.0, BAD_STATE.0, 0]);
    Ok(())
}

// LK-50. RELEASE_LOCKOWNER is not implemented in 4.1, so an owner's state is
// held until CLOSE, FREE_STATEID or lease expiry. At the cap LOCK must fail
// visibly (SERVERFAULT, a full table, §15.1.1.6) without partial state, and
// succeed again after FREE_STATEID releases an owner; CLOSE releases every
// owner of the open.
#[test]
fn lk_50_the_lock_owner_table_is_bounded_visibly_and_recovers_after_free_stateid() -> Result<()> {
    let l = lab()?;
    let mut p = l.f.caller(true)?;
    let open = l.open(&mut p, b"item", b"o", 3)?;
    let mut ids = Vec::new();
    let cap = u32::try_from(glidenfs_state::Limits::export().lock_states).unwrap_or(0);
    for i in 0..cap {
        ids.push(l.granted(
            &mut p,
            b"item",
            &new_owner((1, 0, 1), open, (0, 0, 1), &i.to_be_bytes())?,
        )?);
    }
    let overflow = new_owner((1, 0, 1), open, (0, 0, 1), b"one-too-many")?;
    assert_eq!(
        l.status(&mut p, b"item", &overflow)?,
        crate::status::SERVERFAULT.0
    );
    let first = *ids.first().ok_or(BAD_XDR)?;
    let first = l.granted(&mut p, b"item", &unlock_span((1, 0, 1), 0, first))?;
    let freed = l.f.at(&mut p, Place::Nothing, &free_stateid(first))?;
    assert_eq!(freed.status, 0, "FREE_STATEID");
    l.granted(&mut p, b"item", &overflow)?;
    assert_eq!(l.status(&mut p, b"item", &close(open))?, 0, "CLOSE");
    // Every owner of the open is gone: a fresh open takes a full table again.
    let open = l.open(&mut p, b"item", b"o2", 3)?;
    l.granted(
        &mut p,
        b"item",
        &new_owner((1, 0, 1), open, (0, 0, 1), b"fresh")?,
    )?;
    Ok(())
}

//! Independent tests for the byte-range locking rows of
//! `verify/audit/locking-isolation.md` (Part A) that had none. Each expected
//! outcome comes from the RFC 8881 text cited at the test, never from what the
//! code returned. Test names carry the row id.
use super::tests::{FIRST, SECOND, denial, lock_args, reclaim_open, restart, run};
use super::*;
use crate::status::{
    BAD_STATE, DELAY, DENIED, INVAL, LOCKS_HELD, OLD_STATEID, OPENMODE, WRONG_TYPE,
};

const MAX: u64 = u64::MAX;

/// A disposable export with two regular files, a fifo and a socket.
mod independent;

fn lab(test: impl FnOnce(&Volume) -> Result<()>) -> Result<()> {
    let path = std::env::temp_dir().join(format!(
        "glidenfs-lock-gaps-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&path)?;
    let work = || -> Result<()> {
        for name in ["item", "other"] {
            std::fs::write(path.join(name), b"")?;
        }
        let made = std::process::Command::new("mkfifo")
            .arg(path.join("fifo"))
            .status()?;
        assert!(made.success());
        let _socket = std::os::unix::net::UnixListener::bind(path.join("sock"))?;
        test(&Volume::new(&path)?)
    };
    let result = work();
    std::fs::remove_dir_all(path)?;
    result
}

fn on<'a>(volume: &'a Volume, client: u64, name: &[u8]) -> Result<Files<'a>> {
    let mut files = volume.compound(ClientId(client));
    files.set(Handle::Real(volume.open_child(&volume.root, name)?));
    // RFC 8881 18.51.3: locking before RECLAIM_COMPLETE is GRACE.
    files.reclaimed()?;
    Ok(files)
}

fn open_as(files: &mut Files<'_>, owner: &[u8], access: u32) -> Result<StateId> {
    let mut args = Output::default();
    args.words(&[0, access, 0]);
    args.quad(0);
    args.opaque(owner)?;
    args.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
    let mut out = Output::default();
    files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    StateId::decode(&mut Input(&out.0))
}

fn ident(seq: u32, other: [u8; 12]) -> StateId {
    StateId {
        seq,
        other: Other(other),
    }
}

/// (locktype, offset, length)
type Span = (u32, u64, u64);

/// LOCK with `new_lock_owner`: (open_seqid, lock_seqid, owner.clientid).
fn new_owner(span: Span, open: StateId, ids: (u32, u32, u64), name: &[u8]) -> Result<Output> {
    let (kind, lo, len) = span;
    let (open_seq, lock_seq, clientid) = ids;
    let mut a = Output::default();
    a.words(&[kind, 0]);
    a.quad(lo);
    a.quad(len);
    a.words(&[1, open_seq]);
    open.encode(&mut a);
    a.word(lock_seq);
    a.quad(clientid);
    a.opaque(name)?;
    Ok(a)
}

/// LOCK with `exist_lock_owner`.
fn existing(span: Span, lock: StateId, lock_seq: u32) -> Output {
    let (kind, lo, len) = span;
    let mut a = Output::default();
    a.words(&[kind, 0]);
    a.quad(lo);
    a.quad(len);
    a.word(0);
    lock.encode(&mut a);
    a.word(lock_seq);
    a
}

fn probe(span: Span, clientid: u64, name: &[u8]) -> Result<Output> {
    let (kind, lo, len) = span;
    let mut a = Output::default();
    a.word(kind);
    a.quad(lo);
    a.quad(len);
    a.quad(clientid);
    a.opaque(name)?;
    Ok(a)
}

fn unlock(span: Span, seqid: u32, state: StateId) -> Output {
    let (kind, lo, len) = span;
    let mut a = Output::default();
    a.words(&[kind, seqid]);
    state.encode(&mut a);
    a.quad(lo);
    a.quad(len);
    a
}

fn status(files: &mut Files<'_>, op: u32, args: &Output) -> Result<()> {
    run(files, op, args).0
}

fn granted(files: &mut Files<'_>, op: u32, args: &Output) -> Result<StateId> {
    let (result, out) = run(files, op, args);
    result?;
    StateId::decode(&mut Input(&out))
}

fn id_arg(id: StateId) -> Output {
    let mut a = Output::default();
    id.encode(&mut a);
    a
}

fn free(files: &mut Files<'_>, id: StateId) -> Result<()> {
    files.operation(
        45,
        &mut Input(&id_arg(id).0),
        &mut Output::default(),
        Budget::UNLIMITED,
    )
}

fn test_ids(files: &Files<'_>, ids: &[StateId]) -> Result<Vec<u32>> {
    let mut a = Output::default();
    a.word(u32::try_from(ids.len()).map_err(|_| INVAL)?);
    for id in ids {
        id.encode(&mut a);
    }
    let mut out = Output::default();
    files.test_stateids_wire(&mut Input(&a.0), &mut out)?;
    let mut x = Input(&out.0);
    let n = x.word()?;
    (0..n).map(|_| x.word()).collect()
}

fn close(files: &mut Files<'_>, id: StateId) -> Result<()> {
    let mut a = Output::default();
    a.word(0);
    id.encode(&mut a);
    files.operation(
        4,
        &mut Input(&a.0),
        &mut Output::default(),
        Budget::UNLIMITED,
    )
}

fn downgrade(files: &mut Files<'_>, id: StateId, access: u32) -> Result<StateId> {
    let mut a = Output::default();
    id.encode(&mut a);
    a.words(&[0, access, 0]);
    let mut out = Output::default();
    files.operation(21, &mut Input(&a.0), &mut out, Budget::UNLIMITED)?;
    StateId::decode(&mut Input(&out.0))
}

fn io(files: &Files<'_>, id: StateId, access: u32) -> Result<()> {
    files.fd_wire(&mut Input(&id_arg(id).0), access).map(|_| ())
}

/// RFC 8881 §18.10.3, restated for the three operations by §18.11.3 and
/// §18.12.3: NFS4ERR_INVAL when the length is zero, or when it is not
/// all-ones and offset + length exceeds 2^64-1.
fn range_is_valid(lo: u64, len: u64) -> bool {
    len != 0 && (len == MAX || lo.checked_add(len).is_some())
}

#[test]
fn lk_04_05_06_invalid_ranges_are_inval_for_lock_lockt_locku_and_never_bad_range() -> Result<()> {
    // §18.10.3: the 32-bit-server NFS4ERR_BAD_RANGE (10042) is inapplicable
    // to a 64-bit server, so every row of the table is OK or INVAL.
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
    lab(|volume| {
        let mut a = on(volume, 1, b"item")?;
        let open_a = open_as(&mut a, b"o", 3)?;
        let mut b = on(volume, 1, b"other")?;
        let open_b = open_as(&mut b, b"o", 3)?;
        let held = granted(&mut b, 12, &new_owner((2, 0, 1), open_b, (0, 0, 1), b"lk")?)?;
        for (lo, len) in table {
            let want = if range_is_valid(lo, len) {
                Ok(())
            } else {
                Err(INVAL)
            };
            let label = format!("({lo}, {len})");
            let lockt = status(&mut a, 13, &probe((2, lo, len), 1, b"lk")?);
            assert_eq!(lockt, want, "LOCKT {label}");
            let lock = status(
                &mut a,
                12,
                &new_owner((1, lo, len), open_a, (0, 0, 1), b"lk")?,
            );
            assert_eq!(lock, want, "LOCK {label}");
            let locku = status(&mut b, 14, &unlock((2, lo, len), 0, ident(0, held.other.0)));
            assert_eq!(locku, want, "LOCKU {label}");
        }
        Ok(())
    })
}

#[test]
fn lk_10_29_lock_and_open_seqids_are_ignored() -> Result<()> {
    // §18.10.3 (open_seqid, lock_seqid "MUST be ignored"), §18.12.3 (LOCKU
    // seqid "MUST ignore it").
    let seqs = [0, 1, 2, 0x7fff_ffff, u32::MAX, 0xdead_beef];
    lab(|volume| {
        let mut f = on(volume, 1, b"item")?;
        let open = open_as(&mut f, b"o", 3)?;
        for (lo, seq) in (0_u64..).step_by(10).zip(seqs) {
            let name = lo.to_be_bytes();
            let id = granted(
                &mut f,
                12,
                &new_owner((1, lo, 1), open, (seq, seq, 1), &name)?,
            )?;
            let id = granted(&mut f, 12, &existing((1, lo + 2, 1), id, seq))?;
            granted(&mut f, 14, &unlock((1, lo + 2, 1), seq, id))?;
        }
        Ok(())
    })
}

#[test]
fn lk_11_12_the_clientid_inside_a_lock_owner_is_ignored() -> Result<()> {
    // §18.10.3 / §18.11.3: the clientid of the lock_owner "MUST be ignored";
    // the server derives the client from the session.
    lab(|volume| {
        let mut holder = on(volume, 1, b"item")?;
        let open = open_as(&mut holder, b"o", 3)?;
        // The holder names a bogus client in its lock_owner: still granted.
        granted(
            &mut holder,
            12,
            &new_owner((2, 0, 10), open, (0, 0, 0xdead), b"a")?,
        )?;
        let mut other = on(volume, 2, b"item")?;
        let theirs = open_as(&mut other, b"p", 3)?;
        let claims = [0, 1, 2, 0xdead, MAX];
        for claimed in claims {
            // LOCKT and LOCK by client 2 conflict whatever clientid it claims,
            // including client 1's, and even under client 1's owner name.
            for name in [&b"a"[..], b"b"] {
                let (st, out) = run(&mut other, 13, &probe((2, 0, 1), claimed, name)?);
                assert_eq!(st, Err(DENIED), "LOCKT claiming {claimed}");
                let mut x = Input(&out);
                x.quad()?;
                x.quad()?;
                x.word()?;
                // The denial names the holder as the server knows it.
                assert_eq!(x.quad()?, 1);
                assert_eq!(x.opaque(1024)?, b"a");
                let (st, _) = run(
                    &mut other,
                    12,
                    &new_owner((2, 0, 1), theirs, (0, 0, claimed), name)?,
                );
                assert_eq!(st, Err(DENIED), "LOCK claiming {claimed}");
            }
        }
        // The holder never conflicts with itself, whichever client it names.
        for claimed in claims {
            status(&mut holder, 13, &probe((2, 0, 10), claimed, b"a")?)?;
        }
        let (_, out) = run(&mut other, 13, &probe((2, 0, 1), 1, b"a")?);
        assert_eq!(denial(&out)?, (0, 10));
        Ok(())
    })
}

#[test]
fn lk_15_fifo_and_socket_are_wrong_type_for_every_lock_operation() -> Result<()> {
    // §18.10.3: "In all other cases, NFS4ERR_WRONG_TYPE". §18.11.3 and
    // §18.12.3 give the same error rule. The stateid is never consulted.
    lab(|volume| {
        for name in [&b"fifo"[..], b"sock"] {
            let mut f = on(volume, 1, name)?;
            let bogus = ident(1, [3; 12]);
            for (op, args) in [
                (12, new_owner((2, 0, 1), bogus, (0, 0, 1), b"a")?),
                (12, existing((2, 0, 1), bogus, 0)),
                (13, probe((2, 0, 1), 1, b"a")?),
                (14, unlock((2, 0, 1), 0, bogus)),
            ] {
                assert_eq!(status(&mut f, op, &args), Err(WRONG_TYPE), "op {op}");
            }
        }
        Ok(())
    })
}

#[test]
fn lk_17_the_current_filehandle_survives_lock_lockt_and_locku() -> Result<()> {
    // §18.10.3 and §18.11.3, §18.12.3: on success the current filehandle
    // retains its value.
    lab(|volume| {
        let mut f = on(volume, 1, b"item")?;
        let node = volume.open_child(&volume.root, b"item")?;
        let open = open_as(&mut f, b"o", 3)?;
        let same = |f: &Files<'_>| -> Result<bool> {
            Ok(matches!(f.handle()?, Handle::Real(n) if Arc::ptr_eq(n, &node)))
        };
        let id = granted(&mut f, 12, &new_owner((2, 0, 1), open, (0, 0, 1), b"a")?)?;
        assert!(same(&f)?);
        status(&mut f, 13, &probe((2, 5, 1), 1, b"a")?)?;
        assert!(same(&f)?);
        granted(&mut f, 14, &unlock((2, 0, 1), 0, id))?;
        assert!(same(&f)?);
        Ok(())
    })
}

#[test]
fn lk_18_19_20_21_25_conflict_matrix_over_type_existing_lock_and_overlap() -> Result<()> {
    // §9.1.2 / §18.10.4: a lock conflicts with another owner's lock when
    // the byte ranges overlap and either is a write. §18.11.3: READ_LT and
    // READW_LT are processed alike, as are WRITE_LT and WRITEW_LT. §9.6: the
    // server does not block, so a blocking type that conflicts is DENIED.
    // The expectation is plain interval arithmetic on [10, 20).
    let geometry = [
        (0, 10),
        (0, 11),
        (19, 1),
        (20, 5),
        (5, 30),
        (12, 3),
        (0, MAX),
        (20, MAX),
        (10, 10),
        (9, 1),
        (15, MAX),
    ];
    for held_kind in [1_u32, 2] {
        lab(|volume| {
            let mut holder = on(volume, 1, b"item")?;
            let h = open_as(&mut holder, b"h", 3)?;
            granted(
                &mut holder,
                12,
                &new_owner((held_kind, 10, 10), h, (0, 0, 1), b"h")?,
            )?;
            let mut other = on(volume, 2, b"item")?;
            let p = open_as(&mut other, b"p", 3)?;
            for kind in 1_u32..=4 {
                for (lo, len) in geometry {
                    let overlap = lo < 20 && (len == MAX || lo + len > 10);
                    let writes = held_kind == 2 || kind % 2 == 0;
                    let want = if overlap && writes {
                        Err(DENIED)
                    } else {
                        Ok(())
                    };
                    let label = format!("held {held_kind}, type {kind}, ({lo}, {len})");
                    assert_eq!(
                        status(&mut other, 13, &probe((kind, lo, len), 2, b"p")?),
                        want,
                        "LOCKT {label}"
                    );
                    let lock = run(
                        &mut other,
                        12,
                        &new_owner((kind, lo, len), p, (0, 0, 2), b"p")?,
                    );
                    assert_eq!(lock.0, want, "LOCK {label}");
                    if want.is_ok() {
                        let id = StateId::decode(&mut Input(&lock.1))?;
                        granted(&mut other, 14, &unlock((kind, lo, len), 0, id))?;
                    }
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn lk_27_locku_accepts_every_legal_locktype() -> Result<()> {
    // §18.12.3: the server "MUST accept any legal value for locktype"; it
    // has no effect on the unlock.
    lab(|volume| {
        for held_kind in [1_u32, 2] {
            for kind in 1_u32..=4 {
                let mut a = on(volume, 1, b"item")?;
                let open = open_as(&mut a, format!("o{held_kind}{kind}").as_bytes(), 3)?;
                let name = format!("l{held_kind}{kind}");
                let id = granted(
                    &mut a,
                    12,
                    &new_owner((held_kind, 0, 10), open, (0, 0, 1), name.as_bytes())?,
                )?;
                granted(&mut a, 14, &unlock((kind, 0, 10), 0, id))?;
                let mut b = on(volume, 2, b"item")?;
                status(&mut b, 13, &probe((2, 0, 10), 2, b"x")?)?;
                close(&mut a, open)?;
            }
        }
        Ok(())
    })
}

#[test]
fn lk_32_seqids_compare_across_the_wrap() -> Result<()> {
    // §8.2.2: after NFS4_UINT32_MAX "one (not zero) is the next seqid". The
    // comparison must treat a value just after the wrap as newer than one
    // just before it. (The printed last sentence of §8.2.2 says the
    // opposite in words but "despite ... numerically greater" cannot apply
    // to the small value; the reading used here is the only one consistent
    // with "one is the next seqid". Recorded as an open design question.)
    let other = Other([7; 12]);
    for before in [MAX_SEQ, MAX_SEQ - 1, MAX_SEQ - 4] {
        for after in [1_u32, 2, 5] {
            let old = StateId { seq: before, other };
            let new = StateId { seq: after, other };
            assert_eq!(
                old.check(new),
                Err(OLD_STATEID),
                "{before} is older than {after}"
            );
            assert_eq!(
                new.check(old),
                Err(BAD_STATE),
                "{after} is newer than {before}"
            );
            assert_eq!(new.check(new), Ok(()));
            assert_eq!(StateId { seq: 0, other }.check(new), Ok(()));
        }
    }
    Ok(())
}

#[test]
fn lk_36_lock_stateid_validation_for_locku_and_lock() -> Result<()> {
    // §8.2.2: OLD_STATEID below the current seqid, BAD_STATEID above it, zero
    // means the current one. §8.2.4: a wrong `other` is BAD_STATEID.
    lab(|volume| {
        let mut f = on(volume, 1, b"item")?;
        let open = open_as(&mut f, b"o", 3)?;
        let first = granted(&mut f, 12, &new_owner((1, 0, 1), open, (0, 0, 1), b"a")?)?;
        let cur = granted(&mut f, 12, &existing((1, 2, 1), first, 0))?;
        assert_eq!(cur.seq, 2);
        let cases = [
            (ident(1, cur.other.0), Err(OLD_STATEID)),
            (ident(3, cur.other.0), Err(BAD_STATE)),
            (ident(100, cur.other.0), Err(BAD_STATE)),
            (ident(cur.seq, [9; 12]), Err(BAD_STATE)),
            (ident(0, [9; 12]), Err(BAD_STATE)),
        ];
        for (id, want) in cases {
            assert_eq!(
                status(&mut f, 14, &unlock((1, 50, 1), 0, id)),
                want,
                "LOCKU {id:?}"
            );
            assert_eq!(
                status(&mut f, 12, &existing((1, 60, 1), id, 0)),
                want,
                "LOCK {id:?}"
            );
        }
        // Nothing above changed state: seqid 0 and the exact seqid both work.
        let third = granted(&mut f, 12, &existing((1, 70, 1), ident(0, cur.other.0), 0))?;
        assert_eq!(third, ident(3, cur.other.0));
        granted(&mut f, 14, &unlock((1, 70, 1), 0, ident(3, cur.other.0)))?;
        Ok(())
    })
}

#[test]
fn lk_37_48_another_clients_lock_stateid_is_bad_stateid_everywhere() -> Result<()> {
    // §8.2.4: stateids are qualified by the client of the session; the entry's
    // client not matching is BAD_STATEID. §18.48: TEST_STATEID reports it.
    lab(|volume| {
        let mut a = on(volume, 1, b"item")?;
        let open = open_as(&mut a, b"o", 3)?;
        let id = granted(&mut a, 12, &new_owner((2, 0, 4), open, (0, 0, 1), b"a")?)?;
        let mut b = on(volume, 2, b"item")?;
        open_as(&mut b, b"p", 3)?;
        for seq in [0, id.seq] {
            let theirs = ident(seq, id.other.0);
            assert_eq!(
                status(&mut b, 14, &unlock((2, 0, 4), 0, theirs)),
                Err(BAD_STATE)
            );
            assert_eq!(
                status(&mut b, 12, &existing((2, 5, 1), theirs, 0)),
                Err(BAD_STATE)
            );
            assert_eq!(free(&mut b, theirs), Err(BAD_STATE));
        }
        assert_eq!(test_ids(&b, &[id])?, [BAD_STATE.0]);
        // Client 1's lock is untouched.
        assert_eq!(test_ids(&a, &[id])?, [0]);
        assert_eq!(status(&mut b, 13, &probe((2, 0, 1), 2, b"p")?), Err(DENIED));
        Ok(())
    })
}

#[test]
fn lk_38_43_a_stateid_of_another_file_is_bad_stateid() -> Result<()> {
    // §8.2.4: "table entry does not match the current filehandle" is
    // BAD_STATEID, for lock stateids (LOCKU, LOCK) and for the open stateid
    // of a new lock-owner.
    lab(|volume| {
        let mut a = on(volume, 1, b"item")?;
        let open_a = open_as(&mut a, b"o", 3)?;
        let lock_a = granted(&mut a, 12, &new_owner((2, 0, 1), open_a, (0, 0, 1), b"a")?)?;
        let mut b = on(volume, 1, b"other")?;
        let open_b = open_as(&mut b, b"o2", 3)?;
        assert_eq!(
            status(&mut b, 14, &unlock((2, 0, 1), 0, lock_a)),
            Err(BAD_STATE)
        );
        assert_eq!(
            status(&mut b, 12, &existing((2, 0, 1), lock_a, 0)),
            Err(BAD_STATE)
        );
        assert_eq!(
            status(&mut b, 12, &new_owner((2, 0, 1), open_a, (0, 0, 1), b"n")?),
            Err(BAD_STATE)
        );
        // The same requests with the file's own stateids succeed.
        granted(&mut b, 12, &new_owner((2, 0, 1), open_b, (0, 0, 1), b"n")?)?;
        Ok(())
    })
}

#[test]
fn lk_39_a_stateid_of_the_wrong_type_is_bad_stateid() -> Result<()> {
    // §8.2.4: a stateid that does not represent byte-range locks passed to
    // LOCKU or to the non-new-owner case of LOCK, or one that does not
    // represent an open passed to CLOSE, OPEN_DOWNGRADE or the open slot of a
    // new lock-owner, "MUST" be BAD_STATEID.
    lab(|volume| {
        let mut f = on(volume, 1, b"item")?;
        let open = open_as(&mut f, b"o", 3)?;
        let lock = granted(&mut f, 12, &new_owner((2, 0, 1), open, (0, 0, 1), b"a")?)?;
        assert_eq!(
            status(&mut f, 14, &unlock((2, 0, 1), 0, open)),
            Err(BAD_STATE)
        );
        assert_eq!(
            status(&mut f, 12, &existing((2, 5, 1), open, 0)),
            Err(BAD_STATE)
        );
        assert_eq!(
            status(&mut f, 12, &new_owner((2, 5, 1), lock, (0, 0, 1), b"b")?),
            Err(BAD_STATE)
        );
        assert_eq!(close(&mut f, lock), Err(BAD_STATE));
        assert_eq!(downgrade(&mut f, lock, 1), Err(BAD_STATE));
        Ok(())
    })
}

#[test]
fn lk_40_special_stateids_are_bad_stateid_for_lock_operations() -> Result<()> {
    // §8.2.3: an all-zero or all-ones `other` with any seqid but the defined
    // combinations is BAD_STATEID; a defined combination not appropriate to
    // the operation (anonymous, READ bypass) is BAD_STATEID too; {1, 0} with
    // no current stateid is BAD_STATEID; {UINT32_MAX, 0} is invalid.
    lab(|volume| {
        let specials = [
            ident(0, [0; 12]),
            ident(MAX_SEQ, [0xff; 12]),
            ident(MAX_SEQ, [0; 12]),
            ident(0, [0xff; 12]),
            ident(2, [0; 12]),
            ident(1, [0xff; 12]),
            ident(1, [0; 12]), // current stateid, but this compound has none
        ];
        let mut f = on(volume, 1, b"item")?;
        for id in specials {
            assert_eq!(
                status(&mut f, 14, &unlock((2, 0, 1), 0, id)),
                Err(BAD_STATE),
                "LOCKU {id:?}"
            );
            assert_eq!(
                status(&mut f, 12, &existing((2, 0, 1), id, 0)),
                Err(BAD_STATE),
                "LOCK {id:?}"
            );
            assert_eq!(
                status(&mut f, 12, &new_owner((2, 0, 1), id, (0, 0, 1), b"a")?),
                Err(BAD_STATE),
                "LOCK open slot {id:?}"
            );
        }
        Ok(())
    })
}

const MAX_SEQ: u32 = u32::MAX;

#[test]
fn lk_41_the_current_stateid_after_open_and_lock_feeds_the_next_lock_operation() -> Result<()> {
    // §8.2.3: {seqid 1, other 0} is "the last stateid returned by an
    // operation within the COMPOUND", passed with seqid zero.
    lab(|volume| {
        let mut f = on(volume, 1, b"item")?;
        let open = open_as(&mut f, b"o", 3)?;
        let current = ident(1, [0; 12]);
        assert_eq!(f.state, Some(open));
        let first = granted(&mut f, 12, &new_owner((2, 0, 1), current, (0, 0, 1), b"a")?)?;
        assert_eq!(f.state, Some(first));
        let second = granted(&mut f, 12, &existing((2, 5, 1), current, 0))?;
        assert_eq!((second.other, second.seq), (first.other, 2));
        assert_eq!(f.state, Some(second));
        let third = granted(&mut f, 14, &unlock((2, 5, 1), 0, current))?;
        assert_eq!((third.other, third.seq), (first.other, 3));
        // A new COMPOUND has no current stateid.
        let mut g = on(volume, 1, b"item")?;
        assert_eq!(
            status(&mut g, 14, &unlock((2, 0, 1), 0, current)),
            Err(BAD_STATE)
        );
        Ok(())
    })
}

#[test]
fn lk_42_60_lock_and_io_follow_the_access_mode_of_the_open() -> Result<()> {
    // §15.1.8.8: OPENMODE is an operation "not sanctioned by the stateid
    // (e.g., writing to a file opened for read-only access)". §9.1.2 and
    // §8.2.? (stateid access modes): READ/WRITE with a lock stateid use the
    // access mode of the associated open; WRITE "MUST" be OPENMODE without
    // write access; READ on a write-only open "MAY" be allowed (§9.1.2).
    lab(|volume| {
        let mut f = on(volume, 1, b"item")?;
        let read = open_as(&mut f, b"r", 1)?;
        assert_eq!(
            status(&mut f, 12, &new_owner((2, 0, 1), read, (0, 0, 1), b"w")?),
            Err(OPENMODE)
        );
        let read_lock = granted(&mut f, 12, &new_owner((1, 0, 1), read, (0, 0, 1), b"w")?)?;
        io(&f, read_lock, 1)?;
        assert_eq!(io(&f, read_lock, 2), Err(OPENMODE));
        let write = open_as(&mut f, b"x", 2)?;
        let write_lock = granted(&mut f, 12, &new_owner((2, 5, 1), write, (0, 0, 1), b"y")?)?;
        io(&f, write_lock, 2)?;
        let read_on_write = status(&mut f, 12, &new_owner((1, 6, 1), write, (0, 0, 1), b"z")?);
        assert!(read_on_write == Ok(()) || read_on_write == Err(OPENMODE));
        let both = open_as(&mut f, b"b", 3)?;
        let both_lock = granted(&mut f, 12, &new_owner((2, 9, 1), both, (0, 0, 1), b"v")?)?;
        io(&f, both_lock, 1)?;
        io(&f, both_lock, 2)?;
        // Lock stateids follow the same validation as open stateids.
        assert_eq!(
            io(&f, ident(both_lock.seq + 1, both_lock.other.0), 1),
            Err(BAD_STATE)
        );
        Ok(())
    })
}

#[test]
fn lk_59_advisory_locks_do_not_gate_read_or_write() -> Result<()> {
    // §9.1.2: advisory locks "have no effect on READs or WRITEs"; the server
    // enforces no mandatory locks (LOCKED is only for share reservations).
    lab(|volume| {
        let mut a = on(volume, 1, b"item")?;
        let open = open_as(&mut a, b"o", 3)?;
        granted(&mut a, 12, &new_owner((2, 0, 100), open, (0, 0, 1), b"a")?)?;
        let b = on(volume, 2, b"item")?;
        io(&b, ident(0, [0; 12]), 1)?;
        io(&b, ident(0, [0; 12]), 2)?;
        io(&b, ident(MAX_SEQ, [0xff; 12]), 1)?;
        Ok(())
    })
}

#[test]
fn lk_43_new_lock_owner_checks_the_open_stateid_seqid() -> Result<()> {
    // §8.2.2 and §18.10.3: the open stateid of a new lock-owner is validated
    // like any other: older seqid OLD_STATEID, newer BAD_STATEID, another
    // client's or a wrong `other` BAD_STATEID.
    lab(|volume| {
        let mut a = on(volume, 1, b"item")?;
        let first = open_as(&mut a, b"o", 3)?;
        let second = downgrade(&mut a, first, 3)?;
        assert_eq!((second.other, second.seq), (first.other, first.seq + 1));
        assert_eq!(
            status(&mut a, 12, &new_owner((2, 0, 1), first, (0, 0, 1), b"n")?),
            Err(OLD_STATEID)
        );
        for bad in [
            ident(second.seq + 1, second.other.0),
            ident(second.seq, [9; 12]),
        ] {
            assert_eq!(
                status(&mut a, 12, &new_owner((2, 0, 1), bad, (0, 0, 1), b"n")?),
                Err(BAD_STATE)
            );
        }
        let mut b = on(volume, 2, b"item")?;
        assert_eq!(
            status(&mut b, 12, &new_owner((2, 0, 1), second, (0, 0, 1), b"n")?),
            Err(BAD_STATE)
        );
        granted(&mut a, 12, &new_owner((2, 0, 1), second, (0, 0, 1), b"n")?)?;
        Ok(())
    })
}

#[test]
fn lk_46_47_free_stateid_of_open_and_lock_stateids() -> Result<()> {
    // §18.38.3: LOCKS_HELD for an open stateid and for a lock stateid that
    // still holds locks; with none the lock stateid is freed (§8.2.4 keeps it
    // until then) and any later use is BAD_STATEID.
    lab(|volume| {
        let mut f = on(volume, 1, b"item")?;
        let open = open_as(&mut f, b"o", 3)?;
        assert_eq!(free(&mut f, open), Err(LOCKS_HELD));
        let id = granted(&mut f, 12, &new_owner((2, 0, 5), open, (0, 0, 1), b"a")?)?;
        assert_eq!(free(&mut f, id), Err(LOCKS_HELD));
        let id = granted(&mut f, 14, &unlock((2, 0, 5), 0, id))?;
        // §8.2.4: the stateid stays valid after LOCKU freed every lock.
        assert_eq!(test_ids(&f, &[id])?, [0]);
        free(&mut f, id)?;
        assert_eq!(
            status(&mut f, 14, &unlock((2, 0, 5), 0, id)),
            Err(BAD_STATE)
        );
        assert_eq!(test_ids(&f, &[id])?, [BAD_STATE.0]);
        assert_eq!(free(&mut f, id), Err(BAD_STATE));
        // The open is untouched, and the owner starts over with a new stateid.
        let again = granted(&mut f, 12, &new_owner((2, 0, 5), open, (0, 0, 1), b"a")?)?;
        assert_eq!(again.seq, 1);
        assert_ne!(again.other, id.other);
        Ok(())
    })
}

#[test]
fn lk_48_test_stateid_reports_each_lock_stateid() -> Result<()> {
    // §18.48.3: one status per stateid, in order, with the validation of §8.2.
    lab(|volume| {
        let mut f = on(volume, 1, b"item")?;
        let open = open_as(&mut f, b"o", 3)?;
        let first = granted(&mut f, 12, &new_owner((2, 0, 1), open, (0, 0, 1), b"a")?)?;
        let cur = granted(&mut f, 12, &existing((2, 2, 1), first, 0))?;
        let got = test_ids(
            &f,
            &[
                cur,
                ident(0, cur.other.0),
                first,
                ident(cur.seq + 1, cur.other.0),
                ident(cur.seq, [9; 12]),
                open,
            ],
        )?;
        assert_eq!(got, [0, 0, OLD_STATEID.0, BAD_STATE.0, BAD_STATE.0, 0]);
        Ok(())
    })
}

#[test]
fn lk_50_the_lock_owner_table_is_bounded_visibly_and_recovers_after_free_stateid() -> Result<()> {
    // RELEASE_LOCKOWNER is not implemented in 4.1, so an owner's state is held
    // until CLOSE, FREE_STATEID or lease expiry. At the cap LOCK must fail
    // visibly (DELAY, §15.1.1 allows it) without partial state, and succeed
    // again after FREE_STATEID releases an owner.
    lab(|volume| {
        let mut f = on(volume, 1, b"item")?;
        let open = open_as(&mut f, b"o", 3)?;
        let mut ids = Vec::new();
        for i in 0_u32..4096 {
            ids.push(granted(
                &mut f,
                12,
                &new_owner((1, 0, 1), open, (0, 0, 1), &i.to_be_bytes())?,
            )?);
        }
        let overflow = new_owner((1, 0, 1), open, (0, 0, 1), b"one-too-many")?;
        assert_eq!(status(&mut f, 12, &overflow), Err(DELAY));
        assert_eq!(lock(&volume.locks)?.len(), 4096);
        let first = *ids.first().ok_or(BAD_STATE)?;
        let first = granted(&mut f, 14, &unlock((1, 0, 1), 0, first))?;
        free(&mut f, first)?;
        granted(&mut f, 12, &overflow)?;
        assert_eq!(lock(&volume.locks)?.len(), 4096);
        // CLOSE releases every owner of the open.
        close(&mut f, open)?;
        assert_eq!(lock(&volume.locks)?.len(), 0);
        Ok(())
    })
}

/// Lock-owner records `volume` grants to one client, one per owner name,
/// until LOCK is refused with DELAY.
fn fill_owners(volume: &Volume, client: u64) -> Result<usize> {
    let mut f = on(volume, client, b"item")?;
    let open = open_as(&mut f, b"o", 3)?;
    let mut granted_owners = 0_usize;
    loop {
        let name = u32::try_from(granted_owners)
            .map_err(|_| BAD_STATE)?
            .to_be_bytes();
        match status(
            &mut f,
            12,
            &new_owner((1, 0, 1), open, (0, 0, client), &name)?,
        ) {
            Ok(()) => granted_owners += 1,
            Err(DELAY) => return Ok(granted_owners),
            Err(other) => return Err(other),
        }
    }
}

#[test]
fn lk_57_exports_that_fill_the_lock_pool_leave_another_its_floor() -> Result<()> {
    // verify/isolation-design.md T4.2 (M4): lock memory is process-wide, so one
    // export's lock owners may not take what another export is guaranteed. Five
    // exports share the pool; four take everything they can, and the fifth
    // still gets the floor the budget kernel reserved for it.
    let path = std::env::temp_dir().join(format!(
        "glidenfs-lock-pool-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&path)?;
    std::fs::write(path.join("item"), b"")?;
    let work = || -> Result<()> {
        let pools = Pools::new(5)?;
        let volumes = (0..5)
            .map(|i| Volume::with_shares(&path, pools.share(i)?))
            .collect::<io::Result<Vec<_>>>()?;
        let mut held = 0;
        let (last, hammerers) = volumes.split_last().ok_or(BAD_STATE)?;
        for (client, volume) in (1_u64..).zip(hammerers) {
            held += fill_owners(volume, client)?;
        }
        assert!(
            held <= PROCESS_OWNERS,
            "the process pool bounds lock memory"
        );
        let floor = PROCESS_OWNERS / 5;
        assert_eq!(fill_owners(last, 5)?, floor);
        Ok(())
    };
    let result = work();
    std::fs::remove_dir_all(path)?;
    result
}

#[test]
fn lk_56_a_reclaim_of_a_lock_the_server_never_granted_is_accepted() -> Result<()> {
    // §15.1.9.4: a server "is not obliged" to reject a reclaim of a lock it
    // does not know (RECLAIM_BAD is optional), so the reclaim by an eligible
    // client is granted. Pinned here as the documented choice.
    restart(|volume, node| {
        let mut first = volume.compound(FIRST);
        first.set(Handle::Real(node.clone()));
        let mut second = volume.compound(SECOND);
        second.set(Handle::Real(node));
        let a = reclaim_open(&mut first, b"first")?;
        let b = reclaim_open(&mut second, b"second")?;
        run(&mut first, 12, &lock_args(2, true, a, 4, 3)?).0?;
        run(&mut second, 12, &lock_args(1, true, b, 100, 1)?).0?;
        Ok(())
    })
}

#[test]
fn lk_62_lock_stateid_other_values_are_distinct_and_never_special() -> Result<()> {
    // §8.2.3 reserves all-zero and all-ones `other`; §8.2.4 forbids reusing
    // an `other` for another purpose within a client. The collision branch
    // needs an RNG seam; this checks what is observable.
    lab(|volume| {
        let mut f = on(volume, 1, b"item")?;
        let open = open_as(&mut f, b"o", 3)?;
        let mut seen = std::collections::HashSet::from([open.other]);
        for i in 0_u32..64 {
            let id = granted(
                &mut f,
                12,
                &new_owner((1, 0, 1), open, (0, 0, 1), &i.to_be_bytes())?,
            )?;
            assert_eq!(id.seq, 1);
            assert!(id.other.0 != [0; 12] && id.other.0 != [0xff; 12]);
            assert!(seen.insert(id.other));
        }
        Ok(())
    })
}

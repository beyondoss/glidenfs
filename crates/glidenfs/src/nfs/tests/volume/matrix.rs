//! RFC 8881 8.2.3 and 8.2.4 against every operation that takes a stateid.
//!
//! The expected status is computed from the RFC's validation order alone
//! (`expect`): special stateid rules, then client, current filehandle, the
//! state's existence, its type, and finally the seqid. Nothing here reads the
//! server's own tables to decide an outcome. Each case runs on a fresh export
//! because CLOSE and FREE_STATEID destroy what the next case needs, and every
//! operation is a COMPOUND through the dispatcher.
use super::state_rows::CURRENT;
use super::*;
use crate::status::{BAD_STATE, LOCKS_HELD, OLD_STATEID};

const OK: u32 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Close,
    Downgrade,
    LockNew,
    Locku,
    Read,
    Write,
    SetattrSize,
    Free,
    Test,
}
const OPS: [Op; 9] = [
    Op::Close,
    Op::Downgrade,
    Op::LockNew,
    Op::Locku,
    Op::Read,
    Op::Write,
    Op::SetattrSize,
    Op::Free,
    Op::Test,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Open,
    Lock,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seq {
    Zero,
    Current,
    Stale,
    Future,
}
#[derive(Clone, Copy, Debug)]
enum Id {
    // (seqid, byte repeated through "other")
    Special(u32, u8),
    // (1, 0) while a COMPOUND-current open stateid exists
    Current,
    Real {
        slot: Slot,
        seq: Seq,
        client: u32,
        same_fh: bool,
        live: bool,
    },
}

fn specials() -> Vec<Id> {
    let mut all = vec![];
    for seq in [0, 1, 2, u32::MAX] {
        for byte in [0, 0xff] {
            all.push(Id::Special(seq, byte));
        }
    }
    all
}

fn reals() -> Vec<Id> {
    let mut all = vec![];
    for slot in [Slot::Open, Slot::Lock] {
        for seq in [Seq::Zero, Seq::Current, Seq::Stale, Seq::Future] {
            for client in [1, 2] {
                for same_fh in [true, false] {
                    for live in [true, false] {
                        if !live && (seq != Seq::Current || client != 1 || !same_fh) {
                            continue;
                        }
                        all.push(Id::Real {
                            slot,
                            seq,
                            client,
                            same_fh,
                            live,
                        });
                    }
                }
            }
        }
    }
    all
}

fn io(op: Op) -> bool {
    matches!(op, Op::Read | Op::Write | Op::SetattrSize)
}

// RFC 8881 8.2.3, 8.2.4, 18.38.3, 18.48.3: the status of `op` given `id`.
fn expect(op: Op, id: Id) -> u32 {
    let success = if op == Op::Free { LOCKS_HELD.0 } else { OK };
    match id {
        Id::Special(seq, byte) => {
            // Anonymous and the READ bypass are valid only where 8.2.3 says.
            let anonymous = seq == 0 && byte == 0;
            let bypass = seq == u32::MAX && byte == 0xff;
            if io(op) && (anonymous || bypass) {
                OK
            } else {
                BAD_STATE.0
            }
        }
        // 8.2.3: the current stateid is replaced by the open's stateid. A
        // special stateid is never valid in TEST_STATEID (18.48.3).
        Id::Current if op == Op::Test => BAD_STATE.0,
        Id::Current if op == Op::Locku => BAD_STATE.0, // an open stateid is the wrong type
        Id::Current => success,
        Id::Real {
            slot,
            seq,
            client,
            same_fh,
            live,
        } => {
            let uses_fh = !matches!(op, Op::Free | Op::Test);
            if client != 1 || (uses_fh && !same_fh) || !live {
                return BAD_STATE.0;
            }
            let wants = match op {
                Op::Close | Op::Downgrade | Op::LockNew => Some(Slot::Open),
                Op::Locku => Some(Slot::Lock),
                _ => None,
            };
            if wants.is_some_and(|w| w != slot) {
                return BAD_STATE.0;
            }
            match seq {
                Seq::Future => BAD_STATE.0,
                Seq::Stale => OLD_STATEID.0,
                Seq::Zero | Seq::Current => match op {
                    Op::Test => OK,
                    _ => success,
                },
            }
        }
    }
}

const ITEM: &[u8] = b"item";
const ELSEWHERE: &[u8] = b"elsewhere";
const WRITE_LOCK: u32 = 2;

/// One lock range of length 1 by the lock-owner `owner`.
fn lock(open: Stateid, owner: &[u8], lo: u64) -> Result<Output> {
    lock_new(open, owner, WRITE_LOCK, 0, lo, 1)
}

fn locku(state: Stateid, lo: u64) -> Output {
    let mut a = Output::default();
    a.words(&[OP_LOCKU, WRITE_LOCK, 0]);
    stateid_words(&mut a, state);
    a.quad(lo);
    a.quad(1);
    a
}

/// The stateids of the setup: the open at seqid 1 and 2, the lock at 1 and 2.
struct World {
    open: [Stateid; 2],
    lock: [Stateid; 2],
}

fn step(f: &Fixture, p: &mut Peer, op: &Output, what: &str) -> Result<Stateid> {
    let reply = f.at(p, Place::Child(ITEM), op)?;
    assert_eq!(reply.status, 0, "{what}");
    reply.stateid()
}

fn setup(f: &Fixture, p: &mut Peer) -> Result<World> {
    let first = step(f, p, &open_fh(3, 0, b"matrix")?, "OPEN")?;
    // A no-op downgrade moves the open to its second version.
    let second = step(f, p, &downgrade(first, 3, 0), "OPEN_DOWNGRADE")?;
    let a = step(f, p, &lock(second, b"holder", 0)?, "LOCK 0")?;
    let b = step(f, p, &lock(second, b"holder", 10)?, "LOCK 10")?;
    assert_eq!((first[0], second[0], a[0], b[0]), (1, 2, 1, 2));
    Ok(World {
        open: [first, second],
        lock: [a, b],
    })
}

fn pick(old: [Stateid; 2], seq: Seq) -> Stateid {
    let [s, a, b, c] = old[1];
    match seq {
        Seq::Zero => [0, a, b, c],
        Seq::Current => old[1],
        Seq::Stale => old[0],
        Seq::Future => [s + 1, a, b, c],
    }
}

/// The operation `op` given the stateid `sid`.
fn operation(op: Op, sid: Stateid) -> Result<Output> {
    Ok(match op {
        Op::Close => close(sid),
        Op::Downgrade => downgrade(sid, 3, 0),
        Op::LockNew => lock(sid, b"fresh", 20)?,
        Op::Locku => locku(sid, 0),
        Op::Read => read(sid, 0, 1),
        Op::Write => write(sid, 0, 0, b"x")?,
        Op::SetattrSize => truncate(sid, 0)?,
        Op::Free => free_stateid(sid),
        Op::Test => test_stateid(&[sid])?,
    })
}

/// The status of `op` given `id`: its COMPOUND status, or for TEST_STATEID
/// the per-stateid code (a COMPOUND of the one operation succeeds).
fn run(op: Op, id: Id) -> Result<u32> {
    let f = Fixture::new()?;
    fs::write(f.root.join("item"), b"")?;
    fs::write(f.root.join("elsewhere"), b"")?;
    let (mut p, mut q) = (f.caller(true)?, f.caller(true)?);
    let w = setup(&f, &mut p)?;
    let mut place = Place::Child(ITEM);
    let (sid, other_client, current) = match id {
        Id::Special(seq, byte) => (special(seq, byte), false, false),
        Id::Current => (CURRENT, false, true),
        Id::Real {
            slot,
            seq,
            client,
            same_fh,
            live,
        } => {
            if !live {
                match slot {
                    Slot::Open => {
                        let r = f.at(&mut p, Place::Child(ITEM), &close(w.open[1]))?;
                        assert_eq!(r.status, 0, "CLOSE");
                    }
                    Slot::Lock => {
                        let mut state = w.lock[1];
                        for lo in [0, 10] {
                            state = step(&f, &mut p, &locku(state, lo), "LOCKU")?;
                        }
                        let r = f.at(&mut p, Place::Child(ITEM), &free_stateid(state))?;
                        assert_eq!(r.status, 0, "FREE_STATEID");
                    }
                }
            }
            if !same_fh {
                place = Place::Child(ELSEWHERE);
            }
            let ids = if slot == Slot::Open { w.open } else { w.lock };
            (pick(ids, seq), client == 2, false)
        }
    };
    let who = if other_client { &mut q } else { &mut p };
    let under_test = operation(op, sid)?;
    let reply = if current {
        // The current stateid is the one the COMPOUND's own OPEN returned.
        let open = open_fh(3, 0, b"matrix")?;
        f.at_all(who, place, &[&open, &under_test])?
    } else {
        f.at(who, place, &under_test)?
    };
    if op == Op::Test && reply.status == 0 {
        // tsr_status_codes<> is the last word of the reply: one stateid, one code.
        let tail = reply.results.len().checked_sub(4).ok_or(BAD_XDR)?;
        return Ok(Input(reply.results.get(tail..).ok_or(BAD_XDR)?).word()?);
    }
    Ok(reply.status)
}

fn special(seq: u32, byte: u8) -> Stateid {
    let other = u32::from_be_bytes([byte; 4]);
    [seq, other, other, other]
}

// RFC 8881 8.2.3, 8.2.4, 18.38.3, 18.48.3 (ST-F10, ST-F11, ST-F12, ST-F14,
// ST-F16, ST-T05, ST-T07, ST-S01, SQ22): the whole table, each cell a COMPOUND.
#[test]
fn every_stateid_kind_on_every_stateid_operation_follows_8_2_4() -> Result<()> {
    let mut wrong = vec![];
    let mut cases = 0;
    for op in OPS {
        for id in specials().into_iter().chain([Id::Current]).chain(reals()) {
            cases += 1;
            let got = run(op, id)?;
            let want = expect(op, id);
            if got != want {
                wrong.push(format!("{op:?} {id:?}: got {got}, RFC {want}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {cases} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    Ok(())
}

// RFC 8881 9.1.8 and 8.2.3: a READ, WRITE or size SETATTR needs an open that
// allows it: "a server MUST NOT allow a WRITE" on a read-only open (OPENMODE),
// and MAY allow READ on a write-only open. Special stateids carry no access
// mode. A stateid of another client, an unknown "other" or a newer seqid is
// BAD_STATEID; seqid zero means the current state; an older seqid is
// OLD_STATEID (8.2.2); a closed stateid designates nothing (8.2.4).
/// (operation, the access mode it needs, its arguments given a stateid).
type AccessCase = (&'static str, u32, fn(Stateid) -> Result<Output>);

#[test]
fn stateid_kind_by_access_mode_matrix() -> Result<()> {
    const READ_ACCESS: u32 = 1;
    const WRITE_ACCESS: u32 = 2;
    const OPENMODE: u32 = 10038;
    let f = Fixture::new()?;
    fs::write(f.root.join("item"), b"original")?;
    let (mut a, mut other) = (f.caller(true)?, f.caller(true)?);
    let item = Place::Child(ITEM);
    for access in [READ_ACCESS, WRITE_ACCESS, 3] {
        let owner = format!("o{access}");
        let id = step(&f, &mut a, &open_fh(access, 0, owner.as_bytes())?, "OPEN")?;
        let ops: [AccessCase; 3] = [
            ("READ", READ_ACCESS, |s| Ok(read(s, 0, 4))),
            ("WRITE", WRITE_ACCESS, |s| write(s, 0, 0, b"zz")),
            ("SETATTR", WRITE_ACCESS, |s| truncate(s, 8)),
        ];
        for (name, needs, op) in &ops {
            let status = |who: &mut Peer, s: Stateid| -> Result<u32> {
                Ok(f.at(who, item, &op(s)?)?.status)
            };
            let got = status(&mut a, id)?;
            let allowed: &[u32] = if access & needs != 0 {
                &[0]
            } else if *needs == READ_ACCESS {
                &[0, OPENMODE]
            } else {
                &[OPENMODE]
            };
            assert!(allowed.contains(&got), "access {access} {name}: {got}");
            assert_eq!(
                status(&mut a, [0, id[1], id[2], id[3]])?,
                got,
                "seqid 0, {name}"
            );
            let newer = [id[0] + 1, id[1], id[2], id[3]];
            assert_eq!(status(&mut a, newer)?, BAD_STATE.0, "newer seqid, {name}");
            // 2^31 above the current seqid is a larger value, not a wrapped
            // smaller one: nothing is near the wrap point (8.2.2), so it is
            // newer and BAD_STATEID, never OLD_STATEID.
            let far = [id[0].wrapping_add(1 << 31), id[1], id[2], id[3]];
            assert_eq!(status(&mut a, far)?, BAD_STATE.0, "seqid +2^31, {name}");
            let unknown = [id[0], 0x5a5a_5a5a, 0x5a5a_5a5a, 0x5a5a_5a5a];
            assert_eq!(
                status(&mut a, unknown)?,
                BAD_STATE.0,
                "unknown other, {name}"
            );
            assert_eq!(
                status(&mut other, id)?,
                BAD_STATE.0,
                "foreign client, {name}"
            );
            assert_eq!(status(&mut a, ANONYMOUS)?, 0, "anonymous {name}");
            assert_eq!(status(&mut a, BYPASS)?, 0, "bypass {name}");
        }
        // An upgrade bumps the seqid and the earlier one is OLD_STATEID.
        let upgraded = step(&f, &mut a, &open_fh(3, 0, owner.as_bytes())?, "upgrade")?;
        assert_eq!(
            [upgraded[1], upgraded[2], upgraded[3]],
            [id[1], id[2], id[3]]
        );
        if upgraded[0] != id[0] {
            let old = f.at(&mut a, item, &read(id, 0, 1))?.status;
            assert_eq!(old, OLD_STATEID.0, "access {access}: stale seqid");
        }
        assert_eq!(f.at(&mut a, item, &close(upgraded))?.status, 0, "CLOSE");
        let closed = f.at(&mut a, item, &read(upgraded, 0, 1))?.status;
        assert_eq!(closed, BAD_STATE.0, "access {access}: closed stateid");
    }
    Ok(())
}

//! RFC 8881 8.2.3 and 8.2.4 against every operation that takes a stateid.
//!
//! The expected status is computed from the RFC's validation order alone
//! (`expect`): special stateid rules, then client, current filehandle, the
//! state's existence, its type, and finally the seqid. Nothing here reads the
//! server's own tables to decide an outcome. Each case runs on a fresh volume
//! because CLOSE and FREE_STATEID destroy what the next case needs.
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

struct World<'a> {
    files: Files<'a>,
    other: Files<'a>,
    elsewhere: Arc<Node>,
    open: [StateId; 2],
    lock: [StateId; 2],
}

fn with_stateid(id: StateId, rest: impl FnOnce(&mut Output)) -> Output {
    let mut args = Output::default();
    id.encode(&mut args);
    rest(&mut args);
    args
}

fn call(files: &mut Files<'_>, op: u32, args: &Output) -> Result<Vec<u8>> {
    let mut out = Output::default();
    files.operation(op, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    Ok(out.0)
}

fn lock_args(open: StateId, owner: &[u8], lo: u64) -> Result<Output> {
    let mut args = Output::default();
    args.words(&[2, 0]);
    args.quad(lo);
    args.quad(1);
    args.words(&[1, 0]);
    open.encode(&mut args);
    args.word(0);
    args.quad(0);
    args.opaque(owner)?;
    Ok(args)
}

fn locku_args(state: StateId, lo: u64) -> Output {
    let mut args = Output::default();
    args.words(&[2, 0]);
    state.encode(&mut args);
    args.quad(lo);
    args.quad(1);
    args
}

fn setup<'a>(volume: &'a Volume, node: &Arc<Node>, elsewhere: Arc<Node>) -> Result<World<'a>> {
    let mut files = volume.compound(ClientId(1));
    files.set(Handle::Real(node.clone()));
    files.reclaimed()?;
    let mut other = volume.compound(ClientId(2));
    other.set(Handle::Real(node.clone()));
    other.reclaimed()?;
    let mut args = Output::default();
    args.words(&[0, 3, 0]);
    args.quad(0);
    args.opaque(b"matrix")?;
    args.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
    let mut out = Output::default();
    files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    let first = StateId::decode(&mut Input(&out.0))?;
    // A no-op downgrade moves the open to its second version.
    let args = with_stateid(first, |a| a.words(&[0, 3, 0]));
    let second = StateId::decode(&mut Input(&call(&mut files, 21, &args)?))?;
    let a = StateId::decode(&mut Input(&call(
        &mut files,
        12,
        &lock_args(second, b"holder", 0)?,
    )?))?;
    let b = StateId::decode(&mut Input(&call(
        &mut files,
        12,
        &lock_args(second, b"holder", 10)?,
    )?))?;
    assert_eq!((first.seq, second.seq, a.seq, b.seq), (1, 2, 1, 2));
    Ok(World {
        files,
        other,
        elsewhere,
        open: [first, second],
        lock: [a, b],
    })
}

fn pick(old: [StateId; 2], seq: Seq) -> StateId {
    let current = old[1];
    match seq {
        Seq::Zero => StateId { seq: 0, ..current },
        Seq::Current => current,
        Seq::Stale => old[0],
        Seq::Future => StateId {
            seq: current.seq + 1,
            ..current
        },
    }
}

fn run(op: Op, id: Id) -> Result<u32> {
    fixture(|volume, node, elsewhere| {
        let mut w = setup(volume, &node, elsewhere)?;
        let (sid, as_other, same_fh, current) = match id {
            Id::Special(seq, byte) => (
                StateId {
                    seq,
                    other: Other([byte; 12]),
                },
                false,
                true,
                false,
            ),
            Id::Current => (
                StateId {
                    seq: 1,
                    other: Other([0; 12]),
                },
                false,
                true,
                true,
            ),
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
                            call(
                                &mut w.files,
                                4,
                                &with_stateid(w.open[1], |_| {}).prefixed(0),
                            )?;
                        }
                        Slot::Lock => {
                            let mut state = w.lock[1];
                            for lo in [0, 10] {
                                let out = call(&mut w.files, 14, &locku_args(state, lo))?;
                                state = StateId::decode(&mut Input(&out))?;
                            }
                            call(&mut w.files, 45, &with_stateid(state, |_| {}))?;
                        }
                    }
                }
                let ids = if slot == Slot::Open { w.open } else { w.lock };
                (pick(ids, seq), client == 2, same_fh, false)
            }
        };
        if !same_fh {
            w.files.set(Handle::Real(w.elsewhere.clone()));
        }
        // The setup's last stateid is the current one; a special (1, 0)
        // case is "no operation returned a stateid", so clear it.
        w.files.state = current.then_some(w.open[1]);
        let files = if as_other { &mut w.other } else { &mut w.files };
        let status = match op {
            Op::Close => call(files, 4, &with_stateid(sid, |_| {}).prefixed(0)),
            Op::Downgrade => call(files, 21, &with_stateid(sid, |a| a.words(&[0, 3, 0]))),
            Op::LockNew => call(files, 12, &lock_args(sid, b"fresh", 20)?),
            Op::Locku => call(files, 14, &locku_args(sid, 0)),
            Op::Read => call(
                files,
                25,
                &with_stateid(sid, |a| {
                    a.quad(0);
                    a.word(1);
                }),
            ),
            Op::Write => call(
                files,
                38,
                &with_stateid(sid, |a| {
                    a.quad(0);
                    a.word(0);
                    a.opaque(b"x").ok();
                }),
            ),
            Op::SetattrSize => call(
                files,
                34,
                &with_stateid(sid, |a| {
                    a.words(&[1, 16, 8]);
                    a.quad(0);
                }),
            ),
            Op::Free => call(files, 45, &with_stateid(sid, |_| {})),
            Op::Test => {
                let mut args = Output::default();
                args.word(1);
                sid.encode(&mut args);
                call(files, 55, &args).and_then(|out| {
                    let mut x = Input(&out);
                    assert_eq!(x.word()?, 1);
                    Err(Status(x.word()?)) // report the per-id code the same way
                })
            }
        };
        Ok(match status {
            Ok(_) => OK,
            Err(e) => e.0,
        })
    })
}

trait Prefixed {
    fn prefixed(self, word: u32) -> Output;
}
impl Prefixed for Output {
    // CLOSE4args puts the (ignored) seqid before the stateid.
    fn prefixed(self, word: u32) -> Output {
        let mut args = Output::default();
        args.word(word);
        args.0.extend_from_slice(&self.0);
        args
    }
}

fn fixture<T>(test: impl FnOnce(&Volume, Arc<Node>, Arc<Node>) -> Result<T>) -> Result<T> {
    let path = std::env::temp_dir().join(format!(
        "glidenfs-matrix-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&path)?;
    let run = || -> Result<T> {
        std::fs::write(path.join("item"), b"")?;
        std::fs::write(path.join("elsewhere"), b"")?;
        let volume = Volume::new(&path)?;
        let node = volume.open_child(&volume.root, b"item")?;
        let elsewhere = volume.open_child(&volume.root, b"elsewhere")?;
        test(&volume, node, elsewhere)
    };
    let result = run();
    std::fs::remove_dir_all(path)?;
    result
}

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

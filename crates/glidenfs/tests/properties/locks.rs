//! Area 2: byte-range locks (RFC 8881 §9.1.2 and §18.10 to §18.12).
//!
//! The reference model is a map from byte to the kind of lock each owner
//! holds there. It is deliberately naive: no ranges, no splitting, no
//! merging. The server's interval arithmetic has to agree with it on every
//! byte, after every step.

use crate::generators::{self as g, CELLS, EOF, Kind, OWNERS, Span, Step};
use crate::wire::{Client, Dec, Enc, How, Open, Res, StateId, fail, nfs};
use crate::{check, settings};
use hegel::TestCase;
use hegel::generators as gs;

/// What each owner holds at each cell.
#[derive(Default)]
pub(crate) struct Model {
    held: [[Option<Kind>; CELLS + 1]; OWNERS],
}

pub(crate) fn cells(span: Span) -> std::ops::RangeInclusive<usize> {
    let lo = usize::try_from(span.lo).unwrap_or(CELLS).min(CELLS);
    if span.len == EOF {
        lo..=CELLS
    } else {
        lo..=lo + usize::try_from(span.len).unwrap_or(0) - 1
    }
}

impl Model {
    pub(crate) fn at(&self, owner: usize, cell: usize) -> Option<Kind> {
        self.held
            .get(owner)
            .and_then(|h| h.get(cell))
            .copied()
            .flatten()
    }

    /// RFC 8881 §9.1.2 and §18.10.3: a lock conflicts with a lock of another owner that
    /// overlaps it, unless both are read locks. Returns that owner.
    pub(crate) fn conflict(&self, owner: usize, kind: Kind, span: Span) -> Option<usize> {
        cells(span).find_map(|cell| {
            (0..OWNERS).filter(|&p| p != owner).find(|&p| {
                self.at(p, cell)
                    .is_some_and(|k| k == Kind::Write || kind == Kind::Write)
            })
        })
    }

    /// RFC 8881 §18.10.4: a lock over bytes the owner already holds replaces
    /// the kind there, so a request can upgrade or downgrade.
    pub(crate) fn set(&mut self, owner: usize, kind: Option<Kind>, span: Span) {
        if let Some(held) = self.held.get_mut(owner) {
            for cell in cells(span) {
                if let Some(slot) = held.get_mut(cell) {
                    *slot = kind;
                }
            }
        }
    }
}

/// The conflicting lock a denial reports (RFC 8881 §18.10.1, LOCK4denied).
struct Denied {
    span: Span,
    kind: Kind,
    clientid: u64,
    owner: Vec<u8>,
}

fn kind_of(code: u32) -> Res<Kind> {
    match code {
        1 | 3 => Ok(Kind::Read),
        2 | 4 => Ok(Kind::Write),
        _ => fail(format!("lock type {code}")),
    }
}

fn denied(d: &mut Dec<'_>) -> Res<Denied> {
    Ok(Denied {
        span: Span {
            lo: d.quad()?,
            len: d.quad()?,
        },
        kind: kind_of(d.word()?)?,
        clientid: d.quad()?,
        owner: d.opaque(1024)?.to_vec(),
    })
}

fn wire_kind(kind: Kind, blocking: bool) -> u32 {
    match (kind, blocking) {
        (Kind::Read, false) => 1,
        (Kind::Write, false) => 2,
        (Kind::Read, true) => 3,
        (Kind::Write, true) => 4,
    }
}

/// Three open files on one file, each with its own lock-owner.
struct Rig {
    c: Client,
    opens: Vec<Open>,
    names: Vec<Vec<u8>>,
    /// The lock stateid each owner holds, once its first lock was granted.
    state: Vec<Option<StateId>>,
    model: Model,
}

enum Locked {
    Granted(StateId),
    Denied(Denied),
}

impl Rig {
    fn new(names: Vec<Vec<u8>>) -> Res<Self> {
        let mut c = Client::new(2)?;
        let mut opens = Vec::new();
        for i in 0..OWNERS {
            let owner = format!("open-owner-{i}");
            let how = if i == 0 {
                How::Create(b"f")
            } else {
                How::Existing(b"f")
            };
            opens.push(c.open(3, 0, owner.as_bytes(), how)?);
        }
        Ok(Self {
            c,
            opens,
            names,
            state: vec![None; OWNERS],
            model: Model::default(),
        })
    }

    fn owner_of(&self, name: &[u8]) -> Option<usize> {
        self.names.iter().position(|n| n == name)
    }

    fn lock_owner(&self, e: &mut Enc, owner: usize) {
        e.quad(self.c.clientid)
            .opaque(self.names.get(owner).map_or(&[][..], Vec::as_slice));
    }

    fn lock(&mut self, owner: usize, kind: Kind, blocking: bool, span: Span) -> Res<Locked> {
        let open = self.opens.get(owner).ok_or("owner")?.clone();
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&open.fh);
        ops.words(&[nfs::LOCK, wire_kind(kind, blocking), 0])
            .quad(span.lo)
            .quad(span.len);
        match self.state.get(owner).copied().flatten() {
            None => {
                ops.word(1).word(0).stateid(open.id).word(0);
                self.lock_owner(&mut ops, owner);
            }
            Some(id) => {
                ops.word(0).stateid(id).word(0);
            }
        }
        let done = self.c.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        match d.op(nfs::LOCK)? {
            nfs::OK => Ok(Locked::Granted(d.stateid()?)),
            nfs::DENIED => Ok(Locked::Denied(denied(&mut d)?)),
            status => fail(format!(
                "LOCK {kind:?} {span:?} for {owner}: status {status}"
            )),
        }
    }

    fn unlock(&mut self, owner: usize, span: Span) -> Res<StateId> {
        let open = self.opens.get(owner).ok_or("owner")?.clone();
        let id = self
            .state
            .get(owner)
            .copied()
            .flatten()
            .ok_or("no lock state")?;
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&open.fh);
        ops.words(&[nfs::LOCKU, 2, 0])
            .stateid(id)
            .quad(span.lo)
            .quad(span.len);
        let done = self.c.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        d.ok(nfs::LOCKU)?;
        d.stateid()
    }

    /// LOCKT for several tests at once. A denial ends a COMPOUND, so go on
    /// from the next test in a new one.
    fn test_all(&mut self, tests: &[(usize, Kind, Span)]) -> Res<Vec<Option<Denied>>> {
        let fh = self.opens.first().ok_or("open")?.fh.clone();
        let mut results = Vec::new();
        while results.len() < tests.len() {
            let rest = tests.get(results.len()..).unwrap_or_default();
            let batch = rest.get(..rest.len().min(12)).unwrap_or_default();
            let mut ops = Enc::default();
            ops.word(nfs::PUTFH).opaque(&fh);
            for &(owner, kind, span) in batch {
                ops.words(&[nfs::LOCKT, wire_kind(kind, false)])
                    .quad(span.lo)
                    .quad(span.len);
                self.lock_owner(&mut ops, owner);
            }
            let done = self.c.run(
                &ops,
                1 + u32::try_from(batch.len()).map_err(|e| e.to_string())?,
            )?;
            let mut d = Dec(&done.rest);
            d.ok(nfs::PUTFH)?;
            for _ in batch {
                match d.op(nfs::LOCKT)? {
                    nfs::OK => results.push(None),
                    nfs::DENIED => {
                        results.push(Some(denied(&mut d)?));
                        break;
                    }
                    status => return fail(format!("LOCKT status {status}")),
                }
            }
        }
        Ok(results)
    }

    /// A reported conflict must be a real lock of another owner, over bytes
    /// that owner holds with that kind, and it must conflict with the request.
    fn check_denial(&self, owner: usize, kind: Kind, span: Span, got: &Denied) -> Res<()> {
        let holder = self
            .owner_of(&got.owner)
            .ok_or("denial names an unknown owner")?;
        let held = cells(got.span).all(|cell| self.model.at(holder, cell) == Some(got.kind));
        let overlaps = cells(got.span).any(|cell| cells(span).contains(&cell));
        let conflicts = got.kind == Kind::Write || kind == Kind::Write;
        if holder != owner && got.clientid == self.c.clientid && held && overlaps && conflicts {
            Ok(())
        } else {
            fail(format!(
                "request {owner} {kind:?} {span:?} was denied for {:?} of owner {holder}",
                (got.span, got.kind)
            ))
        }
    }

    /// Every owner, kind and byte: does LOCKT agree with the model?
    fn check_every_byte(&mut self) -> Res<()> {
        let mut tests = Vec::new();
        for owner in 0..OWNERS {
            for kind in [Kind::Read, Kind::Write] {
                for cell in 0..=CELLS {
                    tests.push((
                        owner,
                        kind,
                        Span {
                            lo: cell as u64,
                            len: 1,
                        },
                    ));
                }
            }
        }
        let seen = self.test_all(&tests)?;
        for (&(owner, kind, span), got) in tests.iter().zip(seen) {
            let wanted = self.model.conflict(owner, kind, span);
            match (&got, wanted) {
                (None, None) => {}
                (Some(got), Some(_)) => self.check_denial(owner, kind, span, got)?,
                _ => {
                    return fail(format!(
                        "owner {owner} {kind:?} at {span:?}: server denied {}, model {wanted:?}",
                        got.is_some()
                    ));
                }
            }
        }
        Ok(())
    }

    fn step(&mut self, step: Step) -> Res<()> {
        match step {
            Step::Lock {
                owner,
                kind,
                blocking,
                span,
            } => {
                let wanted = self.model.conflict(owner, kind, span);
                match (self.lock(owner, kind, blocking, span)?, wanted) {
                    (Locked::Granted(id), None) => {
                        self.advance(owner, id)?;
                        self.model.set(owner, Some(kind), span);
                    }
                    (Locked::Denied(got), Some(_)) => self.check_denial(owner, kind, span, &got)?,
                    (Locked::Granted(_), Some(p)) => {
                        return fail(format!("{step:?} granted over owner {p}"));
                    }
                    (Locked::Denied(_), None) => {
                        return fail(format!("{step:?} denied, no conflict"));
                    }
                }
            }
            Step::Unlock { owner, span } => {
                // Unlocking before any lock was granted has no state to name.
                if self.state.get(owner).copied().flatten().is_some() {
                    let id = self.unlock(owner, span)?;
                    self.advance(owner, id)?;
                    self.model.set(owner, None, span);
                }
            }
            Step::Test { owner, kind, span } => {
                let seen = self.test_all(&[(owner, kind, span)])?.pop().flatten();
                match (seen, self.model.conflict(owner, kind, span)) {
                    (None, None) => {}
                    (Some(got), Some(_)) => self.check_denial(owner, kind, span, &got)?,
                    (seen, wanted) => {
                        return fail(format!(
                            "{step:?}: denied {}, model {wanted:?}",
                            seen.is_some()
                        ));
                    }
                }
            }
        }
        self.check_every_byte()
    }

    /// RFC 8881 §8.2.2 and §18.10.4: the lock stateid keeps its `other`
    /// part for the life of the lock-owner's state and its seqid rises by one
    /// with every change.
    fn advance(&mut self, owner: usize, id: StateId) -> Res<()> {
        let slot = self.state.get_mut(owner).ok_or("owner")?;
        match *slot {
            None if id.seq == 1 => {}
            Some(old) if id.other == old.other && id.seq == old.seq.wrapping_add(1) => {}
            old => return fail(format!("lock stateid {id:?} after {old:?}")),
        }
        *slot = Some(id);
        Ok(())
    }
}

/// RFC 8881 §9.1.2 and §18.10 to §18.12: after any history of LOCK, LOCKT
/// and LOCKU by several lock-owners, a byte is locked by an owner exactly as
/// a per-byte map says, a denial names a real conflicting lock, and the lock
/// stateid advances by one on every change. The history covers conflict,
/// upgrade, downgrade, splitting an owner's range by unlocking its middle,
/// and joining adjacent ranges.
///
/// Rows LK-18, LK-19, LK-20, LK-21 and LK-25 (the LOCK and LOCKT conflict
/// matrix over type, existing lock and overlap) and LK-65 (a denial names a
/// conflicting range that overlaps the probe) are this property.
#[hegel::test(settings())]
fn lock_state_matches_the_per_byte_model(tc: TestCase) {
    let names = tc.draw(
        gs::vecs(g::opaque(1, 1024))
            .min_size(OWNERS)
            .max_size(OWNERS)
            .unique(true),
    );
    let history = tc.draw(g::lock_history());
    check(|| {
        let mut rig = Rig::new(names)?;
        for step in history {
            rig.step(step)?;
        }
        Ok(())
    });
}

/// RFC 8881 §18.10.3: LOCK with length zero, or with a length other than
/// all-ones whose end passes 2^64-1, is NFS4ERR_INVAL. Every other range
/// is granted on an unlocked file, and LOCKU of it succeeds.
#[hegel::test(settings())]
fn lock_range_arithmetic_follows_the_rfc(tc: TestCase) {
    let (offset, length) = (tc.draw(g::edge_u64()), tc.draw(g::edge_u64()));
    check(|| {
        let mut rig = Rig::new(vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()])?;
        let span = Span {
            lo: offset,
            len: length,
        };
        let valid = length != 0 && (length == EOF || offset.checked_add(length).is_some());
        let open = rig.opens.first().ok_or("open")?.clone();
        let mut ops = Enc::default();
        ops.word(nfs::PUTFH).opaque(&open.fh);
        ops.words(&[nfs::LOCK, 2, 0]).quad(span.lo).quad(span.len);
        ops.word(1).word(0).stateid(open.id).word(0);
        rig.lock_owner(&mut ops, 0);
        let done = rig.c.run(&ops, 2)?;
        let mut d = Dec(&done.rest);
        d.ok(nfs::PUTFH)?;
        let status = d.op(nfs::LOCK)?;
        let wanted = if valid { nfs::OK } else { nfs::INVAL };
        if status != wanted {
            return fail(format!("{span:?}: status {status}, wanted {wanted}"));
        }
        if valid {
            rig.advance(0, d.stateid()?)?;
            rig.unlock(0, span)?;
        }
        Ok(())
    });
}

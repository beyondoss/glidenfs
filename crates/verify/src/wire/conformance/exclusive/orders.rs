//! RFC 8881 §§2.10.6, 18.16.4, 18.30. Two clients, same file owner.
//! Include the whole prefix in state equality. Equivalent final modes can
//! hide different bugs in the server's handling of earlier requests.
use super::*;
use stateright::{Checker, Model, Property, StateRecorder};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum Mode {
    WriteOnly,
    Revoked,
    Restored,
}

impl Mode {
    fn bits(self) -> (u32, u32) {
        match self {
            Self::WriteOnly => (0o200, 12),
            Self::Revoked => (0, 0),
            Self::Restored => (0o600, 13),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum Access {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum Verifier {
    Same,
    Different,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum Outcome {
    Open,
    AccessDenied,
    Exists,
}

impl Outcome {
    fn status(self, owner_retries: bool) -> u32 {
        match self {
            // The owner reopens a matching exclusive creation even when ACCESS
            // denies the requested bit ([`Backing::owner_retries`]).
            Self::Open => 0,
            Self::AccessDenied if owner_retries => 0,
            Self::AccessDenied => 13,
            Self::Exists => 17,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum Action {
    ReplayCreate,
    Close,
    Fresh(Access, Verifier),
    ReplayFresh,
    Chmod(Mode),
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Step {
    action: Action,
    mode: Mode,
    cached: Outcome,
}

#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct Schedule(Vec<Step>);

impl Schedule {
    fn mode(&self) -> Mode {
        self.0.last().map_or(Mode::WriteOnly, |s| s.mode)
    }

    fn creator(&self) -> Option<Action> {
        self.0
            .iter()
            .rev()
            .map(|s| s.action)
            .find(|a| !matches!(a, Action::Chmod(_)))
    }
}

struct Retry;
impl Model for Retry {
    type State = Schedule;
    type Action = Action;

    fn init_states(&self) -> Vec<Schedule> {
        vec![Schedule::default()]
    }

    fn actions(&self, state: &Schedule, out: &mut Vec<Action>) {
        match state.creator() {
            None => out.push(Action::ReplayCreate),
            Some(Action::ReplayCreate) => out.push(Action::Close),
            Some(Action::Close) => {
                for access in [Access::Read, Access::Write] {
                    for verifier in [Verifier::Same, Verifier::Different] {
                        out.push(Action::Fresh(access, verifier));
                    }
                }
            }
            Some(Action::Fresh(..)) => out.push(Action::ReplayFresh),
            _ => {}
        }
        match state.mode() {
            Mode::WriteOnly => out.push(Action::Chmod(Mode::Revoked)),
            Mode::Revoked => out.push(Action::Chmod(Mode::Restored)),
            Mode::Restored => {}
        }
    }

    fn next_state(&self, state: &Schedule, action: Action) -> Option<Schedule> {
        let mut next = state.clone();
        let mut mode = state.mode();
        let mut cached = state.0.last().map_or(Outcome::Open, |s| s.cached);
        match action {
            Action::Chmod(new) => mode = new,
            Action::Fresh(access, verifier) => {
                cached = match (verifier, mode, access) {
                    (Verifier::Different, _, _) => Outcome::Exists,
                    (_, Mode::Revoked, _) | (_, Mode::WriteOnly, Access::Read) => {
                        Outcome::AccessDenied
                    }
                    _ => Outcome::Open,
                };
            }
            _ => {}
        }
        next.0.push(Step {
            action,
            mode,
            cached,
        });
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![Property::<Self>::always(
            "only a fresh OPEN can change the expected OPEN result",
            |_, s| {
                s.0.iter().zip(s.0.iter().skip(1)).all(|(old, new)| {
                    old.cached == new.cached || matches!(new.action, Action::Fresh(..))
                })
            },
        )]
    }
}

pub(crate) fn schedules() -> Vec<Schedule> {
    let (visitor, states) = StateRecorder::new_with_accessor();
    let checker = Retry.checker().visitor(visitor).spawn_bfs().join();
    assert!(checker.is_done());
    checker.assert_properties();
    let mut paths: Vec<_> = states().into_iter().filter(|s| s.0.len() == 6).collect();
    paths.sort();
    // Independent combinatorial check. For each request variant, B may
    // occupy any two of six positions in order, leaving four for A.
    let mut unique = HashSet::new();
    for path in &paths {
        let actions: Vec<_> = path.0.iter().map(|s| s.action).collect();
        let (b, a): (Vec<_>, Vec<_>) = actions
            .iter()
            .copied()
            .partition(|action| matches!(action, Action::Chmod(_)));
        assert_eq!(
            b,
            [Action::Chmod(Mode::Revoked), Action::Chmod(Mode::Restored)]
        );
        assert!(matches!(
            a.as_slice(),
            [
                Action::ReplayCreate,
                Action::Close,
                Action::Fresh(..),
                Action::ReplayFresh
            ]
        ));
        assert!(unique.insert(actions));
    }
    assert_eq!(unique.len(), 4 * 15);
    paths
}

#[test]
fn cached_denial_survives_restore_and_success_survives_revocation() {
    let cases = schedules();
    let replays = cases
        .iter()
        .flat_map(|s| &s.0)
        .filter(|s| s.action == Action::ReplayFresh);
    let count = |result, mode| {
        replays
            .clone()
            .filter(|s| s.cached == result && s.mode == mode)
            .count()
    };
    // Both chmods between fresh OPEN and replay for a write-only read,
    // or only restore between them after a denied read or write.
    assert_eq!(count(Outcome::AccessDenied, Mode::Restored), 1 + 3 * 2);
    // Only a matching WRITE can succeed before B revokes permissions.
    assert_eq!(count(Outcome::Open, Mode::Revoked), 1);
}

pub(crate) fn check(
    paths: &[Schedule],
    mut clients: [(TcpStream, impl Write); 2],
    nonce: u64,
    peer: Peer,
    mut backing: Backing<'_>,
    log: &mut impl Write,
) -> Result<()> {
    let [(stream, capture), (other, witness)] = &mut clients;
    let mut a = Trace::new(Channel::Live { stream, capture }, nonce, "creator".into());
    let mut b = Trace::new(
        Channel::Live {
            stream: other,
            capture: witness,
        },
        nonce ^ 1,
        "observer".into(),
    );
    let (client, owner, dir) = a.setup()?;
    let (second, _, parent) = b.setup()?;
    ensure(
        client != second && a.session != b.session && dir == parent,
        "expected independent sessions sharing one directory",
    )?;
    for (i, path) in paths.iter().enumerate() {
        let case = Exclusive {
            dir: &dir,
            client,
            owner: &owner,
            name: "exclusive-write",
            verifier: nonce ^ (u64::from(size(i)?) << 1),
            access: 2,
        };
        writeln!(
            log,
            "schedule={i} creator_start={} observer_start={} {path:?}",
            a.report.pairs + 1,
            b.report.pairs + 1
        )
        .map_err(|e| e.to_string())?;
        path.run(case, &mut a, &mut b, peer, &mut backing, log)
            .map_err(|e| {
                format!(
                    "{peer:?} schedule {i} {path:?}, A {}, B {}: {e}",
                    a.step, b.step
                )
            })?;
        writeln!(
            log,
            "passed={i} creator_end={} observer_end={}",
            a.report.pairs, b.report.pairs
        )
        .map_err(|e| e.to_string())?;
    }
    // The other half of the owner's allowance, where there is one to limit.
    if peer == Peer::GlideNfs && backing.owner_retries(peer) {
        let case = Exclusive {
            dir: &dir,
            client,
            owner: &owner,
            name: "exclusive-write",
            verifier: nonce ^ (u64::from(size(paths.len())?) << 1),
            access: 2,
        };
        only_the_owner(case, &mut a, &mut b, &mut backing, log)?;
    }
    a.destroy(client)?;
    b.destroy(second)
}

/// A user who does not own the file.
const OTHER_USER: u32 = 1001;

/// A retry that carries the creator's verifier from another user gets ACCESS
/// and changes nothing: the allowance is the file owner's alone.
fn only_the_owner(
    case: Exclusive<'_>,
    a: &mut Trace<'_>,
    b: &mut Trace<'_>,
    backing: &mut Backing<'_>,
    log: &mut impl Write,
) -> Result<()> {
    let attrs = Some(&[2, 0, 2, 4, 0o200][..]);
    let mut req = case.request(a, "creation by the owner", attrs)?;
    let reply = a.exchange(&mut req, false)?;
    let body = a.response(&reply, &req, 0, 4)?;
    let first = a.open_with_attrs(body, true, None, 1 << 33)?;
    let fh = &first.handle;
    a.close(&first, false)?;
    b.set_regular_mode(fh, 0)?;
    let before = b.exclusive_inode(fh, 0, 0, case.name, backing)?;
    // The other user may search the directory, so the refusal is the file's.
    b.set_directory_mode(case.dir, 0o711)?;
    // The chmod is ours: `a` expects the change value it left.
    a.last_change = Some(a.object_change(case.dir)?);
    let mut found = a.sequence("LOOKUP by another user", 3, true)?;
    found.args.putfh(case.dir)?;
    found.args.words(&[15]);
    found.args.opaque(case.name.as_bytes())?;
    found.run_as(OTHER_USER)?;
    a.rpc(found)?;
    let mut other = case.request(a, "the same verifier from another user", attrs)?;
    other.run_as(OTHER_USER)?;
    a.reject_exclusive(other, 13)?;
    ensure(
        b.exclusive_inode(fh, 0, 0, case.name, backing)? == before,
        "another user's refused OPEN changed the file",
    )?;
    let own = case.request(a, "the same verifier from the owner", attrs)?;
    let reopened = a.accept_exclusive(own, 1 << 33, Some(fh))?;
    a.close(&reopened, false)?;
    b.set_directory_mode(case.dir, 0o700)?;
    // The chmod is ours: `a` expects the change value it left.
    a.last_change = Some(a.object_change(case.dir)?);
    a.remove(case.dir, case.name)?;
    b.entry(case.dir, case.name, None)?;
    writeln!(
        log,
        "uid {OTHER_USER} with the owner's verifier: ACCESS, file unchanged; the owner: OK"
    )
    .map_err(|e| e.to_string())
}

impl Schedule {
    fn run(
        &self,
        case: Exclusive<'_>,
        a: &mut Trace<'_>,
        b: &mut Trace<'_>,
        peer: Peer,
        backing: &mut Backing<'_>,
        log: &mut impl Write,
    ) -> Result<()> {
        let mask = (1 << 33)
            | if peer == Peer::Linux {
                (1 << 47) | (1 << 53)
            } else {
                0
            };
        let attrs = Some(&[2, 0, 2, 4, 0o200][..]);
        let mut req = case.request(a, "initial creation", attrs)?;
        let mut reply = a.exchange(&mut req, false)?;
        let mut body = a.response(&reply, &req, 0, 4)?;
        let first = a.open_with_attrs(body, true, None, mask)?;
        let fh = &first.handle;
        b.entry(case.dir, case.name, Some(fh))?;
        let mut before = b.exclusive_inode(fh, 0o200, 0, case.name, backing)?;
        let mut reopened = None;
        for step in &self.0 {
            let (mode, granted) = step.mode.bits();
            let status = step.cached.status(backing.owner_retries(peer));
            let count = if status == 0 { 4 } else { 3 };
            match step.action {
                Action::Chmod(_) => b.set_regular_mode(fh, mode)?,
                Action::Close => a.close(&first, false)?,
                Action::Fresh(access, verifier) => {
                    let fresh = Exclusive {
                        verifier: case.verifier ^ u64::from(verifier == Verifier::Different),
                        access: if access == Access::Read { 1 } else { 2 },
                        ..case
                    };
                    req = fresh.request(a, "fresh exclusive OPEN", attrs)?;
                    reply = a.exchange(&mut req, false)?;
                    body = a.response(&reply, &req, status, count)?;
                    if status == 0 {
                        reopened = Some(a.open_with_attrs(body, false, Some(fh), mask)?);
                    } else {
                        let mut res = Xdr(body);
                        res.op(22)?;
                        res.expect("OPEN", 18)?;
                        res.expect("fresh exclusive OPEN", status)?;
                        res.end()?;
                    }
                }
                Action::ReplayCreate | Action::ReplayFresh => {
                    let replay = a.exchange(&mut req, true)?;
                    ensure(
                        a.response(&replay, &req, status, count)? == body,
                        "cached OPEN body changed",
                    )?;
                }
            }
            // Never consume A's slot or touch file data during observation.
            let after = b.exclusive_inode(fh, mode, 0, case.name, backing)?;
            ensure(before.ino == after.ino, "exclusive inode replaced")?;
            if matches!(step.action, Action::Chmod(_)) {
                ensure(
                    before.change != after.change,
                    "chmod did not advance change",
                )?;
            } else {
                ensure(before == after, "unexpected metadata change")?;
            }
            b.access_mask(fh, 63, 45, granted, log)?;
            writeln!(
                log,
                "step={:?} creator={} observer={} mode={mode:o} open_status={status} ino={}",
                step.action, a.report.pairs, b.report.pairs, after.ino
            )
            .map_err(|e| e.to_string())?;
            before = after;
        }
        if let Some(file) = reopened {
            a.close(&file, false)?;
        }
        a.remove(case.dir, case.name)?;
        b.entry(case.dir, case.name, None)
    }
}

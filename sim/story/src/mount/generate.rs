//! As [`crate::generate`]: swarms of kinds and faults, and moments at which programs meet on one file while something fails.

use super::{
    Act, BLOCKS, LockBy, FDS, FOLDERS, Fault, Id, MACHINES, MODES, NAMES, PROGRAMS, Set, Special, Stage, State, Trouble, Way, What, Wake, circle_machine,
};
use crate::generate::Rng;
use crate::plan::{LinkState, Plan, Step};

const PROFILE: u64 = 0x1f83_d9ab_fb41_bd6b;
const MOMENTS: u64 = 0x5be0_cd19_137e_2179;
const ACTS: u64 = 0xa54f_f53a_5f1d_36f1;
const FAULTS: u64 = 0x510e_527f_ade6_82d1;
const MOVED: u64 = 0x9b05_688c_2b3e_6c1f;
const OUTSIDERS: u64 = 0xcbbb_9d5d_c105_9ed8;
const BURSTS: u64 = 0x629a_292a_367c_d507;
const CIRCLES: u64 = 0x9159_015a_3070_dd17;
const RARE: u64 = 0x152f_ecd8_f70e_5939;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Data,
    Appends,
    Sizes,
    Locks,
    /// Closes, and so opens again.
    Closes,
    Renames,
    Unlinks,
    Links,
    /// Lists and stats.
    Looks,
    /// A folder inside a folder made, moved and removed.
    Folders,
    /// `chown`, `chmod`, `utimes`.
    Attrs,
    /// Names no folder holds, symlinks, special files, `statfs`, `fsync` of a folder.
    Odd,
    /// Open by handle.
    Handles,
    /// Writes far past the end and of several pages.
    Far,
}

const KINDS: [Kind; 14] = [
    Kind::Folders,
    Kind::Data,
    Kind::Appends,
    Kind::Sizes,
    Kind::Locks,
    Kind::Closes,
    Kind::Renames,
    Kind::Unlinks,
    Kind::Links,
    Kind::Looks,
    Kind::Attrs,
    Kind::Odd,
    Kind::Handles,
    Kind::Far,
];

/// Drawn at a time.
const TROUBLES: [Trouble; 10] = [
    Trouble::Planned,
    Trouble::Sleep,
    Trouble::Copy,
    Trouble::Snapshot,
    Trouble::Reboot,
    Trouble::Client,
    Trouble::Server,
    Trouble::Cut,
    Trouble::Silent,
    Trouble::LoseReplies,
];

/// The states and faults that make sense together, drawn for `What::When`. A copy of a running machine is not among them: see `plan`.
const PAIRS: [(State, Trouble); 27] = [
    (State::Asked(Stage::Logged), Trouble::Client),
    (State::Asked(Stage::Logged), Trouble::Reboot),
    (State::Asked(Stage::Shown), Trouble::Client),
    (State::Asked(Stage::Replying), Trouble::Client),
    (State::Unsent, Trouble::Client),
    (State::Unsent, Trouble::Reboot),
    (State::Unsent, Trouble::Server),
    (State::Unsent, Trouble::Cut),
    (State::Unsent, Trouble::Sleep),
    (State::Unsaved, Trouble::Server),
    (State::Unsaved, Trouble::Planned),
    (State::Unsaved, Trouble::Reboot),
    (State::Unnamed, Trouble::Client),
    (State::Unnamed, Trouble::Server),
    (State::OwnLock, Trouble::Client),
    (State::OwnLock, Trouble::Reboot),
    (State::OwnLock, Trouble::Cut),
    (State::OwnLock, Trouble::Copy),
    (State::Lent, Trouble::Client),
    (State::Lent, Trouble::Sleep),
    (State::Recalled, Trouble::Client),
    (State::Recalled, Trouble::Server),
    (State::Recalled, Trouble::Silent),
    (State::Ran, Trouble::Server),
    (State::Ran, Trouble::LoseReplies),
    (State::Ran, Trouble::Client),
    (State::Releasing, Trouble::Server),
];

fn fault(trouble: Trouble, r: &mut Rng) -> Fault {
    // Less than half a lease: nobody loses anything.
    let longest = if r.one_in(4) { 40_000 } else { 3_000 };
    let ms = 50 + r.below(longest);
    match trouble {
        Trouble::Client => Fault::KillClient { down_ms: r.pick(&[1, 20, 1_000]) },
        Trouble::Reboot => Fault::Reboot { down_ms: r.pick(&[20, 1_000]) },
        Trouble::Server => Fault::KillServer { down_ms: r.pick(&[5, 200, 2_000]) },
        Trouble::Planned => Fault::StopServer { down_ms: r.pick(&[5, 200, 2_000]) },
        Trouble::Sleep => Fault::Sleep { ms, wake: Wake::Same },
        Trouble::Copy => Fault::Sleep { ms, wake: r.pick(&[Wake::Copy, Wake::CopyUntold]) },
        Trouble::Snapshot => Fault::Snapshot { told: r.one_in(2) },
        Trouble::Cut => Fault::Link { state: LinkState::Cut, ms },
        Trouble::Silent => Fault::Link { state: LinkState::Silent, ms },
        Trouble::LoseReplies => Fault::Link { state: LinkState::LoseReplies, ms },
    }
}

/// A fault of kind `trouble` that waits `within_ms` for `machine` to be in `state`.
fn aimed(at_ms: u32, machine: u8, (state, trouble): (State, Trouble), within_ms: u32, r: &mut Rng) -> Step<What> {
    Step { at_ms, what: What::When { machine, state, fault: fault(trouble, r), within_ms } }
}

/// What a program probably has at a descriptor.
#[derive(Clone, Copy, Default, PartialEq)]
struct Has {
    name: Option<u8>,
    locked: Option<LockBy>,
}

pub(super) fn plan(seed: u64) -> Plan<What> {
    let (mut profile, mut moments, mut acts, mut faults) =
        (Rng::of(seed, PROFILE), Rng::of(seed, MOMENTS), Rng::of(seed, ACTS), Rng::of(seed, FAULTS));
    // The product's own: what is lent has this lease, whatever the server is told.
    let lease_s = 90;
    let mut kinds: Vec<Kind> = KINDS.into_iter().filter(|_| profile.one_in(2)).collect();
    if kinds.is_empty() {
        kinds.push(Kind::Data);
    }
    let troubles: Vec<Trouble> = match profile.below(4) {
        0 => Vec::new(),
        1 | 2 => vec![profile.pick(&TROUBLES)],
        _ => (0..2).map(|_| profile.pick(&TROUBLES)).collect(),
    };
    // A copy of a running machine loses what it had not sent, which no check here can tell (the product counts it a loss:
    // `holder/grants.rs`, `refused`). So its story has no other trouble, and the copy is taken when all has long been sent.
    let troubles = if troubles.contains(&Trouble::Snapshot) { vec![Trouble::Snapshot] } else { troubles };
    // Each machine in a folder of its own, which it may be lent; or all in one.
    let apart = profile.one_in(2);
    let programs = 1 + profile.below(u32::from(PROGRAMS)) as u8;
    // One in six has ids the volume lacks, and is refused whatever it asks.
    let mut outside = Rng::of(seed, OUTSIDERS);
    let outsiders: Vec<bool> = (0..PROGRAMS).map(|_| outside.one_in(6)).collect();
    let mut has = [[Has::default(); FDS as usize]; PROGRAMS as usize];
    let mut steps = Vec::new();
    let mut at_ms = 100;
    for _ in 0..3 + moments.below(5) {
        // Mostly soon; now and then after a lease, or after what was lent may be lent again.
        at_ms += match moments.below(6) {
            0 if moments.one_in(2) => lease_s * 1_000 + 5_000 + moments.below(60_000),
            0 => 12_000 + moments.below(25_000),
            1 | 2 => 1_000 + moments.below(3_000),
            _ => moments.below(300),
        };
        let (folder, hot) = (moments.below(u32::from(FOLDERS)) as u8, moments.below(u32::from(NAMES)) as u8);
        // Now and then everybody does one thing, at once.
        let together = moments.one_in(3).then(|| moments.pick(&kinds));
        for program in 0..programs {
            if moments.one_in(4) {
                continue;
            }
            let late = moments.below(8) * moments.below(2);
            let start = at_ms + if together.is_some() { 0 } else { late };
            for _ in 0..1 + moments.below(4) {
                let r = &mut acts;
                let folder = if apart && !r.one_in(8) { program % MACHINES % FOLDERS } else { folder };
                let any = |r: &mut Rng| folder * NAMES + if r.one_in(3) { r.below(u32::from(NAMES)) as u8 } else { hot };
                let (name, other) = (any(r), r.below(u32::from(FOLDERS * NAMES)) as u8);
                let fd = r.below(u32::from(FDS)) as u8;
                let mine = &mut has[usize::from(program)];
                let block = r.below(u32::from(BLOCKS) + 1) as u8;
                let kind = r.pick(&kinds);
                let kind = together.unwrap_or(kind);
                if outsiders[usize::from(program)] {
                    steps.push(Step { at_ms: start, what: What::Act { program, act: Act::Outsider { name } } });
                    continue;
                }
                let act = match (kind, mine[usize::from(fd)].name) {
                    (Kind::Renames, _) if r.one_in(2) => Act::Rename { name, to: other },
                    (Kind::Unlinks, _) if r.one_in(2) => Act::Unlink { name },
                    (Kind::Links, _) if r.one_in(2) => Act::Link { name, to: other },
                    (Kind::Folders, _) if r.one_in(2) => Act::Fold { folder },
                    (Kind::Looks, _) if r.one_in(3) => Act::List { folder },
                    (Kind::Looks, _) if r.one_in(2) => Act::Stat { name },
                    (Kind::Attrs, _) if r.one_in(2) => Act::Set { name, set: set(r) },
                    (Kind::Attrs, _) if r.one_in(3) => Act::Stat { name },
                    (Kind::Odd, _) if r.one_in(2) => odd(r, folder, name),
                    (Kind::Handles, _) if r.one_in(3) => Act::ByHandle { fd },
                    (_, None) => {
                        mine[usize::from(fd)] = Has { name: Some(name), locked: None };
                        Act::Open { fd, name, create: !r.one_in(4), exclusive: r.one_in(6), append: kind == Kind::Appends || r.one_in(8) }
                    }
                    (Kind::Closes, Some(_)) => {
                        mine[usize::from(fd)] = Has::default();
                        Act::Close { fd }
                    }
                    (Kind::Sizes, Some(_)) => {
                        if r.one_in(2) {
                            Act::Resize { fd, blocks: block }
                        } else {
                            Act::Size { fd }
                        }
                    }
                    (Kind::Locks, Some(_)) => {
                        let from = r.below(u32::from(BLOCKS)) as u8;
                        let to = if r.one_in(2) { BLOCKS + 1 } else { from + 1 };
                        match (r.below(8), mine[usize::from(fd)].locked) {
                            (0 | 1, _) => Act::TestLock { fd, from, to, exclusive: !r.one_in(3) },
                            (2, _) => Act::Signal,
                            (_, Some(by)) if r.one_in(2) => {
                                if from == 0 && to > BLOCKS || by == LockBy::Flock {
                                    mine[usize::from(fd)].locked = None;
                                }
                                Act::Unlock { fd, from, to, by }
                            }
                            (_, held) => {
                                let by = held.unwrap_or_else(|| r.pick(&[LockBy::Program, LockBy::Program, LockBy::Program, LockBy::Open, LockBy::Flock]));
                                mine[usize::from(fd)].locked = Some(by);
                                // Who may wait while it holds one is the world's to say, which knows what was had.
                                Act::Lock { fd, from, to, exclusive: !r.one_in(3), wait: r.one_in(2), by }
                            }
                        }
                    }
                    (Kind::Far, Some(_)) => match r.below(6) {
                        0 | 1 => Act::WriteFar { fd },
                        2 => Act::WriteLong { fd, block: block.min(BLOCKS - 1) },
                        3 | 4 => Act::Size { fd },
                        _ => Act::Resize { fd, blocks: block },
                    },
                    (_, Some(_)) => match r.below(6) {
                        0..3 => Act::Write { fd, block: block.min(BLOCKS - 1) },
                        3 | 4 => Act::Read { fd, block },
                        _ => Act::Fsync { fd },
                    },
                };
                steps.push(Step { at_ms: start, what: What::Act { program, act } });
            }
        }
        let mut after = at_ms;
        if let Some(&trouble) = (!troubles.is_empty() && !faults.one_in(4)).then(|| faults.pick(&[0, 1])).and_then(|n: usize| troubles.get(n)) {
            let machine = faults.below(u32::from(MACHINES)) as u8;
            let mut at_ms = at_ms + faults.below(10);
            if trouble == Trouble::Snapshot {
                at_ms += 3_000;
                // What follows starts after it.
                after = at_ms;
            }
            let drawn = fault(trouble, &mut faults);
            let what = What::Fault { machine, fault: drawn };
            steps.push(Step { at_ms, what });
            match drawn {
                Fault::Reboot { .. } => {
                    has.iter_mut().skip(machine.into()).step_by(MACHINES.into()).for_each(|h| *h = Default::default());
                }
                // A fault inside a fault: while the link is broken or the machine sleeps, another waits for its state.
                Fault::Link { ms, .. } | Fault::Sleep { ms, .. } if faults.one_in(2) => {
                    let inside: Vec<_> = PAIRS.into_iter().filter(|(_, t)| matches!(t, Trouble::Client | Trouble::Server)).collect();
                    let pair = faults.pick(&inside);
                    steps.push(aimed(at_ms, machine, pair, ms, &mut faults));
                }
                Fault::KillClient { .. }
                | Fault::KillServer { .. }
                | Fault::StopServer { .. }
                | Fault::Sleep { .. }
                | Fault::Snapshot { .. }
                | Fault::Link { .. } => {}
            }
            // And its successor, which has not finished what it took up.
            if matches!(drawn, Fault::KillClient { .. } | Fault::Reboot { .. }) && faults.one_in(3) {
                steps.push(Step { at_ms: at_ms + 1_001 + faults.below(10), what });
            }
        }
        // And, on each machine of a story with trouble, at three moments in four one that waits for its state. Not with a copy of a running
        // machine: see above.
        for machine in 0..MACHINES {
            if troubles.is_empty() || troubles.contains(&Trouble::Snapshot) || faults.one_in(4) {
                continue;
            }
            // Few changes are locks: a story that takes them aims at them more often.
            let pair = if kinds.contains(&Kind::Locks) && faults.one_in(4) {
                faults.pick(&PAIRS.into_iter().filter(|(state, _)| *state == State::OwnLock).collect::<Vec<_>>())
            } else {
                faults.pick(&PAIRS)
            };
            let within = faults.pick(&[5_000, 30_000]);
            steps.push(aimed(at_ms, machine, pair, within, &mut faults));
        }
        at_ms = after;
    }
    // What follows falls at any time: never in a story with a copy, which must find all sent.
    let any_time = !troubles.contains(&Trouble::Snapshot);
    let mut bursts = Rng::of(seed, BURSTS);
    if bursts.one_in(4) && any_time {
        let (program, folder) = (bursts.below(u32::from(programs)) as u8, bursts.below(u32::from(FOLDERS)) as u8);
        let at_ms = 100 + bursts.below(at_ms);
        steps.push(Step { at_ms, what: What::Act { program, act: Act::Burst { folder } } });
    }
    let mut circles = Rng::of(seed, CIRCLES);
    if circles.one_in(2) {
        steps.extend(circle(&mut circles, circle_machine(seed), at_ms + 1_000));
        at_ms += 8_000;
    }
    if any_time {
        steps.extend(rare(&mut Rng::of(seed, RARE), at_ms));
    }
    let mut moved = Rng::of(seed, MOVED);
    if moved.one_in(4) {
        steps.extend(moved_away(&mut moved, at_ms + 1_000));
    }
    steps.sort_by_key(|s| s.at_ms);
    Plan { seed, lease_s, steps }
}

fn set(r: &mut Rng) -> Set {
    // Not `Id::Outside`: the fixture server takes it on plain NFS, since `GLIDENFS_FIXTURE_IDS` shortens what is lent and not what ids map to
    // (`crates/glidenfs/src/identity.rs`, `host_id`), so no rule could hold there.
    let id = r.pick(&[Id::Root, Id::Last]);
    match r.below(4) {
        0 => Set::Owner(id),
        1 => Set::Group(id),
        2 => Set::Mode(r.below(MODES.len() as u32) as u8),
        _ => Set::Times(r.below(200) as u8),
    }
}

fn odd(r: &mut Rng, folder: u8, name: u8) -> Act {
    match r.below(8) {
        0 | 1 => {
            let way = r.pick(&[Way::Create, Way::Mkdir, Way::Symlink, Way::Mknod, Way::Rename, Way::Link]);
            Act::Refused { name, way, long: r.one_in(3) }
        }
        2 => Act::Symlink { name },
        3 => Act::Readlink { name },
        4 | 5 => Act::Mknod { name, node: r.pick(&[Special::Fifo, Special::Socket, Special::Device]) },
        6 => Act::Statfs,
        _ => Act::FsyncFolder { folder },
    }
}

/// Acts few swarms draw in an order that does anything: each in its own share of the stories, by one program, at a time of its own.
fn rare(r: &mut Rng, until_ms: u32) -> Vec<Step<What>> {
    let mut steps = Vec::new();
    // In one story of `share`: where it starts, who does it, and the name it is about.
    let start = |r: &mut Rng, share: u32| {
        let drawn = (r.below(until_ms), r.below(u32::from(PROGRAMS)) as u8, r.below(u32::from(FOLDERS * NAMES)) as u8);
        r.one_in(share).then_some(drawn)
    };
    let mut at = |ms: u32, program: u8, act: Act| steps.push(Step { at_ms: ms, what: What::Act { program, act } });
    let open = |name| Act::Open { fd: 0, name, create: true, exclusive: false, append: false };
    if let Some((ms, program, name)) = start(r, 3) {
        at(ms, program, Act::Unlink { name });
        at(ms + 100, program, Act::Symlink { name });
        at(ms + 200, program, Act::Readlink { name });
    }
    if let Some((ms, program, name)) = start(r, 3) {
        at(ms, program, Act::Unlink { name });
        at(ms + 100, program, Act::Mknod { name, node: Special::Device });
        at(ms + 200, program, Act::Mknod { name, node: r.pick(&[Special::Fifo, Special::Socket]) });
    }
    if let Some((ms, program, name)) = start(r, 3) {
        at(ms, program, Act::Statfs);
        at(ms + 100, program, Act::FsyncFolder { folder: name / NAMES });
        at(ms + 200, program, Act::Set { name, set: set(r) });
        let id = r.pick(&[Id::Root, Id::Last]);
        at(ms + 250, program, Act::Set { name, set: r.pick(&[Set::Owner(id), Set::Group(id)]) });
        let way = r.pick(&[Way::Create, Way::Mkdir, Way::Symlink, Way::Mknod, Way::Rename, Way::Link]);
        at(ms + 300, program, Act::Refused { name, way, long: r.one_in(3) });
    }
    if let Some((ms, program, name)) = start(r, 2) {
        at(ms, program, Act::Close { fd: 0 });
        at(ms + 10, program, open(name));
        at(ms + 100, program, Act::WriteFar { fd: 0 });
        at(ms + 200, program, Act::WriteLong { fd: 0, block: r.below(u32::from(BLOCKS)) as u8 });
        at(ms + 300, program, Act::Size { fd: 0 });
        at(ms + 400, program, Act::ByHandle { fd: 0 });
        // The machine mounts again, and the handle is asked of the new mount.
        if r.one_in(2) {
            let machine = program % MACHINES;
            steps.push(Step { at_ms: ms + 500, what: What::Fault { machine, fault: Fault::Reboot { down_ms: 20 } } });
            steps.push(Step { at_ms: ms + 3_000, what: What::Act { program, act: Act::ByHandle { fd: 0 } } });
        }
    }
    let mut at = |ms: u32, program: u8, act: Act| steps.push(Step { at_ms: ms, what: What::Act { program, act } });
    // One holds a lock, and a program of the other machine asks about it, waits for it, and is signalled.
    if let Some((ms, holder, name)) = start(r, 2) {
        // A program of the other machine, or one of the same, which this mount answers itself.
        let waiter = (holder + if r.one_in(2) { 1 } else { MACHINES }) % PROGRAMS;
        let signaller = (waiter + PROGRAMS - MACHINES) % PROGRAMS;
        let by = r.pick(&[LockBy::Program, LockBy::Open, LockBy::Flock, LockBy::Flock, LockBy::Flock]);
        let lock = |wait| Act::Lock { fd: 0, from: 0, to: BLOCKS + 1, exclusive: true, wait, by };
        at(ms, holder, Act::Close { fd: 0 });
        at(ms, waiter, Act::Close { fd: 0 });
        at(ms + 10, holder, open(name));
        // The whole file, at once or as two locks that touch.
        if r.one_in(2) {
            at(ms + 300, holder, Act::Lock { fd: 0, from: 0, to: 2, exclusive: true, wait: false, by });
            at(ms + 400, holder, Act::Lock { fd: 0, from: 2, to: BLOCKS + 1, exclusive: true, wait: false, by });
        } else {
            at(ms + 300, holder, lock(false));
        }
        at(ms + 500, waiter, open(name));
        at(ms + 800, waiter, Act::TestLock { fd: 0, from: 0, to: BLOCKS + 1, exclusive: true });
        at(ms + 900, waiter, lock(true));
        at(ms + 1_500, signaller, Act::Signal);
        at(ms + 2_000, holder, Act::Close { fd: 0 });
        at(ms + 2_500, waiter, Act::Close { fd: 0 });
    }
    steps
}

/// Two programs of one machine each lock a file, and then wait for the other's: the second wait closes a circle.
fn circle(r: &mut Rng, machine: u8, at_ms: u32) -> Vec<Step<What>> {
    let folder = r.below(u32::from(FOLDERS)) as u8;
    let first = r.below(u32::from(NAMES)) as u8;
    let names = [folder * NAMES + first, folder * NAMES + (first + 1) % NAMES];
    let two = [machine, machine + MACHINES];
    let mut steps = Vec::new();
    let mut at = |ms: u32, program: u8, act: Act| steps.push(Step { at_ms: at_ms + ms, what: What::Act { program, act } });
    let open = |fd, name| Act::Open { fd, name, create: true, exclusive: false, append: false };
    // Only a record lock of a program may be waited for while one is held.
    let lock = |fd, wait| Act::Lock { fd, from: 0, to: BLOCKS + 1, exclusive: true, wait, by: LockBy::Program };
    for (n, program) in (0..).zip(two) {
        at(n * 10, program, Act::Close { fd: 0 });
        at(n * 10 + 1, program, Act::Close { fd: 1 });
        at(1_000 + n * 100, program, open(0, names[n as usize]));
        at(1_300 + n * 100, program, open(1, names[1 - n as usize]));
        at(2_000 + n * 100, program, lock(0, false));
    }
    at(3_000, two[0], lock(1, true));
    at(3_500, two[1], lock(1, true));
    at(4_000, two[1], Act::TestLock { fd: 1, from: 0, to: 1, exclusive: true });
    for (n, program) in [(0, two[1]), (1, two[0])] {
        at(5_000 + n * 500, program, Act::Close { fd: 0 });
        at(5_100 + n * 500, program, Act::Close { fd: 1 });
    }
    steps
}

/// A program holds a file open while the other machine moves it out of its folder, which is lent to the holder again, and goes on using it.
fn moved_away(r: &mut Rng, at_ms: u32) -> Vec<Step<What>> {
    let (program, folder) = (r.below(u32::from(MACHINES)) as u8, r.below(u32::from(FOLDERS)) as u8);
    let other = (program + 1) % MACHINES;
    let first = r.below(u32::from(NAMES)) as u8;
    let (name, near) = (folder * NAMES + first, folder * NAMES + (first + 1) % NAMES);
    let to = (folder + 1) % FOLDERS * NAMES + r.below(u32::from(NAMES)) as u8;
    let block = r.below(u32::from(BLOCKS)) as u8;
    let open = |fd, name| Act::Open { fd, name, create: true, exclusive: false, append: false };
    let mut steps = Vec::new();
    let mut at = |ms: u32, program: u8, act: Act| steps.push(Step { at_ms: at_ms + ms, what: What::Act { program, act } });
    // The folder first, so that the open is one the holder makes itself.
    at(0, program, Act::Close { fd: 1 });
    at(10, program, open(1, near));
    at(3_000, program, Act::Close { fd: 0 });
    at(3_010, program, open(0, name));
    at(3_100, program, Act::Write { fd: 0, block });
    at(4_000, other, Act::Rename { name, to });
    // Past the pause after a folder goes back, and then by the holder's own calls in it.
    let again = 34_000 + r.below(15_000);
    for wait in [0, 4_000] {
        at(again + wait, program, Act::Close { fd: 1 });
        at(again + wait + 10, program, open(1, near));
        at(again + wait + 100, program, Act::Write { fd: 1, block });
    }
    let used = |r: &mut Rng| match r.below(4) {
        0 => Act::Write { fd: 0, block },
        1 => Act::Resize { fd: 0, blocks: block },
        2 => Act::Read { fd: 0, block },
        _ => Act::Size { fd: 0 },
    };
    at(again + 8_000, program, used(r));
    at(again + 10_000, other, Act::Close { fd: 0 });
    at(again + 10_010, other, open(0, to));
    at(again + 10_100, other, Act::Write { fd: 0, block: (block + 1) % BLOCKS });
    at(again + 12_000, program, used(r));
    at(again + 13_000, program, Act::Fsync { fd: 0 });
    steps
}

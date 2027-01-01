//! As [`crate::generate`]: swarms of kinds and faults, and moments at which programs meet on one file while something fails.

use super::{Act, BLOCKS, FDS, FOLDERS, Fault, MACHINES, NAMES, PROGRAMS, Stage, State, Trouble, Wake, What};
use crate::generate::Rng;
use crate::plan::{LinkState, Plan, Step};

const PROFILE: u64 = 0x1f83_d9ab_fb41_bd6b;
const MOMENTS: u64 = 0x5be0_cd19_137e_2179;
const ACTS: u64 = 0xa54f_f53a_5f1d_36f1;
const FAULTS: u64 = 0x510e_527f_ade6_82d1;
const MOVED: u64 = 0x9b05_688c_2b3e_6c1f;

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
}

const KINDS: [Kind; 10] = [Kind::Folders, Kind::Data, Kind::Appends, Kind::Sizes, Kind::Locks, Kind::Closes, Kind::Renames, Kind::Unlinks, Kind::Links, Kind::Looks];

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
    locked: bool,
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
        for program in 0..programs {
            if moments.one_in(4) {
                continue;
            }
            let start = at_ms + moments.below(8) * moments.below(2);
            for _ in 0..1 + moments.below(4) {
                let r = &mut acts;
                let folder = if apart && !r.one_in(8) { program % MACHINES % FOLDERS } else { folder };
                let any = |r: &mut Rng| folder * NAMES + if r.one_in(3) { r.below(u32::from(NAMES)) as u8 } else { hot };
                let (name, other) = (any(r), r.below(u32::from(FOLDERS * NAMES)) as u8);
                let fd = r.below(u32::from(FDS)) as u8;
                let mine = &mut has[usize::from(program)];
                let block = r.below(u32::from(BLOCKS) + 1) as u8;
                let kind = r.pick(&kinds);
                let act = match (kind, mine[usize::from(fd)].name) {
                    (Kind::Renames, _) if r.one_in(2) => Act::Rename { name, to: other },
                    (Kind::Unlinks, _) if r.one_in(2) => Act::Unlink { name },
                    (Kind::Links, _) if r.one_in(2) => Act::Link { name, to: other },
                    (Kind::Folders, _) if r.one_in(2) => Act::Fold { folder },
                    (Kind::Looks, _) if r.one_in(3) => Act::List { folder },
                    (Kind::Looks, _) if r.one_in(2) => Act::Stat { name },
                    (_, None) => {
                        mine[usize::from(fd)] = Has { name: Some(name), locked: false };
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
                        // Who holds a lock waits for no other: no circle can form.
                        let holds = mine.iter().any(|h| h.locked);
                        if mine[usize::from(fd)].locked && r.one_in(2) {
                            mine[usize::from(fd)].locked = from != 0 || to <= BLOCKS;
                            Act::Unlock { fd, from, to }
                        } else {
                            mine[usize::from(fd)].locked = true;
                            Act::Lock { fd, from, to, exclusive: !r.one_in(3), wait: !holds && r.one_in(2) }
                        }
                    }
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
    let mut moved = Rng::of(seed, MOVED);
    if moved.one_in(4) {
        steps.extend(moved_away(&mut moved, at_ms + 1_000));
    }
    steps.sort_by_key(|s| s.at_ms);
    Plan { seed, lease_s, steps }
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

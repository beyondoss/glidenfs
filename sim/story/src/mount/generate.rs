//! As [`crate::generate`]: swarms of kinds and faults, and moments at which programs meet on one file while something fails.

use super::{Act, BLOCKS, FDS, FOLDERS, MACHINES, NAMES, PROGRAMS, What, Wake};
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

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    Client,
    Server,
    Cut,
    Silent,
    LoseReplies,
    Reboot,
    AtRelease,
    Planned,
    Sleep,
    Copy,
    Snapshot,
}

const TROUBLES: [Fault; 11] = [Fault::AtRelease, Fault::Planned, Fault::Sleep, Fault::Copy, Fault::Snapshot, Fault::Reboot, Fault::Client, Fault::Server, Fault::Cut, Fault::Silent, Fault::LoseReplies];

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
    let troubles: Vec<Fault> = match profile.below(4) {
        0 => Vec::new(),
        1 | 2 => vec![profile.pick(&TROUBLES)],
        _ => (0..2).map(|_| profile.pick(&TROUBLES)).collect(),
    };
    // A copy of a running machine loses what it had not sent, which no check here can tell (the product counts it a loss:
    // `holder/grants.rs`, `refused`). So its story has no other trouble, and the copy is taken when all has long been sent.
    let troubles = if troubles.contains(&Fault::Snapshot) { vec![Fault::Snapshot] } else { troubles };
    // Each machine in a folder of its own, which it may be lent; or all in one.
    let apart = profile.one_in(2);
    let programs = 1 + profile.below(u32::from(PROGRAMS)) as u8;
    let mut has = [[Has::default(); FDS as usize]; PROGRAMS as usize];
    let mut steps = Vec::new();
    let mut at_ms = 100;
    for _ in 0..2 + moments.below(4) {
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
        if let Some(&fault) = (!troubles.is_empty() && !faults.one_in(4)).then(|| faults.pick(&[0, 1])).and_then(|n: usize| troubles.get(n)) {
            let at_ms = at_ms + faults.below(10);
            let machine = faults.below(u32::from(MACHINES)) as u8;
            // Less than half a lease: nobody loses anything.
            let longest = if faults.one_in(4) { 40_000 } else { 3_000 };
            let ms = 50 + faults.below(longest);
            let what = match fault {
                Fault::Client => What::KillClient { machine, down_ms: faults.pick(&[1, 20, 1_000]) },
                Fault::Reboot => What::Reboot { machine, down_ms: faults.pick(&[20, 1_000]) },
                Fault::Server => What::KillServer { down_ms: faults.pick(&[5, 200, 2_000]) },
                Fault::AtRelease => What::KillServerAtRelease { down_ms: faults.pick(&[5, 200, 2_000]) },
                Fault::Planned => What::StopServer { down_ms: faults.pick(&[5, 200, 2_000]) },
                Fault::Sleep => What::Sleep { machine, ms, wake: Wake::Same },
                Fault::Copy => What::Sleep { machine, ms, wake: faults.pick(&[Wake::Copy, Wake::CopyUntold]) },
                Fault::Cut => What::Link { machine, state: LinkState::Cut, ms },
                Fault::Silent => What::Link { machine, state: LinkState::Silent, ms },
                Fault::LoseReplies => What::Link { machine, state: LinkState::LoseReplies, ms },
                Fault::Snapshot => What::Snapshot { machine, told: faults.one_in(2) },
            };
            let at_ms = match fault {
                Fault::Snapshot => {
                    let quiet = at_ms + 3_000;
                    // What follows starts after it.
                    after = quiet;
                    quiet
                }
                _ => at_ms,
            };
            steps.push(Step { at_ms, what });
            if fault == Fault::Reboot {
                has.iter_mut().skip(machine.into()).step_by(MACHINES.into()).for_each(|h| *h = Default::default());
            }
            // And its successor, which has not finished what it took up.
            if matches!(fault, Fault::Client | Fault::Reboot) && faults.one_in(3) {
                steps.push(Step { at_ms: at_ms + 1_001 + faults.below(10), what });
            }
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

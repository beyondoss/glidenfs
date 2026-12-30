//! A story from a seed, made to reach races often. Uniform choice does not: it makes long, dull stories.
//!
//! * Each seed switches on a random few of the kinds of acts and of faults (swarm testing, Groce et al., ISSTA 2012). A story with
//!   everything on finds little: the kinds crowd one another out, and everything is failing. A quarter have no fault, half have one kind.
//! * What happens, happens at a few *moments*: several clients act on the same file so close together that their calls land inside one
//!   another, and a fault lands just after one of them. Between moments passes less than a lease, or more.
//! * The story keeps track of what each client probably has open and locked, so that few steps find nothing to act on.
//! * Each part is drawn from a stream of its own, so that a change to one does not change what the others do in the story of a seed.
//!
//! [`crate::reach`] counts what the stories got to.

use crate::plan::{Act, BLOCKS, CLIENTS, FILES, LinkState, NAMES, Pair, Plan, Step, What};

/// SplitMix64.
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn of(seed: u64, stream: u64) -> Self {
        Self(seed ^ stream)
    }

    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// In `0..n`; `n` is not zero.
    pub(crate) fn below(&mut self, n: u32) -> u32 {
        (self.next() % u64::from(n)) as u32
    }

    pub(crate) fn one_in(&mut self, n: u32) -> bool {
        self.below(n) == 0
    }

    pub(crate) fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u32) as usize]
    }
}

const PROFILE: u64 = 0x6e66_735f_6473_7401;
const MOMENTS: u64 = 0x5ee6_a1b5_0d2c_9f43;
const ACTS: u64 = 0x3a7c_91d4_6b2e_58f1;
const FAULTS: u64 = 0x91c7_2f4e_d03a_6b85;
const COPIES: u64 = 0x7d4e_29a1_c0b6_58f3;
const SHUT: u64 = 0x2b8f_64e1_97d3_0ac5;
const BUSY: u64 = 0xc4a9_1d76_3e85_20fb;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// Writes, reads and commits.
    Data,
    Locks,
    /// Closes, and so opens again.
    Closes,
    ByHandle,
    Sizes,
    Leaves,
    Names,
    /// Change values.
    Looks,
    /// Names taken from files that others have open.
    Removes,
    /// Opens that shut the others out.
    Alone,
    /// Two calls of one client at once.
    Together,
    /// Sequence ids used again by another user.
    Reuses,
}

const KINDS: [Kind; 12] = [Kind::Data, Kind::Locks, Kind::Closes, Kind::ByHandle, Kind::Sizes, Kind::Leaves, Kind::Names, Kind::Looks, Kind::Removes, Kind::Alone, Kind::Together, Kind::Reuses];

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    Kill,
    Stop,
    Unreadable,
    Cut,
    Silent,
    LoseReplies,
    /// The volume is copied, and later goes back to the copy.
    Copy,
}

const TROUBLES: [Fault; 7] = [Fault::Kill, Fault::Stop, Fault::Unreadable, Fault::Cut, Fault::Silent, Fault::LoseReplies, Fault::Copy];

/// What a client probably has of a file.
#[derive(Clone, Copy, Default)]
struct Has {
    open: bool,
    /// It has opened it before, and so has its filehandle.
    known: bool,
    locked: bool,
    dirty: bool,
}

struct Story {
    has: [[Has; FILES as usize]; CLIENTS as usize],
    named: [[bool; NAMES as usize]; CLIENTS as usize],
    kinds: Vec<(Kind, u32)>,
    steps: Vec<Step>,
}

impl Story {
    fn on(&self, kind: Kind) -> bool {
        self.kinds.iter().any(|k| k.0 == kind)
    }

    fn kind(&self, r: &mut Rng) -> Kind {
        let all: u32 = self.kinds.iter().map(|k| k.1).sum();
        let mut at = r.below(all);
        let kind = self.kinds.iter().find(|k| {
            let here = at < k.1;
            at = at.saturating_sub(k.1);
            here
        });
        kind.map_or(Kind::Data, |k| k.0)
    }

    /// Something of `kind` that `client` can do, to `file` where it is about a file.
    fn act(&self, r: &mut Rng, kind: Kind, client: u8, file: u8) -> Act {
        let has = self.has[usize::from(client)][usize::from(file)];
        let block = r.below(u32::from(BLOCKS)) as u8;
        match kind {
            Kind::Leaves if r.one_in(2) => Act::Leave,
            Kind::Names => {
                let (name, to) = (r.below(u32::from(NAMES)) as u8, r.below(u32::from(NAMES)) as u8);
                // One in eight asks for what must be refused.
                match (self.named[usize::from(client)][usize::from(name)] != r.one_in(8), r.one_in(2)) {
                    (false, _) => Act::Make { name },
                    (true, true) => Act::Rename { name, to },
                    (true, false) => Act::Unlink { name },
                }
            }
            Kind::Sizes if has.known => Act::Resize { file },
            Kind::Looks if has.known => Act::Look { file },
            Kind::Reuses if has.known && r.one_in(2) => Act::Reuse { file },
            Kind::Removes if r.one_in(3) => Act::Remove { file },
            Kind::Alone if !has.open => Act::OpenAlone { file },
            _ if !has.open => match has.known && self.on(Kind::ByHandle) && !r.one_in(4) {
                true => Act::OpenHandle { file },
                false => Act::Open { file },
            },
            Kind::Together => Act::Together { file, block, pair: r.pick(&[Pair::WriteClose, Pair::WriteClose, Pair::ReadClose, Pair::WriteWrite, Pair::WriteRead, Pair::WriteResize]) },
            Kind::Locks if !has.locked => Act::Lock { file, range: r.below(3) as u8, exclusive: !r.one_in(3) },
            Kind::Locks if r.one_in(2) => Act::Test { file },
            Kind::Locks => Act::Unlock { file },
            Kind::Closes | Kind::ByHandle | Kind::Alone => Act::Close { file },
            _ if has.dirty && r.one_in(3) => Act::Commit { file },
            _ if r.one_in(3) => Act::Read { file, block },
            _ => Act::Write { file, block },
        }
    }

    fn step(&mut self, at_ms: u32, client: u8, act: Act) {
        let c = usize::from(client);
        let has = &mut self.has[c];
        match act {
            Act::Open { file } | Act::OpenAlone { file } | Act::OpenHandle { file } => (has[usize::from(file)].open, has[usize::from(file)].known) = (true, true),
            Act::Write { file, .. } => has[usize::from(file)].dirty = true,
            Act::Commit { file } => has[usize::from(file)].dirty = false,
            Act::Lock { file, .. } => has[usize::from(file)].locked = true,
            Act::Unlock { file } => has[usize::from(file)].locked = false,
            Act::Close { file } | Act::Together { file, pair: Pair::WriteClose | Pair::ReadClose, .. } => has[usize::from(file)] = Has { known: true, ..Has::default() },
            Act::Leave => has.iter_mut().for_each(|h| *h = Has { known: h.known, ..Has::default() }),
            Act::Make { name } => self.named[c][usize::from(name)] = true,
            Act::Unlink { name } => self.named[c][usize::from(name)] = false,
            Act::Rename { name, to } if name != to && self.named[c][usize::from(name)] => {
                (self.named[c][usize::from(name)], self.named[c][usize::from(to)]) = (false, true);
            }
            Act::Rename { .. } | Act::Read { .. } | Act::Test { .. } | Act::Resize { .. } | Act::Look { .. } | Act::Remove { .. } | Act::Together { .. } | Act::Reuse { .. } => {}
        }
        self.steps.push(Step { at_ms, what: What::Act { client, act } });
    }

    fn fault(&mut self, at_ms: u32, what: What) {
        self.steps.push(Step { at_ms, what });
    }
}

/// How long a fault lasts: hardly at all, for part of a lease, about one, or long after everything ran out.
fn lasting(r: &mut Rng, lease_ms: u32) -> u32 {
    match r.below(4) {
        0 => r.below(50),
        1 => r.below(lease_ms / 2),
        2 => lease_ms * 3 / 4 + r.below(lease_ms / 2),
        _ => lease_ms * 2 + r.below(lease_ms),
    }
}

pub fn plan(seed: u64) -> Plan {
    let mut r = Rng::of(seed, PROFILE);
    let lease_s = r.pick(&[3, 6, 10]);
    let lease_ms = lease_s * 1_000;
    let clients = 2 + r.below(u32::from(CLIENTS) - 1) as u8;
    let files = r.pick(&[1, 1, 2, FILES]);
    let mut kinds: Vec<(Kind, u32)> = KINDS.into_iter().filter(|_| r.below(5) < 2).map(|k| (k, 0)).collect();
    if !kinds.iter().any(|k| matches!(k.0, Kind::Data | Kind::Locks)) {
        kinds.push((r.pick(&[Kind::Data, Kind::Locks]), 0));
    }
    kinds.iter_mut().for_each(|k| k.1 = 1 + r.below(4));
    let faults: Vec<Fault> = match r.below(4) {
        0 => Vec::new(),
        1 | 2 => vec![r.pick(&TROUBLES)],
        _ => TROUBLES.into_iter().filter(|_| r.one_in(2)).collect(),
    };
    let mut story = Story { has: Default::default(), named: Default::default(), kinds, steps: Vec::new() };

    let mut s = Rng::of(seed, SHUT);
    let (mut m, mut a, mut f, mut c) = (Rng::of(seed, MOMENTS), Rng::of(seed, ACTS), Rng::of(seed, FAULTS), Rng::of(seed, COPIES));
    // Everyone has the files open before anything happens to them.
    for client in 0..clients {
        for file in 0..files {
            story.step(20 + m.below(300), client, Act::Open { file });
        }
    }
    let moments = 2 + m.below(4);
    // The copy is taken at one moment, and the volume goes back to it at a later one.
    let copied = if faults.contains(&Fault::Copy) { c.below(moments - 1) } else { moments };
    let back = copied + 1 + c.below((moments - 1).saturating_sub(copied).max(1));
    let mut now = 1_000;
    for moment in 0..moments {
        let hot = m.below(u32::from(files)) as u8;
        let width = m.pick(&[1, 5, 50, 500]);
        // Half the moments come again and again, a little apart: a race of a few steps is lost far more often than it is won.
        let rounds = if m.one_in(2) { 1 } else { 3 + m.below(8) };
        let apart = width + m.pick(&[10, 50, 200]);
        let cast = 2 + m.below(u32::from(clients));
        // In half of those each does the same again: opens and closes, or sets the size, so that it is one race run many times.
        let same: Vec<Kind> = if m.one_in(2) { (0..cast).map(|_| story.kind(&mut a)).collect() } else { Vec::new() };
        for round in 0..rounds {
            let at = now + round * apart;
            let mut whens: Vec<u32> = (0..cast).map(|_| at + m.below(width)).collect();
            whens.sort_unstable();
            for (n, &when) in whens.iter().enumerate() {
                // Each in turn, so that no moment is one client's alone.
                let client = (n as u32 + moment) as u8 % clients;
                let file = if a.one_in(5) { a.below(u32::from(files)) as u8 } else { hot };
                let kind = same.get(n).copied().unwrap_or_else(|| story.kind(&mut a));
                let act = story.act(&mut a, kind, client, file);
                story.step(when, client, act);
            }
        }
        // Inside one of the rounds, just after one of its acts.
        let inside = now + f.below(rounds) * apart + f.below(width) + f.pick(&[0, 1, 5, 50]);
        let mut longest = 0;
        // The others close the file and one opens it for itself alone. The others then ask for its size: at once, and after what comes next.
        let shut = (story.on(Kind::Alone) && s.one_in(2)).then(|| s.below(u32::from(clients)) as u8);
        if let Some(alone) = shut {
            for client in 0..clients {
                story.step(now, client, Act::Close { file: hot });
            }
            story.step(now + 20, alone, Act::OpenAlone { file: hot });
        }
        let mut lapsed = false;
        for &fault in &faults {
            if fault == Fault::Copy {
                if moment == copied || moment == back {
                    let down_ms = 400 + c.below(lease_ms);
                    story.fault(inside, What::Kill { down_ms });
                    story.fault(inside + 200, if moment == copied { What::Copy } else { What::Restore });
                    longest = longest.max(down_ms);
                }
                continue;
            }
            if faults.len() > 1 && f.one_in(2) {
                continue;
            }
            let ms = lasting(&mut f, lease_ms);
            longest = longest.max(ms);
            // A lock's holder rather than another, half the time.
            let holds = |c: &u8| story.has[usize::from(*c)][usize::from(hot)].locked;
            let holder = (0..clients).find(holds).filter(|_| f.one_in(2));
            let client = holder.unwrap_or_else(|| f.below(u32::from(clients)) as u8);
            let link = |state| What::Link { client, state, ms };
            story.fault(inside, match fault {
                Fault::Kill | Fault::Copy => What::Kill { down_ms: ms },
                Fault::Stop => What::Stop { down_ms: ms, unreadable: None },
                Fault::Unreadable => What::Stop { down_ms: ms, unreadable: Some(hot) },
                Fault::Cut => link(LinkState::Cut),
                Fault::Silent => link(LinkState::Silent),
                Fault::LoseReplies => link(LinkState::LoseReplies),
            });
            // One cut off so long has probably lost all it had.
            if matches!(fault, Fault::Cut | Fault::Silent | Fault::LoseReplies) && ms > lease_ms {
                lapsed = true;
                // Another takes what it held once its lease is over, does its work and may give it back; the first comes back to its own.
                if story.on(Kind::Locks) && f.one_in(2) {
                    let other = (client + 1 + f.below(u32::from(clients) - 1) as u8) % clients;
                    let taken = inside + lease_ms + f.below(ms - lease_ms + 1_000);
                    let block = f.below(u32::from(BLOCKS)) as u8;
                    for (n, act) in [
                        Act::Open { file: hot },
                        Act::Lock { file: hot, range: f.pick(&[0, 2]), exclusive: true },
                        Act::Write { file: hot, block },
                        Act::Unlock { file: hot },
                    ].into_iter().take(2 + f.below(3) as usize).enumerate() {
                        story.step(taken + n as u32 * 20, other, act);
                    }
                    let first = inside + f.pick(&[1, 100, ms, ms + 500]);
                    let act = f.pick(&[Act::Write { file: hot, block }, Act::Read { file: hot, block }, Act::Test { file: hot }]);
                    story.fault(first, What::Act { client, act });
                }
                story.has[usize::from(client)].iter_mut().for_each(|h| *h = Has { known: h.known, ..Has::default() });
            }
        }
        if let Some(alone) = shut {
            let other = (alone + 1 + s.below(u32::from(clients) - 1) as u8) % clients;
            for when in [now + 40, inside + 1, inside + longest, inside + longest + s.below(300)] {
                story.step(when, other, Act::Resize { file: hot });
            }
        }
        // The next comes while this one's fault lasts, just after it, in the grace that follows it, or when all of that is over.
        let ended = now + rounds * apart;
        now = match m.below(5) {
            // Beside a client that is cut off, and whose lease is over.
            _ if lapsed && m.one_in(2) => inside + lease_ms + m.pick(&[1, 200, lease_ms / 2]),
            0 => ended + m.below(200),
            1 => inside + longest / 2,
            2 => inside + longest + m.below(300),
            3 => inside + longest + lease_ms / 2,
            _ => inside + longest + lease_ms * 3 / 2,
        }
        .max(ended);
    }
    // In half the stories one client is at work all the time, so that a fault always meets a call.
    let mut b = Rng::of(seed, BUSY);
    if b.one_in(2) {
        let client = b.below(u32::from(clients)) as u8;
        let file = b.below(u32::from(files)) as u8;
        let every = (now / 40).max(b.pick(&[50, 200, 800]));
        for n in 1..=now / every {
            let block = b.below(u32::from(BLOCKS)) as u8;
            let act = match b.below(6) {
                0 => Act::Open { file },
                1 => Act::Commit { file },
                2 => Act::Read { file, block },
                _ => Act::Write { file, block },
            };
            story.fault(1_000 + n * every, What::Act { client, act });
        }
    }
    let mut steps = story.steps;
    steps.sort_by_key(|s| s.at_ms);
    Plan { seed, lease_s, steps }
}

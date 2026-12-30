//! A story from a seed.

use crate::plan::{Act, BLOCKS, CLIENTS, FILES, LinkState, NAMES, Plan, Step, What};

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u8 {
        (self.next() % n) as u8
    }

    fn up_to(&mut self, n: u64) -> u32 {
        (self.next() % n) as u32
    }
}

pub fn plan(seed: u64) -> Plan {
    let mut r = Rng(seed ^ 0x6e66_735f_6473_7400);
    let lease_s = [3, 6, 10][usize::from(r.below(3))];
    let span = u64::from(lease_s) * 4_000;
    // Few files in some stories, so that the clients meet.
    let files = 1 + u64::from(r.below(u64::from(FILES)));
    let mut steps = Vec::new();
    let acts = 30 + r.up_to(50);
    for _ in 0..acts {
        let client = r.below(u64::from(CLIENTS));
        let file = r.below(files);
        let act = match r.below(21) {
            0..=2 => Act::Open { file },
            3..=5 => Act::Write { file, block: r.below(u64::from(BLOCKS)) },
            6 => Act::Commit { file },
            7..=9 => Act::Read { file, block: r.below(u64::from(BLOCKS)) },
            10..=11 => Act::Lock { file, range: r.below(3), exclusive: r.below(3) != 0 },
            12 => Act::Unlock { file },
            13..=14 => Act::Test { file },
            15 => Act::Close { file },
            16 => Act::Make { name: r.below(u64::from(NAMES)) },
            17 => Act::Rename { name: r.below(u64::from(NAMES)), to: r.below(u64::from(NAMES)) },
            18 => Act::Unlink { name: r.below(u64::from(NAMES)) },
            19 => Act::Resize { file },
            _ => [Act::OpenHandle { file }, Act::Leave][usize::from(r.below(3) == 0)],
        };
        let at_ms = r.up_to(span);
        steps.push(Step { at_ms, what: What::Act { client, act } });
        // Now and then another client does something to the same file at that moment.
        if r.below(5) == 0 {
            let act = [Act::OpenHandle { file }, Act::Open { file }, Act::Resize { file }, Act::Lock { file, range: 0, exclusive: true }][usize::from(r.below(4))];
            steps.push(Step { at_ms, what: What::Act { client: (client + 1) % CLIENTS, act } });
        }
    }
    let faults = r.below(5);
    for _ in 0..faults {
        let at_ms = r.up_to(span);
        let long = u64::from(lease_s) * 2_500;
        let what = match r.below(5) {
            0 => What::Kill { down_ms: if r.below(2) == 0 { r.up_to(50) } else { r.up_to(long) } },
            4 => What::Stop { down_ms: if r.below(2) == 0 { r.up_to(50) } else { r.up_to(long) }, unreadable: (r.below(2) == 0).then(|| r.below(files)) },
            n => What::Link {
                client: r.below(u64::from(CLIENTS)),
                state: [LinkState::Cut, LinkState::Silent, LinkState::LoseReplies][usize::from(n - 1)],
                ms: if r.below(2) == 0 { r.up_to(100) } else { r.up_to(long) },
            },
        };
        steps.push(Step { at_ms, what });
    }
    steps.sort_by_key(|s| s.at_ms);
    Plan { seed, lease_s, steps }
}

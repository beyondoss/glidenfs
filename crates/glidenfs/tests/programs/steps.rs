//! The programs: file calls by two processes, with what happens to the client
//! and the server between them.
use hegel::{TestCase, generators as gs};

/// The names a program uses, few so that calls collide. `d` is a folder or a
/// file as the program makes it.
pub(crate) const NAMES: [&str; 4] = ["a", "b", "d", "d/a"];
/// Descriptors each process may hold.
const SLOTS: u8 = 2;
/// Offsets and lengths cross pages and stay small.
const OFFSET: u16 = 10_000;
const LENGTH: u16 = 6_000;

/// One step: a call by one of the two processes, or an event between calls.
#[derive(Clone, Debug)]
pub(crate) enum Step {
    /// The words the process is told (`actor.py`).
    Call { who: usize, words: String },
    /// `kill -9` of the client of a mount; its service manager starts another.
    KillClient { mount: usize },
    /// A new server takes over.
    HandOver,
    /// No call for three leases.
    Idle,
}

fn name(tc: &TestCase) -> &'static str {
    let at = tc.draw(gs::integers::<usize>().max_value(NAMES.len() - 1));
    NAMES.get(at).copied().unwrap_or("a")
}

fn below(tc: &TestCase, most: u16) -> u16 {
    tc.draw(gs::integers::<u16>().max_value(most))
}

fn words(tc: &TestCase) -> String {
    let slot = tc.draw(gs::integers::<u8>().max_value(SLOTS - 1));
    let fill = below(tc, 250);
    let offset = below(tc, OFFSET);
    let length = below(tc, LENGTH) + 1;
    let kind = |tc: &TestCase| {
        let at = tc.draw(gs::integers::<usize>().max_value(2));
        ["ex", "sh", "un"].get(at).copied().unwrap_or("ex")
    };
    match tc.draw(gs::integers::<u8>().max_value(39)) {
        0..=2 => format!("cat {}", name(tc)),
        3..=4 => format!("stat {}", name(tc)),
        5..=7 => {
            let access = ["rw", "ro", "wo"];
            let at = tc.draw(gs::integers::<usize>().max_value(access.len() - 1));
            let mut flags = access.get(at).copied().unwrap_or("rw").to_owned();
            for more in ["append", "creat", "excl", "trunc"] {
                if tc.draw(gs::weighted_booleans(0.2)) {
                    flags = format!("{flags},{more}");
                }
            }
            format!("open {slot} {} {flags}", name(tc))
        }
        8 => format!("close {slot}"),
        9..=10 => format!("read {slot} {offset} {length}"),
        11..=13 => format!("write {slot} {offset} {length} {fill}"),
        14 => format!("append {} {length} {fill}", name(tc)),
        15 => format!("fstat {slot}"),
        16 => format!("truncate {} {offset}", name(tc)),
        17 => format!("ftruncate {slot} {offset}"),
        18 => format!("rename {} {}", name(tc), name(tc)),
        19 => format!("link {} {}", name(tc), name(tc)),
        20 => format!("unlink {}", name(tc)),
        21 => format!("mkdir {}", name(tc)),
        22 => format!("rmdir {}", name(tc)),
        23 => {
            let at = ["", "d"];
            let pick = usize::from(tc.draw(gs::booleans()));
            format!("readdir {}", at.get(pick).copied().unwrap_or(""))
                .trim_end()
                .to_owned()
        }
        24 => {
            let mode = ["644", "600", "755", "4755", "0"];
            let at = tc.draw(gs::integers::<usize>().max_value(mode.len() - 1));
            format!(
                "chmod {} {}",
                name(tc),
                mode.get(at).copied().unwrap_or("644")
            )
        }
        25 => format!("fsync {slot}"),
        26 => format!("mapread {} {offset} {length}", name(tc)),
        27..=28 => format!("mapwrite {} {offset} {length} {fill}", name(tc)),
        29..=36 => {
            // Length 0 is to the end of the file. A program of `flock`s takes
            // no heed of the range.
            let start = below(tc, 100);
            let bytes = below(tc, 100);
            format!("lock {slot} {} {start} {bytes}", kind(tc))
        }
        37..=38 => format!("getlk {slot} {} {}", below(tc, 100), below(tc, 100)),
        _ => format!("probe {}", name(tc)),
    }
}

#[hegel::composite]
pub(crate) fn step(tc: &TestCase) -> Step {
    match tc.draw(gs::integers::<u8>().max_value(49)) {
        47 => Step::KillClient {
            mount: tc.draw(gs::integers::<usize>().max_value(1)),
        },
        48 => Step::HandOver,
        49 => Step::Idle,
        _ => Step::Call {
            who: tc.draw(gs::integers::<usize>().max_value(1)),
            words: words(tc),
        },
    }
}

/// A program, and whether its second process works on a mount of its own.
#[derive(Clone, Debug)]
pub(crate) struct Program {
    pub(crate) two_mounts: bool,
    /// Every lock is a `flock`, or every lock is a record lock. The two are one
    /// on an NFS client (flock(2), "NFS details") and two on ext4.
    pub(crate) flocks: bool,
    pub(crate) steps: Vec<Step>,
}

#[hegel::composite]
pub(crate) fn program(tc: &TestCase) -> Program {
    Program {
        two_mounts: tc.draw(gs::booleans()),
        flocks: tc.draw(gs::booleans()),
        steps: tc.draw(gs::vecs(step()).min_size(1).max_size(60)),
    }
}

//! Every strategy the properties draw from, each defined once.
//!
//! The strategies favour the edges of the encodings: lengths on both sides of
//! a padding boundary and of a limit, huge counts, bits in every bitmap word.

pub(crate) mod callbacks;
pub(crate) mod malformed;
pub(crate) mod model;

use super::wire::ReplyLimits;
use hegel::TestCase;
use hegel::generators as gs;

/// A valid UTF-8 COMPOUND tag of at most 1024 bytes (RFC 8881 §16.2.3),
/// sometimes at the top of the range.
#[hegel::composite]
pub(crate) fn tag(tc: &TestCase) -> String {
    if tc.draw(gs::booleans()) {
        let n = tc.draw(gs::integers::<usize>().min_value(1016).max_value(1024));
        "t".repeat(n)
    } else {
        let mut s = tc.draw(gs::text().max_size(120));
        while s.len() > 1024 {
            s.pop();
        }
        s
    }
}

/// Bytes that are not valid UTF-8: a valid prefix, one byte that can never
/// appear in UTF-8 or a lone continuation byte, then anything.
#[hegel::composite]
pub(crate) fn bad_utf8(tc: &TestCase) -> Vec<u8> {
    let mut bytes = tc.draw(gs::text().max_size(8)).into_bytes();
    let bad = tc.draw(gs::sampled_from(vec![
        0x80_u8, 0xbf, 0xc0, 0xc1, 0xf5, 0xff,
    ]));
    bytes.push(bad);
    bytes.extend(tc.draw(gs::binary().max_size(8)));
    bytes
}

/// A `bitmap4` of up to `words` words (RFC 8881 §3.2): any bits, in any
/// word, with trailing zero words allowed.
#[hegel::composite]
pub(crate) fn bitmap(tc: &TestCase, words: usize) -> Vec<u32> {
    let n = tc.draw(gs::integers::<usize>().max_value(words));
    (0..n)
        .map(|_| {
            if tc.draw(gs::weighted_booleans(0.3)) {
                0
            } else if tc.draw(gs::booleans()) {
                1 << tc.draw(gs::integers::<u32>().max_value(31))
            } else {
                tc.draw(gs::integers::<u32>())
            }
        })
        .collect()
}

/// The set-only attributes of RFC 8881 §5.7: time_access_set 48,
/// time_modify_set 54, layout_hint 63, retention_set 70, retentevt_set 72 and
/// mode_set_masked 74. §5.5 makes asking for one a direction error.
pub(crate) const SET_ONLY: [usize; 6] = [48, 54, 63, 70, 72, 74];

/// A `bitmap` for GETATTR with every set-only attribute cleared.
#[hegel::composite]
pub(crate) fn gettable_bitmap(tc: &TestCase, words: usize) -> Vec<u32> {
    let mut bits = tc.draw(bitmap(words));
    for attr in SET_ONLY {
        if let Some(w) = bits.get_mut(attr / 32) {
            *w &= !(1 << (attr % 32));
        }
    }
    bits
}

/// One component name (RFC 8881 §14.4, §14.5): valid UTF-8, 1 to 255 bytes,
/// no `/`, no NUL, not `.` or `..`.
#[hegel::composite]
pub(crate) fn name(tc: &TestCase) -> Vec<u8> {
    let raw = tc.draw(gs::text().min_size(1).max_size(24));
    let mut name: String = raw
        .chars()
        .map(|c| if matches!(c, '/' | '\0') { '_' } else { c })
        .collect();
    if tc.draw(gs::weighted_booleans(0.1)) {
        name = "n".repeat(tc.draw(gs::integers::<usize>().min_value(250).max_value(255)));
    }
    while name.len() > 255 {
        name.pop();
    }
    if matches!(name.as_str(), "" | "." | "..") {
        name = "x".to_string();
    }
    name.into_bytes()
}

/// An opaque of `min` to `max` bytes, hitting every padding class and the limit.
#[hegel::composite]
pub(crate) fn opaque(tc: &TestCase, min: usize, max: usize) -> Vec<u8> {
    let n = if tc.draw(gs::weighted_booleans(0.2)) {
        max - tc.draw(gs::integers::<usize>().max_value(3.min(max - min)))
    } else {
        min + tc.draw(gs::integers::<usize>().max_value((max - min).min(40)))
    };
    tc.draw(gs::binary().min_size(n).max_size(n))
}

/// Where to cut a record into fragments (RFC 5531 §11).
#[hegel::composite]
pub(crate) fn cuts(tc: &TestCase, len: usize) -> Vec<usize> {
    let mut cuts = tc.draw(gs::vecs(gs::integers::<usize>().max_value(len)).max_size(12));
    cuts.sort_unstable();
    cuts
}

/// A word that is usually small but sometimes a boundary of `u32`.
#[hegel::composite]
pub(crate) fn word(tc: &TestCase) -> u32 {
    match tc.draw(gs::integers::<u8>().max_value(5)) {
        0 => u32::MAX,
        1 => tc.draw(gs::integers::<u32>().min_value(u32::MAX - 8)),
        2 => 1 << tc.draw(gs::integers::<u32>().max_value(31)),
        3 => tc.draw(gs::integers::<u32>()),
        _ => tc.draw(gs::integers::<u32>().max_value(12)),
    }
}

/// The bytes after an RPC call header: arbitrary, but built from words so
/// that counts and lengths land on real boundaries.
#[hegel::composite]
pub(crate) fn garbage(tc: &TestCase) -> Vec<u8> {
    let mut bytes = Vec::new();
    for _ in 0..tc.draw(gs::integers::<usize>().max_value(24)) {
        if tc.draw(gs::weighted_booleans(0.15)) {
            bytes.extend(tc.draw(gs::binary().max_size(7)));
        } else {
            bytes.extend(tc.draw(word()).to_be_bytes());
        }
    }
    bytes
}

/// One XDR item (RFC 4506 §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Item {
    Word(u32),
    Quad(u64),
    Boolean(bool),
    Opaque(Vec<u8>),
    Bitmap(Vec<u32>),
}

/// A sequence of XDR items, with opaques on both sides of every padding
/// boundary.
#[hegel::composite]
pub(crate) fn items(tc: &TestCase) -> Vec<Item> {
    let one = |tc: &TestCase| match tc.draw(gs::integers::<u8>().max_value(4)) {
        0 => Item::Word(tc.draw(word())),
        1 => Item::Quad(tc.draw(gs::integers::<u64>())),
        2 => Item::Boolean(tc.draw(gs::booleans())),
        3 => Item::Opaque(tc.draw(gs::binary().max_size(70))),
        _ => Item::Bitmap(tc.draw(bitmap(16))),
    };
    let n = tc.draw(gs::integers::<usize>().max_value(8));
    (0..n).map(|_| one(tc)).collect()
}

/// The minor version a COMPOUND asks for: mostly the one served.
#[hegel::composite]
pub(crate) fn minor_version(tc: &TestCase) -> u32 {
    tc.draw(gs::sampled_from(vec![1_u32, 1, 1, 0, 2, 3, u32::MAX]))
}

/// A value that is usually `base` and otherwise close to it or arbitrary.
#[hegel::composite]
pub(crate) fn near(tc: &TestCase, base: u32) -> u32 {
    match tc.draw(gs::integers::<u8>().max_value(4)) {
        0 => base.wrapping_add(tc.draw(gs::integers::<u32>().max_value(3))),
        1 => base.wrapping_sub(tc.draw(gs::integers::<u32>().max_value(3))),
        2 => tc.draw(gs::integers::<u32>()),
        _ => base,
    }
}

/// The lock-owners the reference model tracks.
pub(crate) const OWNERS: usize = 3;
/// The model covers bytes `0..CELLS` one by one, and cell `CELLS` stands for
/// every byte from `CELLS` on. A range reaches the last cell only by running
/// to the end of the file, so no range covers part of a cell.
pub(crate) const CELLS: usize = 6;
/// The length that means "to the end of the file" (RFC 8881 §18.10.3).
pub(crate) const EOF: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Read,
    Write,
}

/// A byte range as the wire carries it: an offset and a length.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Span {
    pub(crate) lo: u64,
    pub(crate) len: u64,
}

/// One step of a lock history.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Step {
    /// LOCK; `blocking` picks READW_LT or WRITEW_LT, which a server that
    /// does not queue answers like READ_LT or WRITE_LT.
    Lock {
        owner: usize,
        kind: Kind,
        blocking: bool,
        span: Span,
    },
    Unlock {
        owner: usize,
        span: Span,
    },
    Test {
        owner: usize,
        kind: Kind,
        span: Span,
    },
}

/// A range of whole cells, or from a cell to the end of the file.
#[hegel::composite]
pub(crate) fn span(tc: &TestCase) -> Span {
    if tc.draw(gs::weighted_booleans(0.25)) {
        let lo = tc.draw(gs::integers::<u64>().max_value(CELLS as u64));
        Span { lo, len: EOF }
    } else {
        let lo = tc.draw(gs::integers::<u64>().max_value(CELLS as u64 - 1));
        let len = tc.draw(
            gs::integers::<u64>()
                .min_value(1)
                .max_value(CELLS as u64 - lo),
        );
        Span { lo, len }
    }
}

#[hegel::composite]
pub(crate) fn kind(tc: &TestCase) -> Kind {
    if tc.draw(gs::booleans()) {
        Kind::Read
    } else {
        Kind::Write
    }
}

#[hegel::composite]
pub(crate) fn step(tc: &TestCase) -> Step {
    let owner = tc.draw(gs::integers::<usize>().max_value(OWNERS - 1));
    let span = tc.draw(self::span());
    match tc.draw(gs::integers::<u8>().max_value(9)) {
        0..=4 => Step::Lock {
            owner,
            kind: tc.draw(self::kind()),
            blocking: tc.draw(gs::booleans()),
            span,
        },
        5..=7 => Step::Unlock { owner, span },
        _ => Step::Test {
            owner,
            kind: tc.draw(self::kind()),
            span,
        },
    }
}

/// A history of lock steps over [`OWNERS`] owners.
#[hegel::composite]
pub(crate) fn lock_history(tc: &TestCase) -> Vec<Step> {
    tc.draw(gs::vecs(step()).max_size(14))
}

/// A `u64` that is often at an edge of its range.
#[hegel::composite]
pub(crate) fn edge_u64(tc: &TestCase) -> u64 {
    match tc.draw(gs::integers::<u8>().max_value(4)) {
        0 => tc.draw(gs::integers::<u64>().max_value(3)),
        1 => u64::MAX - tc.draw(gs::integers::<u64>().max_value(3)),
        2 => (1 << 32) + tc.draw(gs::integers::<u64>().max_value(3)) - 1,
        _ => tc.draw(gs::integers::<u64>()),
    }
}

/// A directory operation that changes the namespace, by name index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mutation {
    Mkdir(u8),
    Rmdir(u8),
}

/// One step of a session history on a slot table (RFC 8881 §2.10.6.1).
#[derive(Clone, Copy, Debug)]
pub(crate) enum Event {
    /// The next sequence id on a slot, with a new operation.
    New {
        slot: usize,
        conn: usize,
        cache: bool,
        op: Mutation,
    },
    /// The same slot, sequence id and request again.
    Retry { slot: usize, conn: usize },
    /// The same slot and sequence id with a different request.
    FalseRetry {
        slot: usize,
        conn: usize,
        op: Mutation,
    },
    /// A sequence id that is neither the next nor a retry: `skew` away from
    /// the slot's last one.
    Skew {
        slot: usize,
        conn: usize,
        skew: u32,
        op: Mutation,
    },
    /// A slot the session does not have, `extra` past the last.
    BadSlot { extra: u32, op: Mutation },
}

#[hegel::composite]
pub(crate) fn mutation(tc: &TestCase) -> Mutation {
    let name = tc.draw(gs::integers::<u8>().max_value(2));
    if tc.draw(gs::booleans()) {
        Mutation::Mkdir(name)
    } else {
        Mutation::Rmdir(name)
    }
}

#[hegel::composite]
pub(crate) fn event(tc: &TestCase) -> Event {
    let slot = tc.draw(gs::integers::<usize>().max_value(3));
    let conn = tc.draw(gs::integers::<usize>().max_value(1));
    let op = tc.draw(self::mutation());
    match tc.draw(gs::integers::<u8>().max_value(11)) {
        0..=4 => Event::New {
            slot,
            conn,
            cache: tc.draw(gs::weighted_booleans(0.7)),
            op,
        },
        5..=7 => Event::Retry { slot, conn },
        8 => Event::FalseRetry { slot, conn, op },
        9 | 10 => Event::Skew {
            slot,
            conn,
            skew: tc.draw(gs::sampled_from(vec![
                0_u32,
                1,
                2,
                3,
                7,
                u32::MAX,
                u32::MAX - 1,
                u32::MAX - 5,
            ])),
            op,
        },
        _ => Event::BadSlot {
            extra: tc.draw(gs::integers::<u32>().max_value(3)),
            op,
        },
    }
}

/// A history of slot events on one session.
#[hegel::composite]
pub(crate) fn session_history(tc: &TestCase) -> Vec<Event> {
    tc.draw(gs::vecs(event()).max_size(16))
}

/// Which stateid a request carries, relative to the open's current one
/// (RFC 8881 §8.2.2).
#[derive(Clone, Copy, Debug)]
pub(crate) enum Pick {
    /// The current seqid.
    Current,
    /// Seqid zero: "the most up-to-date seqid" for this `other`.
    Zero,
    /// A seqid `d` below the current one.
    Old(u32),
    /// A seqid `d` above the current one.
    Future(u32),
    /// An `other` the server never issued, with any seqid.
    Unknown([u8; 12], u32),
    /// The last stateid of an open that was closed earlier, picked by index
    /// among the owner's closed opens. It is never current again.
    Retired(usize),
}

/// One step of an open/downgrade/close history over two open-owners.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Action {
    /// OPEN the file for `access` (1 read, 2 write, 3 both).
    Open {
        access: u32,
    },
    Close {
        pick: Pick,
    },
    Downgrade {
        access: u32,
        pick: Pick,
    },
    Test {
        pick: Pick,
    },
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Turn {
    pub(crate) owner: usize,
    pub(crate) action: Action,
}

#[hegel::composite]
pub(crate) fn pick(tc: &TestCase) -> Pick {
    match tc.draw(gs::integers::<u8>().max_value(7)) {
        0 | 1 => Pick::Current,
        7 => Pick::Retired(tc.draw(gs::integers::<usize>().max_value(3))),
        2 => Pick::Zero,
        3 => Pick::Old(tc.draw(gs::integers::<u32>().min_value(1).max_value(4))),
        4 => Pick::Future(tc.draw(gs::sampled_from(vec![1_u32, 2, 3, 1 << 30, (1 << 31) - 1]))),
        _ => Pick::Unknown(
            tc.draw(gs::arrays::<_, u8, 12>(gs::integers::<u8>())),
            tc.draw(gs::integers::<u32>().max_value(4)),
        ),
    }
}

#[hegel::composite]
pub(crate) fn turn(tc: &TestCase) -> Turn {
    let owner = tc.draw(gs::integers::<usize>().max_value(1));
    let access = tc.draw(gs::integers::<u32>().min_value(1).max_value(3));
    let pick = tc.draw(self::pick());
    let action = match tc.draw(gs::integers::<u8>().max_value(9)) {
        0..=3 => Action::Open { access },
        4 | 5 => Action::Downgrade { access, pick },
        6 | 7 => Action::Close { pick },
        _ => Action::Test { pick },
    };
    Turn { owner, action }
}

/// A history of opens, downgrades, closes and stateid tests.
#[hegel::composite]
pub(crate) fn open_history(tc: &TestCase) -> Vec<Turn> {
    tc.draw(gs::vecs(turn()).max_size(16))
}

#[derive(Debug)]
pub(crate) struct Extent {
    pub offset: u16,
    pub length: u8,
    pub stability: u32,
    pub through_eof: bool,
}

/// Cross a block boundary, overwrite part of that extent from the other
/// client, then vary the order of further extensions, overwrites and no-ops.
#[hegel::composite]
pub(crate) fn extents(tc: &TestCase) -> Vec<Extent> {
    let left = tc.draw(gs::integers::<u8>().min_value(1).max_value(64));
    let right = tc.draw(gs::integers::<u8>().min_value(2).max_value(64));
    let overlap = tc.draw(gs::integers::<u8>().min_value(1).max_value(right - 1));
    let mut ranges = vec![(4096 - u16::from(left), left + right), (4096, overlap)];
    for _ in 0..tc.draw(gs::integers::<usize>().max_value(4)) {
        let offset = tc.draw(gs::integers::<u16>().min_value(3968).max_value(4352));
        ranges.push((offset, tc.draw(gs::integers::<u8>())));
    }
    ranges.push((8192, 0));
    ranges
        .into_iter()
        .map(|(offset, length)| Extent {
            offset,
            length,
            stability: tc.draw(gs::integers::<u32>().max_value(2)),
            through_eof: tc.draw(gs::booleans()),
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CommitTail {
    Last,
    Getfh,
    Setattr,
}

/// Vary the reply budget, XDR padding on the preceding READ and the
/// minimum error result that must still fit after COMMIT.
#[hegel::composite]
pub(crate) fn commit_budget(tc: &TestCase) -> (ReplyLimits, u32, CommitTail) {
    // Include equal grants and two different limits crossed by one XDR word.
    let cached = 4 * tc.draw(gs::integers::<u32>().min_value(64).max_value(76));
    let response = if tc.draw(gs::booleans()) {
        cached + tc.draw(gs::integers::<u32>().max_value(3))
    } else {
        tc.draw(gs::integers::<u32>().min_value(336).max_value(368))
    };
    let padding = tc.draw(gs::integers::<u32>().max_value(3));
    let tail = tc.draw(gs::sampled_from(vec![
        CommitTail::Last,
        CommitTail::Getfh,
        CommitTail::Setattr,
    ]));
    (ReplyLimits { response, cached }, padding, tail)
}

//! Strategies for malformed input: a real RPC call record (RFC 5531), built
//! from the argument shapes of every NFSv4.1 operation (RFC 8881 §18, §16.2.1),
//! then damaged and framed in a way a client or an attacker could send it.
//!
//! The base records are well formed and carry the ids of a live session, so a
//! damaged copy still reaches deep into the server before it is rejected.

use super::{bitmap, edge_u64, name, opaque, word};
use crate::wire::{Enc, Header, ReplyLimits, StateId, call_record_raw, create_session_op, nfs};
use hegel::TestCase;
use hegel::generators as gs;

/// The ids of a live client: what a base record can name correctly.
#[derive(Clone, Debug)]
pub(crate) struct Live {
    pub(crate) clientid: u64,
    pub(crate) session: [u8; 16],
    pub(crate) dir: Vec<u8>,
    pub(crate) fh: Vec<u8>,
    pub(crate) id: StateId,
    pub(crate) name: Vec<u8>,
    /// The sequence id the next request on slot 0 must carry.
    pub(crate) next: u32,
}

/// The argument shape of every operation of RFC 8881 §16.2.1 (§18), one
/// character per field: `w` word, `q` 64-bit, `W` bool, `s` stateid, `o`
/// opaque, `n` name, `b` bitmap, `a` fattr4, `h` file handle, `c` client id,
/// `i` session id, `v` 8-byte verifier, `l` lock owner, `x` empty array. The
/// operations whose arguments are unions are drawn by [`union_arm`].
const SHAPES: &[(u32, &str)] = &[
    (3, "w"),         // ACCESS
    (4, "ws"),        // CLOSE
    (5, "qw"),        // COMMIT
    (6, "wna"),       // CREATE
    (7, "c"),         // DELEGPURGE
    (8, "s"),         // DELEGRETURN
    (9, "b"),         // GETATTR
    (10, ""),         // GETFH
    (11, "n"),        // LINK
    (12, "wWqqL"),    // LOCK
    (13, "wqql"),     // LOCKT
    (14, "wwsqq"),    // LOCKU
    (15, "n"),        // LOOKUP
    (16, ""),         // LOOKUPP
    (17, "a"),        // NVERIFY
    (18, "wwwlOC"),   // OPEN
    (19, "W"),        // OPENATTR
    (20, "sw"),       // OPEN_CONFIRM
    (21, "swww"),     // OPEN_DOWNGRADE
    (22, "h"),        // PUTFH
    (23, ""),         // PUTPUBFH
    (24, ""),         // PUTROOTFH
    (25, "sqw"),      // READ
    (26, "qvwwb"),    // READDIR
    (27, ""),         // READLINK
    (28, "n"),        // REMOVE
    (29, "nn"),       // RENAME
    (30, "c"),        // RENEW
    (31, ""),         // RESTOREFH
    (32, ""),         // SAVEFH
    (33, "n"),        // SECINFO
    (34, "sa"),       // SETATTR
    (35, "vowooow"),  // SETCLIENTID
    (36, "cv"),       // SETCLIENTID_CONFIRM
    (37, "a"),        // VERIFY
    (38, "sqwo"),     // WRITE
    (39, "l"),        // RELEASE_LOCKOWNER
    (40, "wP"),       // BACKCHANNEL_CTL
    (41, "iwW"),      // BIND_CONN_TO_SESSION
    (42, "vowwx"),    // EXCHANGE_ID
    (43, "S"),        // CREATE_SESSION
    (44, "i"),        // DESTROY_SESSION
    (45, "s"),        // FREE_STATEID
    (46, "Wbqwqwbb"), // GET_DIR_DELEGATION
    (47, "iwwb"),     // GETDEVICEINFO
    (48, "wwqv"),     // GETDEVICELIST
    (49, "qqWsWqwo"), // LAYOUTCOMMIT
    (50, "Wwwqqqsw"), // LAYOUTGET
    (51, "Wwwwqqsw"), // LAYOUTRETURN
    (52, "w"),        // SECINFO_NO_NAME
    (53, "iwwwW"),    // SEQUENCE, in the middle of a COMPOUND
    (54, "oo"),       // SET_SSV
    (55, "A"),        // TEST_STATEID
    (56, "wwwn"),     // WANT_DELEGATION
    (57, "c"),        // DESTROY_CLIENTID
    (58, "W"),        // RECLAIM_COMPLETE
    (10044, ""),      // OP_ILLEGAL
];

/// The operations that may not follow a SEQUENCE in the first position of a
/// COMPOUND, or that are sent without one (RFC 8881 §18.35, §18.36).
const SESSIONLESS: [u32; 4] = [42, 43, 41, 44];

/// One field of a given shape code, usually correct and often an edge.
fn field(tc: &TestCase, code: char, live: &Live, e: &mut Enc) {
    let real = |tc: &TestCase| tc.draw(gs::weighted_booleans(0.7));
    match code {
        'w' => {
            e.word(tc.draw(word()));
        }
        'q' => {
            e.quad(tc.draw(edge_u64()));
        }
        'W' => {
            e.word(tc.draw(gs::integers::<u32>().max_value(2)));
        }
        's' => {
            let id = if real(tc) {
                live.id
            } else {
                StateId {
                    seq: tc.draw(word()),
                    other: tc.draw(gs::arrays(gs::integers::<u8>())),
                }
            };
            e.stateid(id);
        }
        'o' => {
            e.opaque(&tc.draw(opaque(0, 300)));
        }
        'n' => {
            let n = if real(tc) {
                live.name.clone()
            } else {
                tc.draw(name())
            };
            e.opaque(&n);
        }
        'b' => {
            e.bitmap(&tc.draw(bitmap(3)));
        }
        'a' => {
            e.bitmap(&tc.draw(bitmap(3)));
            e.opaque(&tc.draw(opaque(0, 48)));
        }
        'h' => {
            let fh = match tc.draw(gs::integers::<u8>().max_value(3)) {
                0 => live.dir.clone(),
                1 | 2 => live.fh.clone(),
                _ => tc.draw(opaque(0, 130)),
            };
            e.opaque(&fh);
        }
        'c' => {
            e.quad(if real(tc) {
                live.clientid
            } else {
                tc.draw(edge_u64())
            });
        }
        'i' => {
            let id = if real(tc) {
                live.session
            } else {
                tc.draw(gs::arrays(gs::integers::<u8>()))
            };
            e.fixed(&id);
        }
        'v' => {
            e.fixed(&tc.draw(gs::arrays::<_, u8, 8>(gs::integers::<u8>())));
        }
        'l' => {
            field(tc, 'c', live, e);
            field(tc, 'o', live, e);
        }
        'x' => {
            e.word(tc.draw(gs::integers::<u32>().max_value(2)));
        }
        _ => union_arm(tc, code, live, e),
    }
}

/// The arms of the argument unions: the lock owner of LOCK, the open mode and
/// claim of OPEN, the callback security of BACKCHANNEL_CTL, CREATE_SESSION
/// and the stateid list of TEST_STATEID.
fn union_arm(tc: &TestCase, code: char, live: &Live, e: &mut Enc) {
    match code {
        // locker4 (§18.10.1): a new lock-owner or an existing lock state.
        'L' => {
            if tc.draw(gs::booleans()) {
                e.word(1).word(tc.draw(word()));
                field(tc, 's', live, e);
                e.word(tc.draw(word()));
                field(tc, 'l', live, e);
            } else {
                e.word(0);
                field(tc, 's', live, e);
                e.word(tc.draw(word()));
            }
        }
        // openflag4 (§18.16.1) then open_claim4.
        'O' => {
            if tc.draw(gs::booleans()) {
                e.word(1).word(tc.draw(gs::integers::<u32>().max_value(4)));
                if tc.draw(gs::booleans()) {
                    field(tc, 'v', live, e);
                } else {
                    field(tc, 'a', live, e);
                }
            } else {
                e.word(0);
            }
        }
        'C' => {
            let claim = tc.draw(gs::integers::<u32>().max_value(7));
            e.word(claim);
            match claim {
                0 | 3 => field(tc, 'n', live, e),
                1 => {
                    e.word(tc.draw(word()));
                }
                2 => {
                    field(tc, 's', live, e);
                    field(tc, 'n', live, e);
                }
                5 => field(tc, 's', live, e),
                _ => {}
            }
        }
        // callback_sec_parms4 array (§18.33.1).
        'P' => {
            let n = tc.draw(gs::integers::<u32>().max_value(2));
            e.word(n);
            for _ in 0..n {
                e.word(tc.draw(gs::integers::<u32>().max_value(7)));
                e.opaque(&tc.draw(opaque(0, 40)));
            }
        }
        // CREATE_SESSION (§18.36.1), with the fore channel of any size.
        'S' => {
            let limits = ReplyLimits {
                response: tc.draw(word()),
                cached: tc.draw(word()),
            };
            let op = create_session_op(
                if tc.draw(gs::booleans()) {
                    live.clientid
                } else {
                    tc.draw(edge_u64())
                },
                tc.draw(word()),
                tc.draw(word()),
                limits,
            );
            // The operation number is written by the caller.
            e.fixed(op.0.get(4..).unwrap_or_default());
        }
        // A counted list of stateids.
        'A' => {
            let n = tc.draw(gs::integers::<u32>().max_value(3));
            e.word(n);
            for _ in 0..n {
                field(tc, 's', live, e);
            }
        }
        _ => {}
    }
}

/// The RPC procedure and arguments of a base call.
#[derive(Clone, Debug)]
pub(crate) struct Call {
    pub(crate) proc_: u32,
    pub(crate) args: Vec<u8>,
}

/// One operation, as the operation number and its arguments.
#[hegel::composite]
pub(crate) fn operation(tc: &TestCase, live: &Live) -> Enc {
    let (op, shape): (u32, &str) = tc.draw(gs::sampled_from(SHAPES.to_vec()));
    let mut e = Enc::default();
    e.word(op);
    for code in shape.chars() {
        field(tc, code, live, &mut e);
    }
    e
}

/// A base call: NULL, or a COMPOUND of one to three operations. A COMPOUND
/// leads with a correct SEQUENCE unless its first operation is one that is
/// sent without a session, and often a correct PUTFH, so that what follows
/// runs against a real file or directory.
#[hegel::composite]
pub(crate) fn call(tc: &TestCase, live: &Live) -> Call {
    if tc.draw(gs::weighted_booleans(0.05)) {
        return Call {
            proc_: 0,
            args: tc.draw(opaque(0, 12)),
        };
    }
    let mut ops = Vec::new();
    for _ in 0..tc.draw(gs::integers::<usize>().min_value(1).max_value(3)) {
        ops.push(tc.draw(operation(live)));
    }
    let lead = ops
        .first()
        .and_then(|op| op.0.get(..4))
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_be_bytes);
    let mut all = Enc::default();
    let mut count = 0_u32;
    if !lead.is_some_and(|op| SESSIONLESS.contains(&op)) {
        all.word(nfs::SEQUENCE)
            .fixed(&live.session)
            .words(&[live.next, 0, 0, 1]);
        count += 1;
        if tc.draw(gs::booleans()) {
            let fh = if tc.draw(gs::booleans()) {
                &live.fh
            } else {
                &live.dir
            };
            all.word(nfs::PUTFH).opaque(fh);
            count += 1;
        }
    }
    for op in &ops {
        all.append(op);
        count += 1;
    }
    let mut args = Enc::default();
    args.opaque(b"")
        .word(tc.draw(gs::sampled_from(vec![1, 1, 1, 1, 0, 2])))
        .word(if tc.draw(gs::weighted_booleans(0.1)) {
            tc.draw(word())
        } else {
            count
        })
        .append(&all);
    Call {
        proc_: 1,
        args: args.0,
    }
}

/// The credential and verifier of a call (RFC 5531 §8.1, RFC 2203 §5.3.1).
#[derive(Clone, Debug)]
pub(crate) struct Auth {
    pub(crate) cred: (u32, Vec<u8>),
    pub(crate) verf: (u32, Vec<u8>),
}

/// AUTH_SYS (RFC 5531 Appendix A), AUTH_NONE, an RPCSEC_GSS header, or a
/// flavor nobody defined: with a body of any length, up to past the 400
/// bytes RFC 5531 §8.2 allows.
#[hegel::composite]
pub(crate) fn auth(tc: &TestCase) -> Auth {
    let cred = match tc.draw(gs::integers::<u8>().max_value(9)) {
        0..=4 => {
            let mut b = Enc::default();
            b.word(tc.draw(word()))
                .opaque(&tc.draw(opaque(0, 255)))
                .words(&[tc.draw(word()), tc.draw(word())]);
            let groups = tc.draw(gs::integers::<u32>().max_value(20));
            b.word(groups);
            for _ in 0..groups.min(20) {
                b.word(tc.draw(word()));
            }
            (1, b.0)
        }
        5 => (0, tc.draw(opaque(0, 16))),
        6 | 7 => {
            // rpc_gss_cred_t: version, procedure, sequence, service, handle.
            let mut b = Enc::default();
            b.words(&[
                tc.draw(gs::integers::<u32>().max_value(2)),
                tc.draw(gs::integers::<u32>().max_value(4)),
                tc.draw(word()),
                tc.draw(gs::integers::<u32>().max_value(4)),
            ])
            .opaque(&tc.draw(opaque(0, 64)));
            (6, b.0)
        }
        8 => (tc.draw(word()), tc.draw(opaque(0, 40))),
        _ => (1, tc.draw(opaque(380, 440))),
    };
    let verf = if tc.draw(gs::weighted_booleans(0.8)) {
        (0, Vec::new())
    } else {
        (tc.draw(word()), tc.draw(opaque(0, 410)))
    };
    Auth { cred, verf }
}

/// One way to damage a record. Positions are clamped to the record when they
/// are applied, so a case shrinks without ever becoming invalid.
#[derive(Clone, Debug)]
pub(crate) enum Damage {
    /// Flip bits of one byte.
    Flip { at: usize, mask: u8 },
    /// Cut the record short.
    Truncate { to: usize },
    /// Overwrite four bytes, at any alignment, with an edge value: a length
    /// that is huge, a count that is off by one, a flavor, an enum.
    Word { at: usize, value: u32 },
    /// Insert bytes.
    Insert { at: usize, bytes: Vec<u8> },
    /// Delete bytes.
    Delete { at: usize, len: usize },
    /// Repeat a stretch, so a count or a length is wrong for what follows.
    Repeat { at: usize, len: usize, times: usize },
}

#[hegel::composite]
pub(crate) fn damage(tc: &TestCase) -> Damage {
    let at = tc.draw(gs::integers::<usize>().max_value(4096));
    match tc.draw(gs::integers::<u8>().max_value(5)) {
        0 => Damage::Flip {
            at,
            mask: tc.draw(gs::integers::<u8>().min_value(1)),
        },
        1 => Damage::Truncate { to: at },
        2 => Damage::Word {
            at,
            value: tc.draw(word()),
        },
        3 => Damage::Insert {
            at,
            bytes: tc.draw(gs::binary().max_size(16)),
        },
        4 => Damage::Delete {
            at,
            len: tc.draw(gs::integers::<usize>().min_value(1).max_value(12)),
        },
        _ => Damage::Repeat {
            at,
            len: tc.draw(gs::integers::<usize>().min_value(1).max_value(24)),
            times: tc.draw(gs::integers::<usize>().min_value(1).max_value(40)),
        },
    }
}

impl Damage {
    /// The damaged copy of `record`. Word positions snap to the record: the
    /// position in the generated range is taken modulo its length.
    pub(crate) fn apply(&self, record: &mut Vec<u8>) {
        let len = record.len();
        let pos = |at: usize| if len == 0 { 0 } else { at % len };
        match self {
            Self::Flip { at, mask } => {
                if let Some(b) = record.get_mut(pos(*at)) {
                    *b ^= mask;
                }
            }
            Self::Truncate { to } => record.truncate(pos(*to)),
            Self::Word { at, value } => {
                let at = pos(*at);
                for (i, b) in value.to_be_bytes().into_iter().enumerate() {
                    if let Some(slot) = record.get_mut(at + i) {
                        *slot = b;
                    }
                }
            }
            Self::Insert { at, bytes } => {
                let at = pos(*at);
                record.splice(at..at, bytes.iter().copied());
            }
            Self::Delete { at, len: n } => {
                let at = pos(*at);
                record.drain(at..(at + n).min(len));
            }
            Self::Repeat { at, len: n, times } => {
                let at = pos(*at);
                let piece: Vec<u8> = record
                    .get(at..(at + n).min(len))
                    .unwrap_or_default()
                    .to_vec();
                let tail = record.split_off(at + piece.len());
                for _ in 0..*times {
                    record.extend_from_slice(&piece);
                }
                record.extend(tail);
            }
        }
    }
}

/// How the damaged record is put on the wire (RFC 5531 §11).
#[derive(Clone, Debug)]
pub(crate) enum Framing {
    /// One last fragment of the right size.
    Whole,
    /// Fragments cut at these offsets.
    Cuts(Vec<usize>),
    /// A last fragment whose mark claims `claim` bytes, however many follow.
    Claim(u32),
    /// A mark that says the fragment is not the last, then nothing more.
    OpenEnded,
}

#[hegel::composite]
pub(crate) fn framing(tc: &TestCase) -> Framing {
    match tc.draw(gs::integers::<u8>().max_value(5)) {
        0..=2 => Framing::Whole,
        3 => Framing::Cuts(tc.draw(gs::vecs(gs::integers::<usize>().max_value(600)).max_size(8))),
        4 => Framing::Claim(tc.draw(word())),
        _ => Framing::OpenEnded,
    }
}

impl Framing {
    /// The bytes sent for `record`.
    pub(crate) fn encode(&self, record: &[u8]) -> Vec<u8> {
        let last = 1_u32 << 31;
        let len = u32::try_from(record.len()).unwrap_or(u32::MAX);
        let mut out = Vec::new();
        match self {
            Self::Whole => {
                out.extend((last | len).to_be_bytes());
                out.extend_from_slice(record);
            }
            Self::Cuts(cuts) => {
                let mut cuts: Vec<usize> = cuts.iter().map(|c| c % (record.len() + 1)).collect();
                cuts.sort_unstable();
                let mut at = 0;
                for cut in cuts.into_iter().chain([record.len()]) {
                    let piece = record.get(at..cut).unwrap_or_default();
                    let n = u32::try_from(piece.len()).unwrap_or(0);
                    out.extend((if cut == record.len() { last | n } else { n }).to_be_bytes());
                    out.extend_from_slice(piece);
                    at = cut;
                }
            }
            Self::Claim(claim) => {
                out.extend((last | claim).to_be_bytes());
                out.extend_from_slice(record);
            }
            Self::OpenEnded => {
                out.extend(len.to_be_bytes());
                out.extend_from_slice(record);
            }
        }
        out
    }

    /// Whether the record arrives exactly as built, so its reply names its xid.
    pub(crate) fn is_exact(&self) -> bool {
        matches!(self, Self::Whole | Self::Cuts(_))
    }
}

/// A full case: the call record, how it is damaged and how it is framed.
#[derive(Clone, Debug)]
pub(crate) struct Case {
    /// Whether any damage was done to the record.
    pub(crate) damaged: bool,
    pub(crate) record: Vec<u8>,
    pub(crate) framing: Framing,
}

/// A call record, damaged by zero to three of [`Damage`], and framed.
#[hegel::composite]
pub(crate) fn case(tc: &TestCase, live: &Live) -> Case {
    let call = tc.draw(call(live));
    let auth = tc.draw(auth());
    let xid = tc.draw(word());
    let rpcvers = if tc.draw(gs::weighted_booleans(0.1)) {
        tc.draw(word())
    } else {
        2
    };
    let header = Header {
        rpcvers,
        ..Header::nfs4(call.proc_)
    };
    let mut record = call_record_raw(
        xid,
        header,
        (auth.cred.0, &auth.cred.1),
        (auth.verf.0, &auth.verf.1),
        &call.args,
    );
    let damages = tc.draw(gs::vecs(damage()).max_size(3));
    let damaged = !damages.is_empty();
    for d in &damages {
        d.apply(&mut record);
    }
    Case {
        damaged,
        record,
        framing: tc.draw(framing()),
    }
}

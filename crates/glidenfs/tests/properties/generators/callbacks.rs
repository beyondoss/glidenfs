//! A client that misbehaves on its callback connection: what it answers to a
//! call of the server (RFC 5531 §9, RFC 8881 §20) and how it frames it.

use super::malformed::{Damage, Framing, damage, framing};
use super::{opaque, word};
use hegel::TestCase;
use hegel::generators as gs;

/// What makes the server call the client back.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Trigger {
    /// BACKCHANNEL_CTL (§18.33): the server probes the path again.
    Ctl,
    /// A new connection bound as the back channel, the old one closed.
    Rebind,
    /// Enough sessions to run the export out of replay space: the server
    /// asks this client's session to give slots back (§20.8, CB_RECALL_SLOT).
    Pressure,
}

/// How the client answers one call.
#[derive(Clone, Debug)]
pub(crate) enum Answer {
    /// The accepted reply the RFC requires.
    Good,
    /// The right reply with another xid.
    WrongXid(u32),
    /// A good reply, damaged.
    Damaged(Vec<Damage>),
    /// MSG_DENIED: RPC_MISMATCH (0) or AUTH_ERROR (1) and its two words.
    Denied { stat: u32, a: u32, b: u32 },
    /// MSG_ACCEPTED with this accept status (1 to 5) and these bytes after it.
    Accepted { stat: u32, tail: Vec<u8> },
    /// A reply that is only a header and then bytes of any kind.
    Garbage(Vec<u8>),
    /// A CALL where a REPLY belongs.
    Call,
    /// No answer at all.
    Silent,
    /// The connection closed.
    Close,
    /// The good reply, then the same reply again.
    Twice,
}

#[hegel::composite]
pub(crate) fn answer(tc: &TestCase) -> Answer {
    match tc.draw(gs::integers::<u8>().max_value(11)) {
        0..=2 => Answer::Good,
        3 => Answer::WrongXid(tc.draw(word())),
        4 | 5 => Answer::Damaged(tc.draw(gs::vecs(damage()).min_size(1).max_size(3))),
        6 => Answer::Denied {
            stat: tc.draw(gs::integers::<u32>().max_value(3)),
            a: tc.draw(word()),
            b: tc.draw(word()),
        },
        7 => Answer::Accepted {
            stat: tc.draw(gs::integers::<u32>().min_value(1).max_value(6)),
            tail: tc.draw(opaque(0, 24)),
        },
        8 => Answer::Garbage(tc.draw(opaque(0, 300))),
        9 => Answer::Call,
        10 => Answer::Silent,
        _ => {
            if tc.draw(gs::booleans()) {
                Answer::Close
            } else {
                Answer::Twice
            }
        }
    }
}

/// One round: a trigger, and the answers to the calls it brings, in order
/// (the last answer is the answer to every call after them).
#[derive(Clone, Debug)]
pub(crate) struct Round {
    pub(crate) trigger: Trigger,
    pub(crate) answers: Vec<(Answer, Framing)>,
}

#[hegel::composite]
pub(crate) fn round(tc: &TestCase) -> Round {
    let trigger = match tc.draw(gs::integers::<u8>().max_value(9)) {
        0..=5 => Trigger::Ctl,
        6 | 7 => Trigger::Rebind,
        _ => Trigger::Pressure,
    };
    let answers = tc.draw(
        gs::vecs(hegel::tuples!(answer(), framing()))
            .min_size(1)
            .max_size(3),
    );
    Round { trigger, answers }
}

#[hegel::composite]
pub(crate) fn rounds(tc: &TestCase) -> Vec<Round> {
    tc.draw(gs::vecs(round()).min_size(1).max_size(6))
}

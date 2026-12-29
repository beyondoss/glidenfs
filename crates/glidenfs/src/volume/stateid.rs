//! Stateids on the wire (RFC 8881 §8.2), and TEST_STATEID and FREE_STATEID.
//! State numbers them; the wire `other` adds this instance's boot nonce, so a
//! restarted instance's values differ from the last one's.
use super::*;
use crate::status::{BAD_STATE, SERVERFAULT};
use shared::no_work;

/// An `other` State never issues: what a stateid of another instance, or of no
/// instance, stands for.
const FOREIGN: u64 = u64::MAX - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StateId {
    pub(super) seq: u32,
    other: [u8; 12],
}

impl StateId {
    pub(crate) fn decode(x: &mut Input<'_>) -> Result<Self> {
        Ok(Self {
            seq: x.word()?,
            other: x.fixed()?,
        })
    }
    pub(super) fn encode(self, out: &mut Output) {
        out.word(self.seq);
        out.0.extend_from_slice(&self.other);
    }
    pub(super) fn to_state(self, boot: [u8; 4]) -> state::StateId {
        let [a, b, c, d, serial @ ..] = self.other;
        let serial = u64::from_be_bytes(serial);
        let other = match self.other {
            other if other == [0; 12] => 0,
            other if other == [0xff; 12] => u64::MAX,
            _ if [a, b, c, d] == boot && serial != 0 && serial != u64::MAX => serial,
            _ => FOREIGN,
        };
        state::StateId {
            seq: self.seq,
            other,
        }
    }
    pub(super) fn from_state(id: state::StateId, boot: [u8; 4]) -> Self {
        let mut other = [0; 12];
        match id.other {
            0 => {}
            u64::MAX => other = [0xff; 12],
            serial => {
                let bytes = boot.into_iter().chain(serial.to_be_bytes());
                for (to, from) in other.iter_mut().zip(bytes) {
                    *to = from;
                }
            }
        }
        Self { seq: id.seq, other }
    }
}

impl Files<'_> {
    /// The stateid an operation names: the special current stateid stands for
    /// the one the COMPOUND last produced (RFC 8881 §16.2.3.1.2), its seqid
    /// ignored unless the operation needs the `exact` one.
    pub(super) fn stateid(&self, id: StateId, exact: bool) -> Result<state::StateId> {
        let id = id.to_state(self.volume.boot);
        if id != state::StateId::CURRENT {
            return Ok(id);
        }
        let current = self.state.ok_or(BAD_STATE)?;
        Ok(if exact {
            current
        } else {
            state::StateId { seq: 0, ..current }
        })
    }

    /// Make `id` the current stateid and put it in the reply.
    pub(super) fn answer(&mut self, id: state::StateId, out: &mut Output) {
        self.state = Some(id);
        StateId::from_state(id, self.volume.boot).encode(out);
    }

    /// `ids` is TEST_STATEID's stateid list, a whole number of stateids.
    pub(super) fn test_stateids(&self, ids: &[u8], out: &mut Output) -> Result<()> {
        let mut x = Input(ids);
        let stateids = (0..ids.len() / 16)
            .map(|_| Ok(StateId::decode(&mut x)?.to_state(self.volume.boot)))
            .collect::<Result<Vec<_>>>()?;
        let Res::Tested(statuses) = self.run(Op::TestStateid { stateids }, no_work)? else {
            return Err(SERVERFAULT);
        };
        // discard: TryFromIntError carries no information; the size is the caller's
        out.word(u32::try_from(statuses.len()).map_err(|_| BAD_XDR)?);
        for status in statuses {
            out.word(crate::core::wire(status).0);
        }
        Ok(())
    }

    /// FREE_STATEID (RFC 8881 §18.38), of a revoked stateid too.
    pub(super) fn free_stateid(&self, id: StateId, budget: Budget) -> Result<()> {
        let stateid = self.stateid(id, false)?;
        budget.check(0)?;
        self.run(Op::FreeStateid { stateid }, no_work).map(|_| ())
    }
}

//! A COMPOUND the reader has admitted but another thread executes.
//!
//! SEQUENCE ran on the connection's reader: the slot is `Running`, so a retry
//! of this request answers DELAY and no second execution can start (RFC 8881
//! §2.10.6.2, `session_replay::decide`). What remains is the operations after
//! SEQUENCE and the reply, and those need nothing of the connection: the
//! operations that do (BIND_CONN_TO_SESSION, EXCHANGE_ID, CREATE_SESSION,
//! DESTROY_SESSION, DESTROY_CLIENTID) never park, they run on the reader.
use super::*;
use crate::session::Detached;
use std::sync::Arc;

/// The operation codes that read or change the connection's own state
/// (RFC 8881 §18.34 to §18.37 and §18.50): BIND_CONN_TO_SESSION through
/// DESTROY_SESSION, and DESTROY_CLIENTID.
pub(super) fn is_connection_op(code: u32) -> bool {
    matches!(code, 41..=44 | 57)
}

pub(crate) struct Parked {
    session: Arc<Session>,
    seq: Sequence,
    /// The slot reservation, Running until [`Parked::run`] takes it or this
    /// value drops and records the abort.
    slot: Option<Detached>,
    /// The lease stays pinned until the complete reply is sent.
    _pin: Option<crate::session::Pin>,
    /// The whole RPC record: the operations are decoded from it again here.
    record: Vec<u8>,
    /// Bytes of `record` from the SEQUENCE identity (what a retry is compared
    /// to) to the end, and from the first operation to the end.
    identity_tail: usize,
    ops_tail: usize,
    /// Where the reply's cached suffix starts, the COMPOUND count and the
    /// two header words the operations decide.
    reply_start: usize,
    count: u32,
    wrongsec: bool,
    pub(super) status_pos: usize,
    pub(super) count_pos: usize,
}

/// What a parked COMPOUND needs from its connection.
pub(super) struct Admitted {
    pub(super) session: Arc<Session>,
    pub(super) seq: Sequence,
    pub(super) slot: Detached,
    pub(super) pin: Option<crate::session::Pin>,
    pub(super) identity_tail: usize,
    pub(super) ops_tail: usize,
    pub(super) reply_start: usize,
    pub(super) count: u32,
    pub(super) wrongsec: bool,
}

fn tail(record: &[u8], tail: usize) -> Result<&[u8]> {
    let start = record.len().checked_sub(tail).ok_or(SERVERFAULT)?;
    record.get(start..).ok_or(SERVERFAULT)
}

impl Parked {
    pub(super) fn new(a: Admitted) -> Self {
        Self {
            session: a.session,
            seq: a.seq,
            slot: Some(a.slot),
            _pin: a.pin,
            record: Vec::new(),
            identity_tail: a.identity_tail,
            ops_tail: a.ops_tail,
            reply_start: a.reply_start,
            count: a.count,
            wrongsec: a.wrongsec,
            status_pos: 0,
            count_pos: 0,
        }
    }

    /// The RPC record this COMPOUND was decoded from.
    pub(crate) fn attach(&mut self, record: Vec<u8>) {
        self.record = record;
    }

    /// The record buffer, for reuse once the reply is sent.
    pub(crate) fn take_record(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.record)
    }

    /// Execute the operations after SEQUENCE, record the reply in the slot
    /// and complete the COMPOUND header in `out`.
    pub(crate) fn run(&mut self, out: &mut Output, export: &crate::server::Export) -> Result<()> {
        #[cfg(test)]
        let _during = seam::before_operations(&self.seq.id, self.seq.slot(), self.seq.serial());
        let identity = tail(&self.record, self.identity_tail)?;
        let ops = tail(&self.record, self.ops_tail)?;
        let detached = self.slot.take().ok_or(SERVERFAULT)?;
        // From here an early return drops the reservation, which records the
        // abort: the sequence ID is spent and a retry is never DELAYed forever.
        let reservation = detached.arm(&self.session, &self.seq, identity)?;
        let (session, count) = (&*self.session, self.count);
        let conn = Connection {
            bindings: None,
            principal: None,
            wrongsec: self.wrongsec,
        };
        let (status, done) = match decode::tier(count) {
            1 => again::<1>(ops, out, session, &reservation, export, conn, count)?,
            4 => again::<4>(ops, out, session, &reservation, export, conn, count)?,
            8 => again::<8>(ops, out, session, &reservation, export, conn, count)?,
            _ => {
                again::<{ MAX_OPS as usize }>(ops, out, session, &reservation, export, conn, count)?
            }
        };
        reservation.finish(status, done, out.0.get(self.reply_start..).ok_or(BAD_XDR)?)?;
        out.patch(self.status_pos, status)?;
        out.patch(self.count_pos, done)
    }
}

impl Drop for Parked {
    fn drop(&mut self) {
        // A COMPOUND that never ran still spent its sequence ID.
        let Some(detached) = self.slot.take() else {
            return;
        };
        let identity = tail(&self.record, self.identity_tail).unwrap_or_default();
        drop(detached.arm(&self.session, &self.seq, identity));
    }
}

// Decode the operations once more (the reader already proved they decode) and
// run them after SEQUENCE.
fn again<const N: usize>(
    ops: &[u8],
    out: &mut Output,
    session: &Session,
    reservation: &crate::session::Reservation<'_>,
    export: &crate::server::Export,
    conn: Connection<'_>,
    count: u32,
) -> Result<(u32, u32)> {
    let mut slots: [Slot<'_>; N] = [const { None }; N];
    let mut decoded = Ops::new(&mut slots);
    decode::request(&mut decoded, &mut Input(ops), count)?;
    execute(&decoded, out, session, count, reservation, export, conn)
}

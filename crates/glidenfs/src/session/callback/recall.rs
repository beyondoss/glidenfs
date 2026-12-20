//! RFC 8881 §§2.10.6.1, 20.8–9. A request to lower the forechannel
//! limit is advisory until we can account for pipelined requests.
use super::*;
use crate::status::DELAY;

// One snapshot for the hot SEQUENCE path. All values are slot IDs,
// bounded by the server's 16-slot ceiling. Writes hold the routes mutex.
#[derive(Clone, Copy)]
pub(in crate::session) struct Window {
    pub(in crate::session) highest: u32,
    pub(in crate::session) target: u32,
    retained: u32,
}

impl Window {
    pub(super) fn initial(last: u32) -> u32 {
        Self {
            highest: last,
            target: last,
            retained: last,
        }
        .packed()
    }
    fn packed(self) -> u32 {
        debug_assert!(
            self.target <= self.highest && self.highest <= self.retained && self.retained < 16
        );
        self.highest | self.target << 8 | self.retained << 16
    }
    pub(in crate::session) fn pending(self) -> bool {
        self.retained != self.target
    }
}

#[derive(Default, PartialEq)]
pub(super) enum Stage {
    #[default]
    Idle,
    Ready,
    Sent,
    Retry,
    Accepted,
    Draining,
    Fault,
}

pub(super) struct Recall {
    pub(super) stage: Stage,
    serial: u32,
    retransmitted: bool,
    reported: bool,
}

impl Default for Recall {
    fn default() -> Self {
        Self {
            stage: Stage::Idle,
            serial: 1,
            retransmitted: false,
            reported: false,
        }
    }
}

impl Backchannel {
    pub(in crate::session) fn can_advance(&self) -> bool {
        self.advancing.load(Ordering::Acquire)
    }

    pub(super) fn update_loss(&self, routes: &Routes) {
        let needs_route = matches!(
            routes.recall.stage,
            Stage::Sent | Stage::Ready | Stage::Retry
        );
        if !routes.peers.is_empty() {
            // A CB_NULL may fit after BACKCHANNEL_CTL even when the
            // session-specific operation can no longer be dispatched.
            let unavailable = routes.confirmed == 0 || !routes.config.fits(self.back.request);
            self.lost
                .store(needs_route && unavailable, Ordering::Release);
        }
    }

    pub(in crate::session) fn window(&self) -> Window {
        let word = self.window.load(Ordering::Acquire);
        Window {
            highest: word & 255,
            target: (word >> 8) & 255,
            retained: word >> 16,
        }
    }

    fn eligible(&self, routes: &Routes) -> bool {
        routes.confirmed != 0
            && !routes.retired
            && self.window().highest > 0
            && matches!(routes.recall.stage, Stage::Idle | Stage::Retry)
            && self.back.slots >= 1
            && self.back.ops >= 2
            && self.back.response >= 84
            && routes.config.fits(self.back.request)
    }

    fn request(&self) {
        let Ok(mut routes) = self.routes.lock() else {
            return;
        };
        if !self.eligible(&routes) {
            return;
        }
        let mut window = self.window();
        if routes.recall.stage == Stage::Idle {
            // Keep the lower half, including slot zero.
            routes.recall.reported = false;
            window.target = window.highest / 2;
            self.window.store(window.packed(), Ordering::Release);
        }
        routes.recall.stage = Stage::Ready;
        routes.notify();
    }
}

impl Registry {
    pub(in crate::session) fn request_slots(&self) {
        // Only on a failed reservation and at most one recall per new
        // CREATE_SESSION. A repeated cached error cannot generate callbacks.
        let mut best = None;
        let mut largest = 0;
        for s in self.sessions.values() {
            let window = s.callback.window();
            let bytes = (window.highest - window.highest / 2) as usize
                * (s.fore.request as usize + s.fore.cached as usize);
            if bytes > largest
                && s.callback
                    .routes
                    .lock()
                    .is_ok_and(|r| s.callback.eligible(&r))
            {
                best = Some(&s.callback);
                largest = bytes;
            }
        }
        if let Some(channel) = best {
            channel.request();
        }
    }
}

impl Session {
    // Called with the low slot locked, after admission and buffer reservation.
    // Never wait on a higher slot, including one running on another stream.
    pub(in crate::session) fn advance_window(
        &self,
        seq: &Sequence,
        count: u32,
        previous: Option<u32>,
    ) -> Window {
        let channel = &self.callback;
        let Ok(mut routes) = channel.routes.lock() else {
            return channel.window();
        };
        let mut next = channel.window();
        if seq.highest > next.target {
            return next;
        }
        // The target is already visible on the forechannel. Its only
        // solo report may arrive between backchannel connections. It
        // cannot lower the grant until the callback succeeds.
        if count == 1
            && matches!(
                routes.recall.stage,
                Stage::Ready | Stage::Sent | Stage::Retry | Stage::Accepted
            )
        {
            routes.recall.reported = true;
        }
        let draining = match routes.recall.stage {
            Stage::Accepted if routes.recall.reported => false,
            Stage::Draining if previous == Some(next.highest) => true,
            _ => return next,
        };
        let Some(range) = self
            .slots
            .get(next.target as usize + 1..=next.retained as usize)
        else {
            return next;
        };
        let Ok(mut upper) = range
            .iter()
            .map(Mutex::try_lock)
            .collect::<std::result::Result<Vec<_>, _>>()
        else {
            return next;
        };
        if upper.iter().any(|s| matches!(**s, Slot::Running(_))) {
            return next;
        }
        if !draining {
            // Keep the old replies until a successor in the SAME low
            // slot proves receipt of a response carrying the new grant.
            next.highest = next.target;
            routes.recall.stage = Stage::Draining;
        } else {
            for state in &mut upper {
                **state = Slot::Retired;
            }
            self.charge.release_payload(
                upper.len() * (self.fore.request as usize + self.fore.cached as usize),
            );
            next.retained = next.highest;
            routes.recall.stage = Stage::Idle;
            channel.advancing.store(false, Ordering::Release);
        }
        channel.window.store(next.packed(), Ordering::Release);
        next
    }
}

// An upper bound on a Kerberos MIC token (RFC 4121 §4.2.6.1: 16 bytes of
// header and a checksum).
const GSS_MIC: usize = 64;

impl Callback {
    fn fits(&self, limit: u32) -> bool {
        // Empty tag, CB_SEQUENCE without referring calls and CB_RECALL_SLOT.
        let auth = match &self.security {
            Security::Unavailable => return false,
            Security::AuthNone => 0,
            // Credential and verifier, and the MIC and lengths around the body.
            Security::Gss(g) if g.peer.is_live() => {
                44 + g.handle.len().next_multiple_of(4) + 2 * GSS_MIC
            }
            Security::Gss(_) => return false,
            Security::AuthSys {
                machine, groups, ..
            } => 20 + machine.len().next_multiple_of(4) + groups.len() * 4,
        };
        104 + auth <= limit as usize
    }
}

// Retain the verifier type separately: BACKCHANNEL_CTL can change a
// session's credentials while an earlier callback is on the wire.
pub(super) struct Outstanding {
    pub(super) xid: u32,
    pub(super) epoch: u64,
    reply: Reply,
}

#[derive(PartialEq, Debug)]
pub(super) enum Outcome {
    Rejected,
    SequenceFailed,
    Renew,
}

impl Routes {
    pub(super) fn send_recall(
        &mut self,
        channel: &Backchannel,
        out: &mut Output,
        xid: &mut u32,
    ) -> Result<Option<Outstanding>> {
        if self.recall.stage != Stage::Ready || !self.config.fits(channel.back.request) {
            return Ok(None);
        }
        *xid = xid.checked_add(1).ok_or(DELAY)?;
        let reply = self.config.encode_header(out, *xid, 1)?;
        let body = out.0.len();
        out.words(&[0, 1, 0, 2, 11]);
        out.0.extend_from_slice(&channel.id);
        // One slot. Reduction is idempotent, including for clients with
        // no callback payload cache. No delegation refers to earlier calls.
        out.words(&[self.recall.serial, 0, 0, 0, 0, 10, channel.window().target]);
        Callback::seal(out, body, &reply)?;
        debug_assert!(out.0.len() - 4 <= channel.back.request as usize);
        self.recall.stage = Stage::Sent;
        Ok(Some(Outstanding {
            xid: *xid,
            epoch: self.epoch,
            reply,
        }))
    }

    pub(super) fn disconnected(&mut self) {
        // Only the owning link can have an outstanding call. Its shutdown
        // permits retransmission on this session with an unchanged body.
        if self.recall.stage == Stage::Sent {
            self.recall.retransmitted = true;
            self.recall.stage = Stage::Ready;
            self.notify();
        }
    }

    pub(super) fn receive_recall(
        &mut self,
        channel: &Backchannel,
        call: &Outstanding,
        bytes: &[u8],
    ) -> Result<Outcome> {
        if bytes.len() + 8 > channel.back.response as usize {
            return Err(BAD_XDR);
        }
        let bytes = call.reply.open(bytes)?;
        let mut x = Input(&bytes);
        if !Callback::accepted(&mut x, call.reply.sys())? {
            self.recall.stage = Stage::Retry;
            return Ok(Outcome::Rejected);
        }
        let status = x.word()?;
        x.opaque(0)?;
        let count = x.word()?;
        if count == 0 {
            // RFC 8881 §19.2.5: these statuses come back with a zero-length
            // result array. The call failed but the path is fine and no
            // serial is consumed: wait for renewed demand.
            if !matches!(
                status,
                22 | 10006 | 10008 | 10021 | 10036 | 10040 | 10065..=10067 | 10070
            ) {
                return Err(BAD_XDR);
            }
            x.end()?;
            self.recall.stage = Stage::Retry;
            return Ok(Outcome::SequenceFailed);
        }
        if x.word()? != 11 {
            return Err(BAD_XDR);
        }
        let seq = x.word()?;
        if seq != 0 {
            if count != 1 || status != seq {
                return Err(BAD_XDR);
            }
            x.end()?;
            if (seq == 10063 && !self.recall.retransmitted) || seq == 10076 {
                channel.fault.store(true, Ordering::Release);
                self.recall.stage = Stage::Fault;
            } else {
                // A failed CB_SEQUENCE consumes no serial. Wait for
                // renewed demand instead of looping on a busy client.
                self.recall.stage = Stage::Retry;
            }
            return Ok(Outcome::SequenceFailed);
        }
        if count != 2
            || x.fixed::<16>()? != channel.id
            || x.word()? != self.recall.serial
            || x.word()? != 0
        {
            return Err(BAD_XDR);
        }
        // Slot zero always fits both advertised highest slot IDs.
        x.take(8)?;
        if x.word()? != 10 || x.word()? != status {
            return Err(BAD_XDR);
        }
        x.end()?;
        self.recall.serial = self.recall.serial.wrapping_add(1);
        self.recall.stage = match status {
            0 => {
                channel.advancing.store(true, Ordering::Release);
                Stage::Accepted
            }
            10068 if self.recall.retransmitted => {
                self.notify();
                Stage::Ready
            }
            _ => Stage::Retry,
        };
        self.recall.retransmitted = false;
        Ok(Outcome::Renew)
    }
}

#[cfg(test)]
impl Sessions {
    /// Test control for the rows that need the server to have lowered the
    /// fore-channel's enforced highest slot ID (RFC 8881 §2.10.6.1): set the
    /// enforced and target highest slot IDs of `id` to `highest` at once.
    /// Production lowers them only through the recall above, after a
    /// backchannel round trip; a test cannot wait for that without a client.
    pub(crate) fn lower_enforced_highest_for_test(
        &self,
        id: SessionId,
        highest: u32,
    ) -> Result<()> {
        let table = lock(&self.table)?;
        let session = table.sessions.get(&id).ok_or(crate::status::BAD_SESSION)?;
        let channel = &session.callback;
        let _routes = lock(&channel.routes)?;
        let mut window = channel.window();
        window.highest = highest;
        window.target = highest;
        channel.window.store(window.packed(), Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{DELAY, MISORDERED};
    fn channel() -> Backchannel {
        Backchannel::new(
            Callback {
                program: 123,
                security: Security::AuthNone,
            },
            Arc::default(),
            [8; 16],
            Channel {
                request: 104,
                response: 84,
                cached: 0,
                slots: 1,
                ops: 2,
            },
            15,
        )
    }
    fn send(routes: &mut Routes, channel: &Backchannel) -> Result<Outstanding> {
        let mut out = Output::default();
        let call = routes
            .send_recall(channel, &mut out, &mut 0)?
            .ok_or(DELAY)?;
        assert_eq!(out.0.len(), 108);
        Ok(call)
    }
    fn reply(seq: u32, status: u32) -> Vec<u8> {
        let mut out = Output::default();
        out.words(&[0, 0, 0, 0, status, 0, 2, 11, 0]);
        out.0.extend_from_slice(&[8; 16]);
        out.words(&[seq, 0, 0, 0, 10, status]);
        out.0
    }

    // SQ17. RFC 8881 18.46.3: BACKCHANNEL_FAULT, "the server has lost track
    // of the sequence ID for a slot in the backchannel", is reported on the
    // session's SEQUENCE replies and, as the client "MUST" then destroy the
    // session, never clears by itself: not by a disconnect, a rebinding or a
    // later callback reply.
    // Kept: server-initiated callbacks; no client request can cause them, so the in-process back-channel peer is the only driver.
    #[test]
    fn a_backchannel_fault_persists_in_every_sequence_status() -> Result<()> {
        const BACKCHANNEL_FAULT: u32 = 0x400;
        let c = channel();
        let mut routes = lock(&c.routes)?;
        routes.recall.stage = Stage::Ready;
        let call = send(&mut routes, &c)?;
        assert_eq!(c.status() & BACKCHANNEL_FAULT, 0);
        let mut out = Output::default();
        out.words(&[0, 0, 0, 0, 10063, 0, 1, 11, 10063]);
        routes.receive_recall(&c, &call, &out.0)?;
        for _ in 0..3 {
            assert_eq!(c.status() & BACKCHANNEL_FAULT, BACKCHANNEL_FAULT);
        }
        routes.disconnected();
        routes.confirmed = 1;
        c.paths.store(1, Ordering::Release);
        c.update_loss(&routes);
        assert_eq!(c.status() & BACKCHANNEL_FAULT, BACKCHANNEL_FAULT);
        Ok(())
    }

    // CB16, the half in this module. A CB_SEQUENCE reply that executed
    // (status 0) is the one that renews the client's lease; a failed
    // CB_SEQUENCE does not.
    // Kept: server-initiated callbacks; no client request can cause them, so the in-process back-channel peer is the only driver.
    #[test]
    fn only_an_executed_callback_reply_asks_for_a_lease_renewal() -> Result<()> {
        let c = channel();
        let mut routes = lock(&c.routes)?;
        routes.recall.stage = Stage::Ready;
        let call = send(&mut routes, &c)?;
        let mut failed = Output::default();
        failed.words(&[0, 0, 0, 0, 10068, 0, 1, 11, 10068]);
        assert_eq!(
            routes.receive_recall(&c, &call, &failed.0)?,
            Outcome::SequenceFailed
        );
        routes.recall.stage = Stage::Ready;
        let call = send(&mut routes, &c)?;
        assert_eq!(
            routes.receive_recall(&c, &call, &reply(1, 0))?,
            Outcome::Renew
        );
        Ok(())
    }

    // SS3. RFC 8881 2.10.3: a session has separate fore and back channel slot
    // tables. Fore SEQUENCE IDs and the CB_SEQUENCE serial advance independently.
    // Kept: server-initiated callbacks; no client request can cause them, so the in-process back-channel peer is the only driver.
    #[test]
    fn fore_and_back_slot_tables_advance_independently() -> Result<()> {
        let channel = Arc::new(channel());
        let space = space::Space::new(8192);
        let session = Session {
            client: ClientId(1),
            callback: Arc::clone(&channel),
            fore: Channel {
                request: 7168,
                response: 8192,
                cached: 1024,
                ops: 4,
                slots: 1,
            },
            slots: vec![Mutex::new(Slot::New)].into_boxed_slice(),
            charge: space.charge(8192)?,
        };
        lock(&channel.routes)?.confirmed = 1;
        channel.paths.store(1, Ordering::Release);
        channel.request();
        for serial in 1..=3 {
            accept(&session, &seq(0, serial), 1)?;
        }
        assert_eq!(lock(&channel.routes)?.recall.serial, 1, "fore traffic");
        let call = send(&mut *lock(&channel.routes)?, &channel)?;
        lock(&channel.routes)?.receive_recall(&channel, &call, &reply(1, 0))?;
        assert_eq!(lock(&channel.routes)?.recall.serial, 2, "one callback");
        accept(&session, &seq(0, 4), 1)?;
        let mut out = Output::default();
        assert!(matches!(
            session.begin(&seq(0, 2), b"low", 1, 128, 0, &mut out),
            Err(MISORDERED)
        ));
        Ok(())
    }

    #[test]
    fn retry_while_the_original_is_running_is_not_a_fatal_fault() -> Result<()> {
        let c = channel();
        let mut routes = lock(&c.routes)?;
        routes.recall.stage = Stage::Ready;
        send(&mut routes, &c)?;
        routes.disconnected();
        let call = send(&mut routes, &c)?;
        let mut out = Output::default();
        out.words(&[0, 0, 0, 0, 10063, 0, 1, 11, 10063]);
        routes.receive_recall(&c, &call, &out.0)?;
        assert!(routes.recall.stage == Stage::Retry);
        assert_eq!(routes.recall.serial, 1);
        assert_eq!(c.status(), CB_PATH_DOWN);
        Ok(())
    }

    // RFC 8881 §19.2.5: a client may answer a CB_COMPOUND with one of these
    // statuses and a zero-length result array. The callback failed; the
    // connection stays open and the serial is unchanged (R-2, CB08).
    // Kept: server-initiated callbacks; no client request can cause them, so the in-process back-channel peer is the only driver.
    #[test]
    fn zero_result_error_reply_fails_the_call_but_keeps_the_connection() -> Result<()> {
        let c = channel();
        for status in [
            22, 10006, 10008, 10021, 10036, 10040, 10065, 10066, 10067, 10070,
        ] {
            let mut routes = lock(&c.routes)?;
            routes.recall.stage = Stage::Ready;
            let call = send(&mut routes, &c)?;
            let mut out = Output::default();
            out.words(&[0, 0, 0, 0, status, 0, 0]);
            assert_eq!(
                routes.receive_recall(&c, &call, &out.0)?,
                Outcome::SequenceFailed,
                "status {status}"
            );
            assert_eq!(routes.recall.serial, 1);
            assert!(routes.recall.stage == Stage::Retry);
        }
        // OK with no results, or any other status, is malformed.
        for status in [0, 10004, 10063] {
            let mut routes = lock(&c.routes)?;
            routes.recall.stage = Stage::Ready;
            let call = send(&mut routes, &c)?;
            let mut out = Output::default();
            out.words(&[0, 0, 0, 0, status, 0, 0]);
            assert_eq!(routes.receive_recall(&c, &call, &out.0), Err(BAD_XDR));
        }
        Ok(())
    }

    #[test]
    fn uncached_reply_reissues_the_idempotent_body_once() -> Result<()> {
        let c = channel();
        let mut routes = lock(&c.routes)?;
        routes.recall.stage = Stage::Ready;
        send(&mut routes, &c)?;
        routes.disconnected();
        for seq in 1..=2 {
            let call = send(&mut routes, &c)?;
            routes.receive_recall(&c, &call, &reply(seq, 10068))?;
            assert_eq!(routes.recall.serial, seq + 1);
        }
        assert!(routes.recall.stage == Stage::Retry);
        Ok(())
    }

    #[test]
    fn rpc_rejection_leaves_serial_intact_without_an_immediate_retry() -> Result<()> {
        let c = channel();
        for fields in [
            &[0, 0, 0, 1][..],
            &[1, 1, 1],
            &[1, 0, 2, 2],
            &[0, 0, 0, 2, 1, 4],
        ] {
            let mut routes = lock(&c.routes)?;
            routes.recall.stage = Stage::Ready;
            let call = send(&mut routes, &c)?;
            let mut out = Output::default();
            out.words(fields);
            assert_eq!(routes.receive_recall(&c, &call, &out.0)?, Outcome::Rejected);
            assert_eq!(routes.recall.serial, 1);
            assert!(routes.recall.stage == Stage::Retry);
        }
        Ok(())
    }

    fn seq(slot: u32, serial: u32) -> Sequence {
        Sequence {
            caller: Caller::default(),
            id: [8; 16],
            slot,
            serial,
            highest: slot,
            cache: true,
            next_error: 8,
            reclaim_needed: false,
            revoked: false,
        }
    }

    fn accept(s: &Session, seq: &Sequence, count: u32) -> Result<u32> {
        let mut out = Output::default();
        let Action::Execute(r) = s.begin(seq, b"low", count, 128, 0, &mut out)? else {
            return Err(MISORDERED);
        };
        r.finish(0, count, &[])?;
        let mut reply = Input(&out.0);
        reply.take(24)?;
        reply.word()
    }

    #[test]
    fn report_racing_callback_and_busy_upper_slot_releases_once() -> Result<()> {
        race_report(false)?;
        race_report(true)
    }

    fn race_report(disconnect: bool) -> Result<()> {
        let channel = Arc::new(channel());
        let space = space::Space::new(16 * 8192);
        let session = Session {
            client: ClientId(1),
            callback: Arc::clone(&channel),
            fore: Channel {
                request: 7168,
                response: 8192,
                cached: 1024,
                ops: 4,
                slots: 16,
            },
            slots: (0..16).map(|_| Mutex::new(Slot::New)).collect(),
            charge: space.charge(16 * 8192)?,
        };
        let high = seq(15, 1);
        let Action::Execute(pending) =
            session.begin(&high, b"busy", 2, 128, 0, &mut Output::default())?
        else {
            return Err(MISORDERED);
        };
        lock(&channel.routes)?.confirmed = 1;
        channel.paths.store(1, Ordering::Release);
        channel.request();
        let mut call = send(&mut *lock(&channel.routes)?, &channel)?;
        if disconnect {
            lock(&channel.routes)?.disconnected();
        }
        // The only solo report arrives before the callback RPC response.
        assert_eq!(accept(&session, &seq(0, 1), 1)?, 15);
        if disconnect {
            call = send(&mut *lock(&channel.routes)?, &channel)?;
        }
        lock(&channel.routes)?.receive_recall(&channel, &call, &reply(1, 0))?;
        assert_eq!(accept(&session, &seq(0, 2), 2)?, 15);
        pending.finish(0, 2, &[42])?;
        assert_eq!(accept(&session, &seq(0, 3), 2)?, 7);
        assert_eq!(accept(&session, &seq(1, 1), 2)?, 7);
        assert!(space.charge(1).is_err());
        assert!(matches!(
            session.begin(&high, b"busy", 2, 128, 0, &mut Output::default())?,
            Action::Cached { .. }
        ));
        assert_eq!(accept(&session, &seq(0, 4), 2)?, 7);
        assert_eq!(accept(&session, &seq(1, 2), 2)?, 7);
        assert_eq!(session.charge.bytes(), 8 * 8192);
        let refund = space.charge(8 * 8192)?;
        assert!(space.charge(1).is_err());
        drop(session);
        let remainder = space.charge(8 * 8192)?;
        assert!(space.charge(1).is_err());
        drop((refund, remainder));
        Ok(())
    }

    #[test]
    fn small_backchannel_must_fit_the_pending_recall_after_rebinding() -> Result<()> {
        let c = channel();
        let mut routes = lock(&c.routes)?;
        routes.peers.push(Weak::new());
        routes.recall.stage = Stage::Ready;
        send(&mut routes, &c)?;
        routes.disconnected();
        // A new AUTH_SYS probe can succeed within 104 bytes, but the
        // retry needs 124. A CB_NULL response alone cannot restore it.
        routes.config.security = Security::AuthSys {
            stamp: 1,
            machine: Box::default(),
            uid: 1,
            gid: 1,
            groups: Vec::new(),
        };
        routes.confirmed = 1;
        c.paths.store(1, Ordering::Release);
        c.update_loss(&routes);
        assert_eq!(c.status(), 0x200);
        routes.config.security = Security::AuthNone;
        c.update_loss(&routes);
        assert_eq!(c.status(), 0);
        send(&mut routes, &c)?;
        Ok(())
    }

    #[test]
    fn malformed_callback_success_does_not_consume_serial() -> Result<()> {
        let c = channel();
        let mut routes = lock(&c.routes)?;
        routes.recall.stage = Stage::Ready;
        let call = send(&mut routes, &c)?;
        let success = reply(1, 0);
        for end in 0..success.len() {
            assert_eq!(
                routes.receive_recall(&c, &call, success.get(..end).ok_or(BAD_XDR)?),
                Err(BAD_XDR)
            );
            assert_eq!(routes.recall.serial, 1);
        }
        assert_eq!(routes.receive_recall(&c, &call, &reply(2, 0)), Err(BAD_XDR));
        routes.receive_recall(&c, &call, &success)?;
        assert!(routes.recall.stage == Stage::Accepted);
        Ok(())
    }
}

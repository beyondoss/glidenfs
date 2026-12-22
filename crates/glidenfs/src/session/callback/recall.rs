//! RFC 8881 §§2.10.6.1, 20.8–9. A request to lower the forechannel
//! limit is advisory until we can account for pipelined requests. State
//! refuses a new request above the enforced limit and retires its slot; a
//! retry there is still answered from the slot's cache.
use super::{table::Routes, *};
use crate::sync::lock;
use std::sync::atomic::Ordering;

/// One snapshot for the hot SEQUENCE path: the enforced and target highest
/// slot IDs (RFC 8881 §2.10.6.1). Writes hold the routes mutex.
#[derive(Clone, Copy)]
pub(crate) struct Window {
    pub(crate) highest: u32,
    pub(crate) target: u32,
    /// The highest slot the client may not yet know it lost.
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
            self.target <= self.highest
                && self.highest <= self.retained
                && self.retained < glidenfs_state::SLOTS
        );
        self.highest | self.target << 8 | self.retained << 16
    }
    pub(super) fn pending(self) -> bool {
        self.retained != self.target
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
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
    /// A recall the client has accepted is under way: a COMPOUND of several
    /// operations may then carry the window forward. Lock-free, so that no
    /// other COMPOUND takes `routes`, which the callback path holds while it
    /// builds or parses a callback (never across the socket I/O).
    fn can_advance(&self) -> bool {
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

    pub(crate) fn window(&self) -> Window {
        let word = self.window.load(Ordering::Acquire);
        Window {
            highest: word & 255,
            target: (word >> 8) & 255,
            retained: word >> 16,
        }
    }

    /// A new request was admitted on `slot` under `admitted`: what its
    /// SEQUENCE reply grants. A limit lowered since admission is not
    /// reported below the slot just served (RFC 8881 §2.10.6.1). `used` is
    /// its sa_highest_slotid and `ops` its operation count. `slots` asks
    /// State whether the slots above a limit are idle, and with `true` to
    /// release them.
    pub(crate) fn accepted(
        &self,
        admitted: Window,
        slot: u32,
        used: u32,
        ops: u32,
        slots: impl Fn(u32, bool) -> bool,
    ) -> Window {
        #[cfg(test)]
        crate::nfs::seam::after_window_snapshot();
        let Some(granted) = usize::try_from(slot)
            .ok()
            .and_then(|at| self.granted.get(at))
        else {
            return admitted;
        };
        let mut window = admitted;
        if window.pending() && used <= window.target && (ops == 1 || self.can_advance()) {
            window = self.advance(ops, granted.load(Ordering::Acquire), slots);
        }
        granted.store(window.highest, Ordering::Release);
        window
    }

    /// `previous` is what the last reply on the same slot granted. Never
    /// waits on a higher slot, including one running on another stream.
    fn advance(&self, ops: u32, previous: u32, slots: impl Fn(u32, bool) -> bool) -> Window {
        let Ok(mut routes) = lock(&self.routes) else {
            return self.window();
        };
        let mut next = self.window();
        // The target is already visible on the forechannel. Its only
        // solo report may arrive between backchannel connections. It
        // cannot lower the grant until the callback succeeds.
        if ops == 1
            && matches!(
                routes.recall.stage,
                Stage::Ready | Stage::Sent | Stage::Retry | Stage::Accepted
            )
        {
            routes.recall.reported = true;
        }
        // Keep the old replies until a successor in the SAME low slot proves
        // receipt of a response carrying the new grant.
        let release = match routes.recall.stage {
            Stage::Accepted if routes.recall.reported => false,
            Stage::Draining if previous == next.highest => true,
            _ => return next,
        };
        let stage = routes.recall.stage;
        let highest = if release { next.highest } else { next.target };
        // State's lock is above `routes`.
        drop(routes);
        if !slots(highest, release) {
            return next;
        }
        let Ok(mut routes) = lock(&self.routes) else {
            return next;
        };
        next = self.window();
        if routes.recall.stage != stage {
            return next;
        }
        if release {
            next.retained = next.highest;
            routes.recall.stage = Stage::Idle;
            self.advancing.store(false, Ordering::Release);
        } else {
            next.highest = next.target;
            routes.recall.stage = Stage::Draining;
        }
        self.window.store(next.packed(), Ordering::Release);
        next
    }

    pub(super) fn eligible(&self, routes: &Routes) -> bool {
        routes.confirmed != 0
            && !routes.retired
            && self.window().highest > 0
            && matches!(routes.recall.stage, Stage::Idle | Stage::Retry)
            && self.back.slots >= 1
            && self.back.ops >= 2
            && self.back.response >= 84
            && routes.config.fits(self.back.request)
    }

    pub(super) fn request(&self) {
        let Ok(mut routes) = lock(&self.routes) else {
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

// An upper bound on a Kerberos MIC token (RFC 4121 §4.2.6.1: 16 bytes of
// header and a checksum).
const GSS_MIC: usize = 64;

impl Callback {
    pub(super) fn fits(&self, limit: u32) -> bool {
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
        out.0.extend_from_slice(&channel.id.0.to_be_bytes());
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

    /// A CB_SEQUENCE that failed, alone in its reply: a transport fault, or
    /// a refusal that consumes no serial and waits for renewed demand.
    fn failed_sequence(
        &mut self,
        channel: &Backchannel,
        x: &mut Input<'_>,
        (count, status): (u32, u32),
        seq: u32,
    ) -> Result<Outcome> {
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
        Ok(Outcome::SequenceFailed)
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
        // RFC 8881 §19.2.3 / §16.2.3: the tag is informational; accept and
        // discard it. Only a length past the reply is undecodable (BADXDR).
        x.opaque(channel.back.response as usize)?;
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
            return self.failed_sequence(channel, &mut x, (count, status), seq);
        }
        if count != 2
            || x.fixed::<16>()? != channel.id.0.to_be_bytes()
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
mod tests {
    use super::{super::table::Backchannel, *};
    use crate::status::DELAY;
    use glidenfs_state::{ClientId, SessionId};
    use std::sync::Weak;
    fn config(security: Security) -> Arc<Callback> {
        Arc::new(Callback {
            program: 123,
            security,
        })
    }
    fn channel() -> Backchannel {
        Backchannel::new(
            config(Security::AuthNone),
            Arc::default(),
            (SessionId(u128::from_be_bytes([8; 16])), ClientId(1)),
            glidenfs_state::Channel {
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

    // CB_RECALL_SLOT, RFC 8881 §2.10.6.1: "The replier can infer that the
    // requester has seen such a reply when it receives a new request with the
    // same slot ID as the request replied to and the next higher sequence ID."
    // The client's only report of the lower highest slot may arrive before its
    // answer to the callback, and across a reconnection.
    // Kept: the race is between the two channels; the wire harness cannot hold
    // a callback reply between a SEQUENCE and the next.
    #[test]
    fn report_racing_callback_and_busy_upper_slot_releases_once() -> Result<()> {
        race_report(false)?;
        race_report(true)
    }

    fn race_report(disconnect: bool) -> Result<()> {
        let channel = channel();
        let busy = std::cell::Cell::new(true);
        let released = std::cell::RefCell::new(Vec::new());
        let accept = |slot: u32, used: u32, ops: u32| {
            let admitted = channel.window();
            let window = channel.accepted(admitted, slot, used, ops, |highest, release| {
                let idle = !busy.get();
                if idle && release {
                    released.borrow_mut().push(highest);
                }
                idle
            });
            window.highest
        };
        assert_eq!(accept(15, 15, 2), 15);
        lock(&channel.routes)?.confirmed = 1;
        channel.paths.store(1, Ordering::Release);
        channel.request();
        let mut call = send(&mut *lock(&channel.routes)?, &channel)?;
        if disconnect {
            lock(&channel.routes)?.disconnected();
        }
        // The only solo report arrives before the callback RPC response.
        assert_eq!(accept(0, 0, 1), 15);
        if disconnect {
            call = send(&mut *lock(&channel.routes)?, &channel)?;
        }
        lock(&channel.routes)?.receive_recall(&channel, &call, &reply(1, 0))?;
        // Slot 15 still runs.
        assert_eq!(accept(0, 0, 2), 15);
        busy.set(false);
        assert_eq!(accept(0, 0, 2), 7);
        assert_eq!(accept(1, 0, 2), 7);
        assert!(
            released.borrow().is_empty(),
            "not before the slot's successor"
        );
        assert_eq!(accept(0, 0, 2), 7);
        assert_eq!(accept(1, 0, 2), 7);
        assert_eq!(*released.borrow(), [7], "released once");
        assert!(!channel.window().pending());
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
        routes.config = config(Security::AuthSys {
            stamp: 1,
            machine: Box::default(),
            uid: 1,
            gid: 1,
            groups: Vec::new(),
        });
        routes.confirmed = 1;
        c.paths.store(1, Ordering::Release);
        c.update_loss(&routes);
        assert_eq!(c.status(), 0x200);
        routes.config = config(Security::AuthNone);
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

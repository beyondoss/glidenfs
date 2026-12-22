//! This is a local resource policy check. Another server can negotiate
//! different channel sizes and provide a different amount of replay memory.
use super::*;
pub(crate) mod occupancy;

const SLOTS: u32 = 16;
const CACHE: u32 = 2128;
const NOSPC: u32 = 28;

impl Trace<'_> {
    pub(super) fn grant(&mut self, client: u64, serial: u32) -> Result<(Id, Limits)> {
        let mut req = Self::session_request(client, serial, CACHE, SLOTS)?;
        let reply = self.exchange(&mut req, false)?;
        let body = self.envelope(&reply, &req)?;
        let grant = self.session_grant(body, serial, CACHE)?;
        ensure(
            grant.1.request == 1048576 && grant.1.cached == CACHE && grant.1.slots <= SLOTS,
            "unexpected capacity probe limits",
        )?;
        // Each CREATE_SESSION has its own sequencing independent of SEQUENCE.
        ensure(
            self.exchange(&mut req, true)? == reply,
            "CREATE_SESSION retry changed result",
        )?;
        Ok(grant)
    }

    pub(super) fn no_space(&mut self, req: &mut Request, replay: bool) -> Result<Vec<u8>> {
        let reply = self.exchange(req, replay)?;
        let mut res = Xdr(self.response(&reply, req, NOSPC, 1)?);
        res.expect("CREATE_SESSION", 43)?;
        res.expect("CREATE_SESSION status", NOSPC)?;
        res.end()?;
        Ok(reply)
    }

    fn capacity(
        &mut self,
        peer: &mut Trace<'_>,
        neighbor: &mut Trace<'_>,
        exports: u32,
        log: &mut impl Write,
    ) -> Result<()> {
        let (client, mut serial, _) = self.identify()?;
        (self.session, self.limits) = self.grant(client, serial)?;
        ensure(self.limits.slots == SLOTS, "first grant was reduced")?;

        // A second execution would yield COMPLETE_ALREADY. Keep its original
        // slot untouched while reserving the remaining sessions.
        let mut cached = self.sequence("RECLAIM_COMPLETE", 2, true)?;
        cached.args.words(&[58, 0]);
        let original = self.exchange(&mut cached, false)?;
        let mut res = Xdr(self.envelope(&original, &cached)?);
        res.op(58)?;
        res.end()?;

        // Bound grants by advertised payload bytes alone, independent of
        // the server's Rust layout. These two configurations each leave a
        // positive remainder after the full 16-slot sessions.
        let bytes = (64 << 20).min((512 << 20) / exports);
        let payload = self.limits.request + self.limits.cached;
        let maximum = bytes / payload;
        let mut sessions = Vec::new();
        let mut granted = SLOTS;
        while granted + SLOTS <= maximum {
            serial = serial.wrapping_add(1);
            let (id, limits) = self.grant(client, serial)?;
            ensure(limits.slots == SLOTS, "premature reduction")?;
            sessions.push(id);
            granted += limits.slots;
        }
        serial = serial.wrapping_add(1);
        let (partial, limits) = self.grant(client, serial)?;
        let reduced = limits.slots;
        writeln!(
            log,
            "exports={exports} budget={bytes} bytes_per_slot_payload={payload} \
             full={} partial={reduced} payload_upper_bound={maximum}",
            granted / SLOTS
        )
        .map_err(|e| e.to_string())?;
        ensure(
            reduced < SLOTS && granted + reduced <= maximum,
            "grants exceed replay payload budget",
        )?;
        granted += reduced;
        serial = serial.wrapping_add(1);
        let mut failed = Self::session_request(client, serial, CACHE, SLOTS)?;
        let denied = self.no_space(&mut failed, false)?;
        let replay = self.exchange(&mut cached, true)?;
        ensure(
            replay == original,
            "cached RECLAIM_COMPLETE changed at capacity",
        )?;

        // A different client owner and TCP connection must compete for
        // this export's reservation. The other export can still serve I/O.
        let (peer_id, first, _) = peer.identify()?;
        ensure(
            peer_id != client,
            "distinct client owners share a client ID",
        )?;
        let mut peer_request = Self::session_request(peer_id, first, CACHE, SLOTS)?;
        peer.no_space(&mut peer_request, false)?;
        let (other, owner, dir) = neighbor.setup()?;
        let data = neighbor.open(&dir, other, &owner, "data", false, None)?;
        neighbor.read(&data, 0, BLOCK, None)?;
        neighbor.close(&data, false)?;
        neighbor.destroy(other)?;

        self.destroy_session(partial)?;
        ensure(
            self.no_space(&mut failed, true)? == denied,
            "NOSPC retry changed after release",
        )?;
        (peer.session, peer.limits) = peer.grant(peer_id, first.wrapping_add(1))?;
        ensure(
            peer.limits.slots == reduced && peer.session != partial,
            "partial grant did not return",
        )?;
        let freed = sessions.pop().ok_or("no session to return")?;
        self.destroy_session(freed)?;
        serial = serial.wrapping_add(1);
        let (replacement, limits) = self.grant(client, serial)?;
        ensure(
            limits.slots == SLOTS && replacement != freed,
            "capacity did not return",
        )?;
        self.destroy_session(replacement)?;
        peer.destroy(peer_id)?;
        for id in sessions {
            self.destroy_session(id)?;
        }
        self.destroy(client)?;
        writeln!(
            log,
            "PASS slots={} NOSPC retry, cached reply, peer NOSPC, neighbor READ, replacement slots={reduced},{}",
            granted, limits.slots
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }
}

pub(crate) fn check(
    streams: [&mut TcpStream; 3],
    captures: [&mut dyn Write; 3],
    nonce: u64,
    exports: u32,
    log: &mut impl Write,
) -> Result<()> {
    let [left, same, right] = streams;
    let [a, b, c] = captures;
    let mut main = Trace::new(
        Channel::Live {
            stream: left,
            capture: a,
        },
        nonce,
        "main".into(),
    );
    let mut peer = Trace::new(
        Channel::Live {
            stream: same,
            capture: b,
        },
        nonce ^ 1,
        "peer".into(),
    );
    let mut neighbor = Trace::new(
        Channel::Live {
            stream: right,
            capture: c,
        },
        nonce,
        "neighbor".into(),
    );
    main.capacity(&mut peer, &mut neighbor, exports, log)
        .map_err(|e| {
            format!(
                "main [{}] peer [{}] neighbor [{}]: {e}",
                main.step, peer.step, neighbor.step
            )
        })
}

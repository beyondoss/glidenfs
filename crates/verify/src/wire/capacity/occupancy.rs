//! Fill one export's replay data. Regenerate calls from the session and slot
//! instead of writing two copies of a full 64 MiB payload to disk.
use super::*;

const REQUEST: usize = 69_632;
const WRITE: usize = 65_536;
// A payload-only ceiling independent of the server's slot layout.
// One slot is reserved for the control session.
const PAYLOAD_SLOTS: usize = (64 << 20) / (REQUEST + CACHE as usize) - 1;
const FULL_GRANTS: usize = PAYLOAD_SLOTS / SLOTS as usize * SLOTS as usize;
// RPC and COMPOUND headers, SEQUENCE, PUTFH, two WRITEs and READ header.
const READ: usize = CACHE as usize - (36 + 44 + 8 + 2 * 24 + 16);

struct Slot {
    session: Id,
    index: u32,
    highest: u32,
    pattern: u32,
    reply: Vec<u8>,
}

impl Slot {
    fn request(&self, file: &Open, payload: &[u8]) -> Result<(Request, usize)> {
        let mut req = Request::new("cached WRITE WRITE READ", 5)?;
        req.args.words(&[53]);
        req.args.0.extend_from_slice(&self.session);
        req.args.words(&[1, self.index, self.highest, 1]);
        req.args.putfh(&file.handle)?;
        // The first WRITE is maxwrite. Fill the rest after allowing for
        // the two WRITE headers (36 bytes each) and READ arguments (32).
        let written = REQUEST
            .checked_sub(req.args.0.len() + 2 * 36 + 32)
            .ok_or("bad overhead")?;
        let (first, second) = payload
            .get(..written)
            .ok_or("short pattern")?
            .split_at_checked(WRITE)
            .ok_or("short request")?;
        for (offset, bytes) in [(0, first), (WRITE, second)] {
            req.args.words(&[38]);
            req.args.0.extend_from_slice(&file.state);
            req.args.quad(u64::from(size(offset)?));
            req.args.words(&[0]);
            req.args.opaque(bytes)?;
        }
        req.args.words(&[25]);
        req.args.0.extend_from_slice(&file.state);
        req.args.quad(0);
        req.args.words(&[size(READ)?]);
        ensure(req.args.0.len() == REQUEST, "request did not fill limit")?;
        Ok((req, written))
    }

    fn transfer(&mut self, trace: &mut Trace<'_>, file: &Open, replay: bool) -> Result<()> {
        let payload = self.pattern.to_be_bytes().repeat(REQUEST / 4);
        let (mut req, written) = self.request(file, &payload)?;
        let reply = trace.exchange(&mut req, replay)?;
        // Trace strips the verified RPC XID. Validate the nonzero slot
        // explicitly instead of applying the normal slot-zero decoder.
        let mut res = Xdr(trace.envelope(&reply, &req)?);
        ensure(
            reply.len() + 4 == CACHE as usize,
            "reply did not fill limit",
        )?;
        if replay {
            return ensure(reply == self.reply, "replay bytes changed after overwrite");
        }
        res.op(53)?;
        ensure(res.fixed::<16>()? == self.session, "wrong session")?;
        res.expect("sequence", 1)?;
        res.expect("slot", self.index)?;
        res.expect("highest", self.highest)?;
        res.expect("target highest", self.highest)?;
        res.expect("CB_PATH_DOWN", 1)?;
        res.op(22)?;
        for len in [WRITE, written - WRITE] {
            res.op(38)?;
            res.expect("WRITE length", size(len)?)?;
            ensure(res.word()? <= 2, "bad stability")?;
            let verifier = res.quad()?;
            ensure(
                *trace.verifier.get_or_insert(verifier) == verifier,
                "verifier changed",
            )?;
        }
        res.op(25)?;
        res.expect("EOF", 0)?;
        ensure(
            Some(res.opaque(READ)?) == payload.get(..READ),
            "wrong READ payload",
        )?;
        res.end()?;
        trace.update(0, payload.get(..written).ok_or("bad WRITE count")?)?;
        self.reply = reply;
        Ok(())
    }
}

pub(crate) fn check(
    stream: &mut TcpStream,
    neighbor: &mut TcpStream,
    nonce: u64,
    mut witness: impl FnMut(&str, &[u8]) -> Result<()>,
) -> Result<String> {
    let mut sink = std::io::sink();
    let mut other_sink = std::io::sink();
    let mut main = Trace::new(
        Channel::Live {
            stream,
            capture: &mut sink,
        },
        nonce,
        "main".into(),
    );
    let mut other = Trace::new(
        Channel::Live {
            stream: neighbor,
            capture: &mut other_sink,
        },
        nonce,
        "neighbor".into(),
    );
    // Keep slot zero of one control session available for the overwrite.
    let (client, first, owner) = main.identify()?;
    let dir = main.confirm(client, first, CACHE)?;
    ensure(main.limits.slots == 1, "expected one control slot")?;
    let file = main.open(&dir, client, &owner, "data", false, None)?;
    let mut sessions = Vec::new();
    let mut slots = Vec::new();
    let mut serial = first.wrapping_add(1);
    while slots.len() < PAYLOAD_SLOTS {
        let (session, limits) = main.grant(client, serial)?;
        serial = serial.wrapping_add(1);
        sessions.push(session);
        for index in 0..limits.slots {
            slots.push(Slot {
                session,
                index,
                highest: limits.slots - 1,
                pattern: size(slots.len() + 1)?,
                reply: Vec::new(),
            });
        }
        if limits.slots < SLOTS {
            break;
        }
    }
    ensure(
        (FULL_GRANTS..=PAYLOAD_SLOTS).contains(&slots.len()),
        "unexpected reservation count",
    )?;
    let mut failed = Trace::session_request(client, serial, CACHE, SLOTS)?;
    main.no_space(&mut failed, false)?;
    for slot in &mut slots {
        slot.transfer(&mut main, &file, false)?;
    }
    witness("filled", &main.report.data)?;
    let overwrite = main.write(&file, 0, 0, 1)?;
    main.update(0, &overwrite)?;
    witness("overwritten", &main.report.data)?;

    let (id, name, dir) = other.setup()?;
    let data = other.open(&dir, id, &name, "data", false, None)?;
    other.read(&data, 0, BLOCK, None)?;
    other.close(&data, false)?;
    other.destroy(id)?;

    for slot in &mut slots {
        slot.transfer(&mut main, &file, true)?;
    }
    witness("replayed", &main.report.data)?;
    main.read(&file, 0, WRITE, None)?;
    main.close(&file, false)?;
    for id in sessions {
        main.destroy_session(id)?;
    }
    main.destroy(client)?;
    Ok(format!(
        "filled_slots={} control_slots=1 request_bytes={REQUEST} cached_reply_bytes={CACHE} read_bytes={READ} exact_replays={} main_pairs={} neighbor_pairs={}",
        slots.len(),
        slots.len(),
        main.report.pairs,
        other.report.pairs
    ))
}

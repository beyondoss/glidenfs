//! Keep one client owner's replay reservations live across a Linux callback.
use super::*;

pub(crate) fn pressure(
    stream: &mut TcpStream,
    capture: &mut impl Write,
    nonce: u64,
    exercise: impl FnOnce() -> Result<()>,
) -> Result<u32> {
    let mut demand = Trace::new(Channel::Live { stream, capture }, nonce, "pressure".into());
    let (client, mut serial, _) = demand.identify()?;
    let mut ids = HashSet::new();
    let mut reserved = 0;
    // 64 MiB cannot fit 64 grants of sixteen 69632+2128 byte slots.
    for _ in 0..64 {
        let (id, grant) = demand.grant(client, serial)?;
        ensure(ids.insert(id), "duplicate pressure session")?;
        reserved += grant.slots;
        serial = serial.wrapping_add(1);
        if grant.slots < 16 {
            break;
        }
    }
    // Linux already holds sixteen slots. Permit the last partial grant to
    // vary with slot metadata while still requiring real reservation pressure.
    let ceiling = (64 << 20) / (69_632 + 2_128) - 16;
    ensure(
        (ceiling / 16 * 16..=ceiling).contains(&reserved),
        "unexpected replay capacity before recall",
    )?;
    let mut denied = Trace::session_request(client, serial, 2128, 16)?;
    let failure = demand.no_space(&mut denied, false)?;
    exercise()?;
    ensure(
        demand.no_space(&mut denied, true)? == failure,
        "NOSPC replay changed",
    )?;
    let (id, grant) = demand.grant(client, serial.wrapping_add(1))?;
    ensure(ids.insert(id), "reused pressure session")?;
    ensure(grant.slots == 8, "expected eight refunded slots")?;
    Ok(reserved)
}

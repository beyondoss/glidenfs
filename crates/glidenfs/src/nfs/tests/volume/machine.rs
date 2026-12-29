//! A volume whose server has nothing left to lend it (`account`): what it has
//! of its floor still serves, more is answered DELAY, and nothing that gives
//! back is refused.
use super::state_rows::ACCESS_BOTH;
use super::*;
use crate::account::{Account, Machine};
use crate::status::DELAY;

/// More open-owners than a floor of state memory holds records of.
const OWNERS: usize = 2048;

// RFC 8881 §15.1.1.3: NFS4ERR_DELAY says the server could not do it now and
// the client should try again. §18.12 and §18.2: LOCKU and CLOSE release, and
// a server short of room must still take them. Audit row of
// onep/limits/bounds.md: stateids and locks draw on the server's memory pool.
#[test]
fn a_full_machine_delays_new_state_and_takes_every_release() -> Result<()> {
    let mut f = Fixture::new()?;
    fs::write(f.root.join("item"), b"")?;
    let (memory, descriptors) = Account::FLOORS;
    let machine = Machine::new(memory, descriptors + 64, 1 << 30);
    let neighbour = Account::open(&machine, 1024);
    assert!(neighbour.is_none(), "the pool holds one volume's floors");
    let account = Account::open(&machine, 1024).ok_or(BAD_XDR)?;
    assert!(
        Account::open(&machine, 1024).is_none(),
        "a second volume is refused at ADD, not starved later"
    );
    // A core the fixture's own account is not on.
    let export = std::sync::Arc::get_mut(&mut f.export).ok_or(BAD_XDR)?;
    let mut limits = export.volume.limits();
    limits.lease = crate::lease::lease_units();
    limits.sessions.bytes = crate::export::REPLAY_BYTES;
    let seed = export.volume.change_seed();
    export.core = crate::core::Core::new(limits, None, &[], seed, [0; 32])?;
    export.core.root(export.volume.root_entry()?)?;
    export.core.charge_to(account);
    let mut p = f.caller(true)?;
    let mut held = Vec::new();
    let mut refused = None;
    for owner in 0..OWNERS {
        let open = open_fh(ACCESS_BOTH, 0, &owner.to_be_bytes())?;
        let reply = f.at(&mut p, Place::Child(b"item"), &open)?;
        if reply.status != 0 {
            refused = Some((owner, reply.status));
            break;
        }
        held.push(reply.stateid()?);
    }
    let (owner, status) = refused.ok_or(BAD_XDR)?;
    assert_eq!(status, DELAY.0, "open {owner}");
    assert!(owner > 64, "the floor served {owner} opens");
    let first = *held.first().ok_or(BAD_XDR)?;
    let lock = lock_new(first, b"l", WRITE_LT, 0, 0, 10)?;
    let locked = f.at(&mut p, Place::Child(b"item"), &lock)?;
    assert_eq!(locked.status, DELAY.0, "a new lock-owner is new state");
    for &stateid in &held {
        let closed = f.at(&mut p, Place::Child(b"item"), &close(stateid))?;
        assert_eq!(closed.status, 0, "CLOSE");
    }
    let open = open_fh(ACCESS_BOTH, 0, &owner.to_be_bytes())?;
    let reply = f.at(&mut p, Place::Child(b"item"), &open)?;
    assert_eq!(reply.status, 0, "the retry, with room again");
    Ok(())
}

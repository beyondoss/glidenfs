//! Client records and the principal that owns them (RFC 8881 §18.35.4 cases 3, 4, 7, 8 and 9, §18.36.4
//! "Unsuccessful Confirmation"). Alice and bob each hold a Kerberos context on one connection, so a
//! client ID of one is presented by the other over the same transport and only the principal differs. The
//! outcome each row requires lives in verify/evidence/remainder.toml and is decided by
//! verify/duvet/rowev.py from the capture, never here. See verify/EVIDENCE.md "Two principals".
use super::super::evidence::{Recorder, create_session, ops};
use super::super::identity_rows::{
    ALICE_CONTEXT, BOB, BOB_CONTEXT, OP_DESTROY_SESSION, OP_EXCHANGE_ID, client_of, session_of,
    still_serving,
};
use super::super::integrity::PRINCIPAL as ALICE;
use super::super::*;
use super::{CSESS6, CSESS9, EID5A, EID5C, EID5E, EID5G, EID6A, EID6C, EID6E, EID6G, Rows};
use std::fs::File;
use std::path::Path;

/// `EXCHGID4_FLAG_UPD_CONFIRMED_REC_A` (RFC 8881 §18.35.3).
const UPDATE_CONFIRMED: u32 = 0x4000_0000;
/// Mixed into the nonce so no scenario sees another's client record.
const SALT: u64 = 0x9a1c_0000;
/// The two verifiers a scenario's principals present.
const FIRST_VERIFIER: u64 = 1;
const OTHER_VERIFIER: u64 = 2;

/// EXCHANGE_ID for `owner` presenting `verifier` with `flags`.
fn exchange(owner: u64, verifier: u64, flags: u32) -> Result<Call> {
    let mut call = ops(&[OP_EXCHANGE_ID]);
    call.quad(verifier);
    call.opaque(format!("rows-{owner}").as_bytes())?;
    call.words(&[flags, 0, 0]);
    Ok(call)
}

fn destroy(session: &Id) -> Call {
    let mut call = ops(&[OP_DESTROY_SESSION]);
    call.0.extend_from_slice(session);
    call
}

/// What one scenario does with bob's verifier and which rows it answers.
#[derive(Clone, Copy)]
struct Scenario {
    /// Distinguishes the owner from every other scenario's.
    number: u64,
    rows: Rows<'static>,
    /// Bob presents alice's verifier instead of a new one.
    same_verifier: bool,
}

struct Scene<'a, 'b> {
    rec: &'a mut Recorder<'b>,
    nonce: u64,
}

impl Scene<'_, '_> {
    fn owner(&self, scenario: Scenario) -> u64 {
        self.nonce ^ SALT ^ scenario.number
    }

    fn bob_verifier(&self, scenario: Scenario) -> u64 {
        if scenario.same_verifier {
            FIRST_VERIFIER
        } else {
            OTHER_VERIFIER
        }
    }

    fn call(
        &mut self,
        who: usize,
        (step, rows): (&'static str, Rows<'_>),
        (operations, request): (u32, &Call),
    ) -> Result<Vec<u8>> {
        self.rec.as_principal(who);
        Ok(self.rec.call(step, rows, operations, request)?.reply)
    }

    /// Alice's unconfirmed client for `scenario`: its client ID and first CREATE_SESSION sequence.
    fn unconfirmed(&mut self, scenario: Scenario, step: &'static str) -> Result<(u64, u32)> {
        let request = exchange(self.owner(scenario), FIRST_VERIFIER, 0)?;
        let reply = self.call(ALICE_CONTEXT, (step, scenario.rows), (1, &request))?;
        client_of(step, &reply)
    }

    /// Alice's confirmed client with its only session.
    fn confirmed(&mut self, scenario: Scenario, step: &'static str) -> Result<(u64, u32, Id)> {
        let (client, first) = self.unconfirmed(scenario, step)?;
        let reply = self.call(
            ALICE_CONTEXT,
            ("alice-create-session", &[]),
            (1, &create_session(client, first)),
        )?;
        Ok((client, first, session_of("alice-create-session", &reply)?))
    }

    /// Bob's EXCHANGE_ID for alice's owner with `flags`.
    fn bob_exchange(
        &mut self,
        scenario: Scenario,
        step: &'static str,
        flags: u32,
    ) -> Result<Vec<u8>> {
        let request = exchange(self.owner(scenario), self.bob_verifier(scenario), flags)?;
        self.call(BOB_CONTEXT, (step, scenario.rows), (1, &request))
    }
}

/// CSESS9 and CSESS6: bob cannot confirm alice's client ID, however often he asks.
fn confirmation(scene: &mut Scene<'_, '_>) -> Result<()> {
    let first = Scenario {
        number: 1,
        rows: &[],
        same_verifier: true,
    };
    let (client, serial) = scene.unconfirmed(first, "confirmation-alice-exchange-id")?;
    let request = create_session(client, serial);
    scene.call(
        BOB_CONTEXT,
        ("confirmation-bob-create-session", &[CSESS9]),
        (1, &request),
    )?;
    for step in ["confirmation-bob-replay-1", "confirmation-bob-replay-2"] {
        scene.call(BOB_CONTEXT, (step, &[CSESS6]), (1, &request))?;
    }
    Ok(())
}

/// EID5a, EID5c (case 4): bob's EXCHANGE_ID replaces alice's unconfirmed record with a new client ID.
fn replacement(scene: &mut Scene<'_, '_>, scenario: Scenario) -> Result<()> {
    scene.unconfirmed(scenario, "replacement-alice-exchange-id")?;
    scene.bob_exchange(scenario, "replacement-bob-exchange-id", 0)?;
    Ok(())
}

/// EID5e, EID5g (case 3): alice's confirmed client holds no state, so bob's EXCHANGE_ID replaces it and
/// alice's client ID is no longer known.
fn collision(scene: &mut Scene<'_, '_>, scenario: Scenario) -> Result<()> {
    let (client, serial, session) = scene.confirmed(scenario, "collision-alice-exchange-id")?;
    scene.call(
        ALICE_CONTEXT,
        ("alice-destroy-session", &[]),
        (1, &destroy(&session)),
    )?;
    scene.bob_exchange(scenario, "collision-bob-exchange-id", 0)?;
    scene.call(
        ALICE_CONTEXT,
        ("collision-alice-create-session-old", scenario.rows),
        (1, &create_session(client, serial.wrapping_add(1))),
    )?;
    Ok(())
}

/// EID6a, EID6c (case 7) and EID6e, EID6g (cases 8 and 9): bob updates a record that is unconfirmed, or
/// confirmed with another verifier or another principal; alice's confirmed client is left intact.
fn update(scene: &mut Scene<'_, '_>, scenario: Scenario, confirmed: bool) -> Result<()> {
    let session = if confirmed {
        Some(scene.confirmed(scenario, "update-alice-exchange-id")?.2)
    } else {
        scene.unconfirmed(scenario, "update-alice-exchange-id")?;
        None
    };
    scene.bob_exchange(scenario, "update-bob-exchange-id", UPDATE_CONFIRMED)?;
    if let Some(session) = session {
        scene.call(
            ALICE_CONTEXT,
            ("update-alice-still-serving", scenario.rows),
            (2, &still_serving(&session, 1)),
        )?;
    }
    Ok(())
}

/// Every principal row of `remainder`, in one case on one connection.
pub(crate) fn check(
    (mut stream, mut capture): (TcpStream, File),
    case: &'static str,
    nonce: u64,
    (peer, build, dir): (Peer, &str, &Path),
) -> Result<()> {
    let mut rec = Recorder::new((&mut stream, &mut capture), case, peer, build);
    rec.sign(&[ALICE, BOB])?;
    let mut scene = Scene {
        rec: &mut rec,
        nonce,
    };
    let scenario = |number, rows, same_verifier| Scenario {
        number,
        rows,
        same_verifier,
    };
    confirmation(&mut scene)?;
    replacement(&mut scene, scenario(2, &[EID5A], false))?;
    replacement(&mut scene, scenario(3, &[EID5C], true))?;
    collision(&mut scene, scenario(4, &[EID5E], false))?;
    collision(&mut scene, scenario(5, &[EID5G], true))?;
    update(&mut scene, scenario(6, &[EID6A], false), false)?;
    update(&mut scene, scenario(7, &[EID6C], true), false)?;
    update(&mut scene, scenario(8, &[EID6E], false), true)?;
    update(&mut scene, scenario(9, &[EID6G], true), true)?;
    rec.finish(dir)
}

//! Principal binding through COMPOUND (RFC 8881 sections 18.35.4, 18.36.4 and
//! 18.50.3, isolation M3). Two authenticated principals act on one export:
//! each call is dispatched with the caller the admission kernel would have
//! issued. Replaces the unit tests of `session/principals.rs`; the same
//! scenarios and row ids, now over the wire.
use super::*;
use crate::status::{
    BAD_SESSION, CLID_INUSE, CLIENTID_BUSY, IO, NOT_SAME, PERM, STALE_CLIENT, WRONG_CRED,
};
use glidenfs_kernels::admission::Principal;

const OP_EXCHANGE_ID: u32 = 42;
const OP_CREATE_SESSION: u32 = 43;
const OP_DESTROY_SESSION: u32 = 44;
const OP_DESTROY_CLIENTID: u32 = 57;
/// EXCHGID4_FLAG_UPDATE_CONFIRMED_REC_A (RFC 8881 18.35.3).
const UPDATE: u32 = 0x4000_0000;
const OK: u32 = 0;

/// One RPC connection, authenticated as one principal.
pub(super) struct Who(Bindings);

#[allow(clippy::field_reassign_with_default)] // `fore` is private to session
pub(super) fn who(name: &str) -> Who {
    let mut bindings = Bindings::default();
    bindings.principal = Some(std::sync::Arc::new(Principal::Gss(
        format!("{name}@GLIDENFS.TEST").into_bytes(),
    )));
    Who(bindings)
}

/// A connection with no authenticated principal, like the unit-test default.
pub(super) fn anonymous() -> Who {
    Who(Bindings::default())
}

impl Fixture {
    /// One operation as the whole COMPOUND, as `by`: the COMPOUND status and
    /// the reply body after the opcode and its status.
    pub(super) fn solo(&self, by: &mut Who, op: u32, args: &Output) -> Result<(u32, Vec<u8>)> {
        let mut request = Output::default();
        request.words(&[0, 1, 1, op]);
        request.0.extend_from_slice(&args.0);
        let mut out = Output::default();
        out.words(&[0, 1, 1, 0, 0, 0, 0]);
        compound(
            &mut Input(&request.0),
            &mut out,
            &self.export,
            &mut Call::new(request.0.len() + 64, &mut by.0),
        )?;
        let mut x = Input(&out.0);
        x.take(28)?;
        let status = x.word()?;
        x.opaque(1024)?;
        let count = x.word()?;
        let body = if count == 0 {
            Vec::new()
        } else {
            x.take(8)?;
            x.0.to_vec()
        };
        Ok((status, body))
    }

    /// RECLAIM_COMPLETE (§18.51.3) as `by`, the first request on the slot.
    pub(super) fn reclaim_complete_as(&self, by: &mut Who, session: [u8; 16]) -> Result<u32> {
        let mut request = Output::default();
        request.words(&[0, 1, 2, 53]);
        request.0.extend_from_slice(&session);
        request.words(&[1, 0, 0, 0, 58, 0]);
        let mut out = Output::default();
        compound(
            &mut Input(&request.0),
            &mut out,
            &self.export,
            &mut Call::new(request.0.len() + 64, &mut by.0),
        )?;
        Ok(Input(&out.0).word()?)
    }

    /// EXCHANGE_ID: (status, client id).
    pub(super) fn exchange_as(
        &self,
        by: &mut Who,
        owner: &[u8],
        verifier: u64,
        flags: u32,
    ) -> Result<(u32, u64)> {
        let (status, client, _) = self.exchange_flags_as(by, owner, verifier, flags)?;
        Ok((status, client))
    }

    /// EXCHANGE_ID: (status, client id, eir_flags).
    pub(super) fn exchange_flags_as(
        &self,
        by: &mut Who,
        owner: &[u8],
        verifier: u64,
        flags: u32,
    ) -> Result<(u32, u64, u32)> {
        let mut arg = Output::default();
        arg.quad(verifier);
        arg.opaque(owner)?;
        arg.words(&[flags, 0, 0]);
        let (status, body) = self.solo(by, OP_EXCHANGE_ID, &arg)?;
        if status != OK {
            return Ok((status, 0, 0));
        }
        let mut x = Input(&body);
        let client = x.quad()?;
        x.word()?; // eir_sequenceid
        Ok((status, client, x.word()?))
    }

    /// CREATE_SESSION with one slot: (status, session id).
    pub(super) fn create_as(&self, by: &mut Who, client: u64, seq: u32) -> Result<(u32, [u8; 16])> {
        self.create_slots_as(by, client, seq, 1)
    }

    /// CREATE_SESSION asking for `slots` slots on both channels.
    pub(super) fn create_slots_as(
        &self,
        by: &mut Who,
        client: u64,
        seq: u32,
        slots: u32,
    ) -> Result<(u32, [u8; 16])> {
        let mut arg = Output::default();
        arg.quad(client);
        arg.words(&[seq, 0]);
        for _ in 0..2 {
            arg.words(&[0, 8192, 256, 256, 16, slots, 0]);
        }
        arg.words(&[0, 0]);
        let (status, body) = self.solo(by, OP_CREATE_SESSION, &arg)?;
        let session = if status == OK {
            Input(&body).fixed()?
        } else {
            [0; 16]
        };
        Ok((status, session))
    }

    pub(super) fn destroy_client_as(&self, by: &mut Who, client: u64) -> Result<u32> {
        let mut arg = Output::default();
        arg.quad(client);
        Ok(self.solo(by, OP_DESTROY_CLIENTID, &arg)?.0)
    }

    /// DESTROY_SESSION on the connection that created the session.
    pub(super) fn destroy_session_as(&self, by: &mut Who, session: [u8; 16]) -> Result<u32> {
        let mut arg = Output::default();
        arg.0.extend_from_slice(&session);
        Ok(self.solo(by, OP_DESTROY_SESSION, &arg)?.0)
    }

    /// A confirmed client of `by` with one live session.
    pub(super) fn confirmed_as(&self, by: &mut Who, owner: &[u8]) -> Result<(u64, [u8; 16])> {
        let (status, client) = self.exchange_as(by, owner, 1, 0)?;
        assert_eq!(status, OK);
        let (status, session) = self.create_as(by, client, 1)?;
        assert_eq!(status, OK);
        Ok((client, session))
    }

    /// Whether `session` still answers SEQUENCE.
    pub(super) fn answers(&self, session: [u8; 16], serial: u32) -> Result<u32> {
        let mut x = Output::default();
        x.words(&[0, 1, 1, 53]);
        x.0.extend_from_slice(&session);
        x.words(&[serial, 0, 0, 0]);
        self.outcome(&x).map(|(status, _)| status)
    }
}

/// T3.1 / 18.35.4 case 3: "the server MUST NOT allow a different principal
/// to replace a client ID that has state"; B naming A's owner while A has a
/// live session gets NFS4ERR_CLID_INUSE, and A is untouched. T3.6 / case 2
/// and 5: A is never locked out: a retry returns its id, a new verifier makes
/// a new record and A can still add a session with the old one.
#[test]
fn t3_1_another_principal_cannot_replace_a_client_with_live_state() -> Result<()> {
    let f = Fixture::new()?;
    let (mut alice, mut bob) = (who("alice"), who("bob"));
    let (client, session) = f.confirmed_as(&mut alice, b"owner")?;
    for verifier in [1, 2] {
        assert_eq!(
            f.exchange_as(&mut bob, b"owner", verifier, 0)?.0,
            CLID_INUSE.0,
            "verifier {verifier}"
        );
    }
    assert_eq!(f.answers(session, 1)?, OK, "A's session untouched");
    assert_eq!(f.exchange_as(&mut alice, b"owner", 1, 0)?, (OK, client));
    // §2.4.3 (audit row CL27): the same verifier "MUST NOT delete state".
    assert_eq!(f.answers(session, 2)?, OK, "the session outlives the retry");
    let (status, restarted) = f.exchange_as(&mut alice, b"owner", 2, 0)?;
    assert_eq!(status, OK);
    assert_ne!(restarted, client);
    assert_eq!(f.create_as(&mut alice, client, 2)?.0, OK);
    Ok(())
}

/// T3.2 / 18.35.4 cases 8 and 9 (EID6e, EID6g): an update by another
/// principal is NFS4ERR_PERM and a wrong verifier is NFS4ERR_NOT_SAME; the
/// same principal's update (case 6) changes nothing.
#[test]
fn t3_2_update_by_another_principal_is_perm_and_a_wrong_verifier_is_not_same() -> Result<()> {
    let f = Fixture::new()?;
    let (mut alice, mut bob) = (who("alice"), who("bob"));
    let (client, _) = f.confirmed_as(&mut alice, b"owner")?;
    assert_eq!(f.exchange_as(&mut bob, b"owner", 1, UPDATE)?.0, PERM.0);
    assert_eq!(f.exchange_as(&mut bob, b"owner", 9, UPDATE)?.0, NOT_SAME.0);
    assert_eq!(
        f.exchange_as(&mut alice, b"owner", 1, UPDATE)?,
        (OK, client)
    );
    assert_eq!(
        f.exchange_as(&mut alice, b"owner", 9, UPDATE)?.0,
        NOT_SAME.0
    );
    Ok(())
}

/// T3.3 / CSESS9, CSESS6: B cannot confirm A's pending client id, twice the
/// same error; A confirms it. T3.4: a client id disclosed by LOCK4denied is
/// not authority: B cannot create a session on A's confirmed client either,
/// at any sequence, and so cannot replay A's cached CREATE_SESSION.
#[test]
fn t3_3_another_principal_cannot_confirm_or_create_on_a_client_id() -> Result<()> {
    let f = Fixture::new()?;
    let (mut alice, mut bob) = (who("alice"), who("bob"));
    let (status, pending) = f.exchange_as(&mut alice, b"pending", 1, 0)?;
    assert_eq!(status, OK);
    for _ in 0..2 {
        assert_eq!(f.create_as(&mut bob, pending, 1)?.0, CLID_INUSE.0);
    }
    assert_eq!(f.create_as(&mut alice, pending, 1)?.0, OK);

    let (client, session) = f.confirmed_as(&mut alice, b"owner")?;
    for seq in [1, 2] {
        assert_eq!(f.create_as(&mut bob, client, seq)?.0, CLID_INUSE.0);
    }
    assert_eq!(f.answers(session, 1)?, OK);
    Ok(())
}

/// T3.7 / EID5e, EID5g: with no state left, another principal replaces the
/// record at once and the old client id is stale.
#[test]
fn t3_7_a_stateless_record_is_replaced_by_another_principal() -> Result<()> {
    for verifier in [1, 2] {
        let f = Fixture::new()?;
        let (mut alice, mut bob) = (who("alice"), who("bob"));
        let (client, session) = f.confirmed_as(&mut alice, b"owner")?;
        assert_eq!(f.destroy_session_as(&mut alice, session)?, OK);
        let (status, fresh) = f.exchange_as(&mut bob, b"owner", verifier, 0)?;
        assert_eq!(status, OK);
        assert_ne!(fresh, client);
        assert_eq!(f.create_as(&mut alice, client, 2)?.0, STALE_CLIENT.0);
        assert_eq!(f.create_as(&mut bob, fresh, 1)?.0, OK);
    }
    Ok(())
}

/// T3.7: an expired lease never blocks another principal, even with a
/// session that is still listed; the old session is then BADSESSION.
#[test]
fn t3_7_an_expired_lease_never_blocks_another_principal() -> Result<()> {
    let f = Fixture::new()?;
    f.export.core.freeze_for_test();
    let (mut alice, mut bob) = (who("alice"), who("bob"));
    let (client, session) = f.confirmed_as(&mut alice, b"owner")?;
    // A thousand seconds pass with no request and no sweep.
    f.export.core.step_clock_for_test(1000);
    let (status, fresh) = f.exchange_as(&mut bob, b"owner", 5, 0)?;
    assert_eq!(status, OK);
    assert_ne!(fresh, client);
    assert_eq!(f.answers(session, 1)?, BAD_SESSION.0);
    Ok(())
}

/// TI-15 / RFC 8881 18.50.3 and 15.1.6.4: DESTROY_CLIENTID manipulates
/// state; another principal gets NFS4ERR_WRONG_CRED, busy or not, and the
/// record stays. The owner gets CLIENTID_BUSY while sessions exist and
/// succeeds once none are left; afterwards the id is stale for everyone.
#[test]
fn ti15_another_principal_cannot_destroy_a_client_id() -> Result<()> {
    let f = Fixture::new()?;
    let (mut alice, mut bob) = (who("alice"), who("bob"));
    let (client, session) = f.confirmed_as(&mut alice, b"owner")?;
    assert_eq!(f.destroy_client_as(&mut bob, client)?, WRONG_CRED.0, "busy");
    assert_eq!(f.destroy_client_as(&mut alice, client)?, CLIENTID_BUSY.0);
    assert_eq!(f.destroy_session_as(&mut alice, session)?, OK);
    assert_eq!(f.destroy_client_as(&mut bob, client)?, WRONG_CRED.0, "idle");
    assert_eq!(f.exchange_as(&mut alice, b"owner", 1, 0)?, (OK, client));
    assert_eq!(f.destroy_client_as(&mut alice, client)?, OK);
    assert_eq!(f.destroy_client_as(&mut bob, client)?, STALE_CLIENT.0);
    Ok(())
}

/// CL35. RFC 8881 18.50.3 and the operations rules: a DESTROY_CLIENTID whose
/// recovery-book withdrawal cannot be persisted fails visibly (NFS4ERR_IO),
/// destroys nothing, and a retry never reports success for an unpersisted
/// destroy.
#[test]
fn cl35_a_failed_withdrawal_fails_loudly_and_leaves_the_client() -> Result<()> {
    let mut f = Fixture::new()?;
    let root = f.root.clone();
    f.export.recover_from(&root)?;
    let mut alice = who("alice");
    let (client, session) = f.confirmed_as(&mut alice, b"owner")?;
    assert_eq!(f.reclaim_complete_as(&mut alice, session)?, OK);
    assert_eq!(f.destroy_session_as(&mut alice, session)?, OK);
    // The snapshot is written through this name; a directory there fails the write.
    let obstacle = root.join(".glidenfs-clients.tmp");
    if obstacle.try_exists()? {
        fs::remove_file(&obstacle)?;
    }
    fs::create_dir(&obstacle)?;
    assert_eq!(f.destroy_client_as(&mut alice, client)?, IO.0);
    // An uncertain snapshot stops recovery changes until restart: the retry
    // fails the same way, and the client is still there to be found (a
    // destroy that had happened would answer STALE_CLIENTID).
    fs::remove_dir(&obstacle)?;
    assert_eq!(f.destroy_client_as(&mut alice, client)?, IO.0);
    assert_eq!(f.exchange_as(&mut alice, b"owner", 1, 0)?, (OK, client));
    Ok(())
}

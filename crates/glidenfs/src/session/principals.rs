//! Principal binding (RFC 8881 sections 18.35.4 and 18.36.4, isolation M3).
//! Two principals act on one export. Each case names the scenario or pynfs
//! case it derives from. `mut_principal_ignored` in the kernels crate is the
//! behavior before binding and turns these red.
use super::*;
use crate::status::{
    BAD_SESSION, CLID_INUSE, CLIENTID_BUSY, IO, NOT_SAME, PERM, STALE_CLIENT, WRONG_CRED,
};
use std::time::Duration;

const UPDATE_FLAG: u32 = UPDATE;

fn alice() -> Principal {
    Principal::Gss(b"alice@GLIDENFS.TEST".to_vec())
}
fn bob() -> Principal {
    Principal::Gss(b"bob@GLIDENFS.TEST".to_vec())
}

struct World {
    s: Sessions,
    volume: Volume,
    root: std::path::PathBuf,
}

impl World {
    fn new() -> Result<Self> {
        let root = std::env::temp_dir().join(format!(
            "glidenfs-principals-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&root)?;
        Ok(Self {
            s: Sessions::new()?,
            volume: Volume::new(&root)?,
            root,
        })
    }

    /// The same, with a recovery book persisted under the export root.
    fn recovering() -> Result<Self> {
        let mut w = Self::new()?;
        w.volume.test_grace(&w.root)?;
        Ok(w)
    }

    fn exchange(
        &self,
        who: &Principal,
        owner: &[u8],
        verifier: u64,
        flags: u32,
    ) -> Result<ClientId> {
        let mut arg = Output::default();
        arg.quad(verifier);
        arg.opaque(owner)?;
        arg.words(&[flags, 0, 0]);
        let mut reply = Output::default();
        self.s.exchange_for(
            &ExchangeArgs::decode(&mut Input(&arg.0))?,
            &mut reply,
            Budget::UNLIMITED,
            who,
            Some(&self.volume),
        )?;
        Ok(ClientId(Input(&reply.0).quad()?))
    }

    fn create(
        &self,
        who: &Principal,
        client: ClientId,
        seq: u32,
        bindings: &mut Bindings,
    ) -> Result<SessionId> {
        let mut arg = Output::default();
        arg.quad(client.0);
        arg.words(&[seq, 0]);
        for _ in 0..2 {
            arg.words(&[0, 8192, 256, 256, 16, 1, 0]);
        }
        arg.words(&[0, 0]);
        let mut reply = Output::default();
        self.s.create_for(
            &CreateSessionArgs::decode(&mut Input(&arg.0))?,
            &mut reply,
            &self.volume,
            Budget::UNLIMITED,
            bindings,
            who,
        )?;
        Input(&reply.0).fixed()
    }

    /// A confirmed client of `who` with one live session.
    fn confirmed(&self, who: &Principal, owner: &[u8]) -> Result<(ClientId, SessionId, Bindings)> {
        let client = self.exchange(who, owner, 1, 0)?;
        let mut bindings = Bindings::default();
        let session = self.create(who, client, 1, &mut bindings)?;
        Ok((client, session, bindings))
    }

    fn destroy(&self, session: SessionId, bindings: &Bindings) -> Result<()> {
        let mut arg = Output::default();
        arg.0.extend_from_slice(&session);
        self.s.destroy_session(
            Input(&arg.0).fixed()?,
            None,
            true,
            Budget::UNLIMITED,
            bindings,
        )
    }

    fn destroy_client(&self, who: &Principal, client: ClientId) -> Result<()> {
        let mut arg = Output::default();
        arg.quad(client.0);
        self.s.destroy_client_for(
            ClientId(Input(&arg.0).quad()?),
            &self.volume,
            Budget::UNLIMITED,
            who,
        )
    }

    fn sessions(&self) -> Result<usize> {
        Ok(lock(&self.s.table)?.sessions.len())
    }
}

/// T3.1 / §18.35.4 case 3: B names A's owner while A has a live session.
#[test]
fn another_principal_cannot_replace_a_client_with_live_state() -> Result<()> {
    let w = World::new()?;
    let (client, session, _links) = w.confirmed(&alice(), b"owner")?;
    for verifier in [1, 2] {
        assert_eq!(
            w.exchange(&bob(), b"owner", verifier, 0),
            Err(CLID_INUSE),
            "verifier {verifier}"
        );
    }
    // A's record and session are untouched, and A still reuses its id.
    assert!(w.s.find(session).is_ok());
    assert_eq!(w.exchange(&alice(), b"owner", 1, 0)?, client);
    Ok(())
}

/// T3.2 / §18.35.4 cases 8 and 9 (EID6e, EID6g).
#[test]
fn update_by_another_principal_is_perm_and_a_wrong_verifier_is_not_same() -> Result<()> {
    let w = World::new()?;
    let (client, _session, _links) = w.confirmed(&alice(), b"owner")?;
    assert_eq!(w.exchange(&bob(), b"owner", 1, UPDATE_FLAG), Err(PERM));
    assert_eq!(w.exchange(&bob(), b"owner", 9, UPDATE_FLAG), Err(NOT_SAME));
    // Same principal: the update is allowed (case 6) and changes nothing.
    assert_eq!(w.exchange(&alice(), b"owner", 1, UPDATE_FLAG)?, client);
    assert_eq!(
        w.exchange(&alice(), b"owner", 9, UPDATE_FLAG),
        Err(NOT_SAME)
    );
    Ok(())
}

/// T3.3 / CSESS9, CSESS6: B cannot confirm A's pending client id.
#[test]
fn another_principal_cannot_confirm_a_pending_client() -> Result<()> {
    let w = World::new()?;
    let client = w.exchange(&alice(), b"owner", 1, 0)?;
    let mut links = Bindings::default();
    for _ in 0..2 {
        // The second, identical attempt must give the identical error.
        assert_eq!(w.create(&bob(), client, 1, &mut links), Err(CLID_INUSE));
    }
    assert_eq!(w.sessions()?, 0);
    // A keeps its pending id and confirms it.
    assert!(w.create(&alice(), client, 1, &mut links).is_ok());
    Ok(())
}

/// T3.4: a client id learned from LOCK4denied is not authority. B also
/// cannot replay A's cached CREATE_SESSION to learn A's session id.
#[test]
fn a_disclosed_client_id_creates_no_session_and_replays_nothing() -> Result<()> {
    let w = World::new()?;
    let (client, session, _links) = w.confirmed(&alice(), b"owner")?;
    let mut links = Bindings::default();
    for seq in [1, 2] {
        assert_eq!(w.create(&bob(), client, seq, &mut links), Err(CLID_INUSE));
    }
    assert_eq!(w.sessions()?, 1);
    assert!(w.s.find(session).is_ok());
    Ok(())
}

/// T3.6: no self-lockout. A restarts, retries and adds sessions.
#[test]
fn the_owner_is_never_locked_out() -> Result<()> {
    let w = World::new()?;
    let (client, _session, mut links) = w.confirmed(&alice(), b"owner")?;
    assert_eq!(w.exchange(&alice(), b"owner", 1, 0)?, client); // case 2
    let restarted = w.exchange(&alice(), b"owner", 2, 0)?; // case 5
    assert_ne!(restarted, client);
    assert!(w.create(&alice(), client, 2, &mut links).is_ok());
    Ok(())
}

/// T3.7 / EID5e, EID5g: with no state left, another principal replaces the
/// record at once, and the old client id is stale.
#[test]
fn a_stateless_record_is_replaced_by_another_principal() -> Result<()> {
    for verifier in [1, 2] {
        let w = World::new()?;
        let (client, session, links) = w.confirmed(&alice(), b"owner")?;
        w.destroy(session, &links)?;
        let fresh = w.exchange(&bob(), b"owner", verifier, 0)?;
        assert_ne!(fresh, client);
        let mut other = Bindings::default();
        assert_eq!(w.create(&alice(), client, 2, &mut other), Err(STALE_CLIENT));
        assert!(w.create(&bob(), fresh, 1, &mut other).is_ok());
    }
    Ok(())
}

/// T3.7: an expired lease never blocks another principal, even with a
/// session that is still listed.
#[test]
fn an_expired_lease_never_blocks_another_principal() -> Result<()> {
    let w = World::new()?;
    let (client, session, _links) = w.confirmed(&alice(), b"owner")?;
    {
        let table = lock(&w.s.table)?;
        let record = table.clients.get(&client).ok_or(STALE_CLIENT)?;
        *lock(&record.last_renewal)? = Instant::now() - Duration::from_secs(1000);
    }
    let fresh = w.exchange(&bob(), b"owner", 5, 0)?;
    assert_ne!(fresh, client);
    assert_eq!(w.s.find(session).map(|_| ()), Err(BAD_SESSION));
    Ok(())
}

/// TI-15 / RFC 8881 18.50.3 and 15.1.6.4: DESTROY_CLIENTID is an operation
/// that manipulates state; another principal gets NFS4ERR_WRONG_CRED, busy
/// or not, and the record stays intact. The owner still gets CLIENTID_BUSY
/// while sessions exist and succeeds once none are left.
#[test]
fn another_principal_cannot_destroy_a_client_id() -> Result<()> {
    let w = World::new()?;
    let (client, session, links) = w.confirmed(&alice(), b"owner")?;
    assert_eq!(w.destroy_client(&bob(), client), Err(WRONG_CRED), "busy");
    assert_eq!(w.destroy_client(&alice(), client), Err(CLIENTID_BUSY));
    w.destroy(session, &links)?;
    assert_eq!(w.destroy_client(&bob(), client), Err(WRONG_CRED), "idle");
    assert_eq!(w.exchange(&alice(), b"owner", 1, 0)?, client);
    assert_eq!(w.destroy_client(&alice(), client), Ok(()));
    assert_eq!(w.destroy_client(&bob(), client), Err(STALE_CLIENT));
    Ok(())
}

/// CL35. RFC 8881 18.50.3 and the operations rules: a DESTROY_CLIENTID whose
/// recovery-book withdrawal cannot be persisted fails visibly (IO), destroys
/// nothing, and a retry never reports success for an unpersisted destroy.
#[test]
fn a_failed_withdrawal_fails_loudly_and_leaves_the_client() -> Result<()> {
    let w = World::recovering()?;
    let (client, session, links) = w.confirmed(&alice(), b"owner")?;
    w.volume.complete(client)?;
    w.destroy(session, &links)?;
    // The snapshot is written through this name; a directory there fails the write.
    let obstacle = w.root.join(".glidenfs-clients.tmp");
    std::fs::create_dir(&obstacle)?;
    assert_eq!(w.destroy_client(&alice(), client), Err(IO));
    assert!(lock(&w.s.table)?.clients.contains_key(&client), "kept");
    // An uncertain snapshot stops recovery changes until restart: the retry
    // fails the same way and never reports a destroy that was not persisted.
    std::fs::remove_dir(&obstacle)?;
    assert_eq!(w.destroy_client(&alice(), client), Err(IO));
    assert!(
        lock(&w.s.table)?.clients.contains_key(&client),
        "still kept"
    );
    Ok(())
}

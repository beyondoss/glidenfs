//! Independent tests for the session rows of `verify/audit/io-recovery.md`
//! (SS-02, SS-03, SS-04, SS-09). A new `Sessions` is the registry of a
//! restarted server: it holds nothing from before.
use super::*;
use crate::status::{BAD_SESSION, STALE_CLIENT};

fn volume() -> Result<(Volume, std::path::PathBuf)> {
    let dir = std::env::temp_dir().join(format!("glidenfs-ss-{:x}", u64::from_be_bytes(random()?)));
    std::fs::create_dir(&dir)?;
    Ok((Volume::new(&dir)?, dir))
}

fn exchange(s: &Sessions, owner: &[u8]) -> Result<ClientId> {
    let mut arg = Output::default();
    arg.quad(1);
    arg.opaque(owner)?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    s.exchange(&mut Input(&arg.0), &mut reply, Budget::UNLIMITED)?;
    Ok(ClientId(Input(&reply.0).quad()?))
}

fn create(s: &Sessions, v: &Volume, client: ClientId) -> Result<SessionId> {
    let mut arg = Output::default();
    arg.quad(client.0);
    arg.words(&[1, 0]);
    for _ in 0..2 {
        arg.words(&[0, 8192, 8192, 8192, 16, 1, 0]);
    }
    arg.words(&[0, 1, 0]);
    let mut reply = Output::default();
    s.create(
        &mut Input(&arg.0),
        &mut reply,
        v,
        Budget::UNLIMITED,
        &mut Bindings::default(),
    )?;
    Input(&reply.0).fixed()
}

// RFC 8881 8.4.2 (3) and 8.5: after a restart the client id of the previous
// instance is invalid: CREATE_SESSION, DESTROY_CLIENTID and SEQUENCE with the
// old identifiers return STALE_CLIENTID (10022) and BADSESSION (10052).
#[test]
fn identifiers_of_a_previous_instance_are_stale() -> Result<()> {
    let (v, dir) = volume()?;
    let before = Sessions::new()?;
    let client = exchange(&before, b"owner")?;
    let session = create(&before, &v, client)?;
    let after = Sessions::new()?;
    assert_eq!(create(&after, &v, client).err(), Some(STALE_CLIENT));
    for unknown in [ClientId(0), ClientId(u64::MAX)] {
        assert_eq!(create(&after, &v, unknown).err(), Some(STALE_CLIENT));
    }
    let mut arg = Output::default();
    arg.quad(client.0);
    assert_eq!(
        after
            .destroy_client(&mut Input(&arg.0), &v, Budget::UNLIMITED)
            .err(),
        Some(STALE_CLIENT)
    );
    assert_eq!(after.find(session).err(), Some(BAD_SESSION));
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

// RFC 8881 8.4.2 and 2.4: identifiers are not reused across server
// instances, or a stale client would silently adopt a stranger's state.
// 64 restarts of the same owner and verifier yield 64 distinct identifiers.
#[test]
fn identifiers_differ_across_instances() -> Result<()> {
    let (v, dir) = volume()?;
    let mut clients = std::collections::HashSet::new();
    let mut sessions = std::collections::HashSet::new();
    for _ in 0..64 {
        let s = Sessions::new()?;
        let client = exchange(&s, b"owner")?;
        assert!(clients.insert(client.0));
        assert!(sessions.insert(create(&s, &v, client)?));
    }
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

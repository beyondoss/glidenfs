//! Row D-08 of `verify/audit/io-recovery.md`: a real writeback failure, on the
//! ext4 fixture of `volume/ext4.rs` whose backing tmpfs is full (the kernel
//! reports EIO for the page it cannot write), driven through COMPOUND. The
//! expectation comes from the RFC 8881 text quoted at the test, never from
//! what the code returns.
use super::*;
use crate::session::ClientId;
use crate::status::IO;
use crate::volume::ext4::Ext4;

const OP_WRITE: u32 = 38;
const OP_COMMIT: u32 = 5;
const UNSTABLE4: u32 = 0;
/// The bytes of one WRITE: a page, so each owner's write has a page to flush.
const CHUNK: u32 = 4096;
/// Request and response limits of the sessions: room for one WRITE.
const CHANNEL: (u32, u32) = (16384, 512);
/// OPEN of "item" for read and write, no create, CLAIM_NULL.
const OPEN_EXISTING: &[u32] = &[0, 0];

/// A client with a session on the export, and the next sequence id of its slot.
struct Owner {
    session: [u8; 16],
    serial: u32,
}

impl Owner {
    fn new(f: &Fixture) -> Result<Self> {
        let (session, client): ([u8; 16], ClientId) = f.sized_session(256, CHANNEL.0, CHANNEL.1)?;
        f.export.volume.complete(client)?;
        Ok(Self { session, serial: 1 })
    }

    /// The status of the COMPOUND and the results after SEQUENCE.
    fn call(&mut self, f: &Fixture, request: &Output) -> Result<(u32, Vec<u8>)> {
        self.serial += 1;
        let out = f.dispatch(request)?;
        let mut x = Input(&out.0);
        x.take(28)?;
        let status = x.word()?;
        x.opaque(1024)?;
        x.word()?;
        x.take(44)?; // SEQUENCE
        Ok((status, x.0.to_vec()))
    }

    /// OPEN "item" (read and write); the stateid.
    fn open(&mut self, f: &Fixture, create: bool) -> Result<[u32; 4]> {
        let how = if create { CREATE_NULL } else { OPEN_EXISTING };
        let request = open_in(f, self.session, self.serial, how, b"item")?;
        let (status, tail) = self.call(f, &request)?;
        assert_eq!(status, 0, "OPEN");
        let mut x = Input(&tail);
        x.take(24)?;
        Ok([x.word()?, x.word()?, x.word()?, x.word()?])
    }

    /// The operations after LOOKUP "item".
    fn on_item(&mut self, f: &Fixture, op: &[u32]) -> Result<(u32, Vec<u8>)> {
        let request = f.steps(
            self.session,
            self.serial,
            &[PUTROOTFH, LOOKUP_V000, LOOKUP_ITEM, op],
        )?;
        self.call(f, &request)
    }

    /// WRITE UNSTABLE of one page at page `page` under `id`.
    fn write(&mut self, f: &Fixture, id: [u32; 4], page: u32) -> Result<(u32, Vec<u8>)> {
        let mut op = vec![OP_WRITE];
        op.extend(id);
        op.extend([0, page * CHUNK, UNSTABLE4, CHUNK]);
        op.extend((0..CHUNK / 4).map(|_| 0x5a5a_5a5a));
        self.on_item(f, &op)
    }

    /// COMMIT of the whole file.
    fn commit(&mut self, f: &Fixture) -> Result<(u32, Vec<u8>)> {
        self.on_item(f, &[OP_COMMIT, 0, 0, 0])
    }
}

/// The write verifier ending a successful WRITE or COMMIT result.
fn verifier(status: u32, tail: &[u8]) -> Option<[u8; 8]> {
    let n = tail.len().checked_sub(8)?;
    (status == 0).then(|| tail.get(n..)?.try_into().ok())?
}

// RFC 8881 §18.3.3: COMMIT "forces or flushes uncommitted, modified data to
// stable storage for the file specified by the current filehandle", and §18.3.4:
// "any metadata associated with the file must be flushed to stable storage
// before returning". §18.3.3 on the reply: "When a response is returned from
// either a WRITE or a COMMIT operation and it contains a write verifier that
// differs from that previously returned by the server, the client will need to
// retransmit all of the buffers containing uncommitted data to the server." So
// when the flush fails, a COMMIT either returns an error or returns a verifier
// different from the one the WRITE returned; it never returns success with the
// same verifier while the data is lost. Two owners hold compatible OPENs of one
// file and share its descriptor; one owner's COMMIT consumes the kernel's error
// report for that file, and the other owner's COMMIT must not take that for
// success (the row's hazard). Control: the same sequence succeeds on the same
// file system before it is full, so the failure comes from the lost space and
// nothing else.
#[test]
fn a_failed_flush_never_commits_for_either_of_two_owners() -> Result<()> {
    let ext4 = Ext4::on_small_backing()?;
    let scratch =
        std::env::temp_dir().join(format!("glidenfs-d08-{:x}", u64::from_be_bytes(random()?)));
    fs::create_dir(&scratch)?;
    let f = Fixture {
        root: scratch,
        export: Export {
            sessions: Sessions::new()?,
            volume: ext4.attach()?,
        },
    };
    let (mut a, mut b) = (Owner::new(&f)?, Owner::new(&f)?);
    let (id_a, id_b) = (a.open(&f, true)?, b.open(&f, false)?);

    // Control: with space, both owners write and commit and the verifier holds.
    let (status, tail) = a.write(&f, id_a, 0)?;
    let stable = verifier(status, &tail).ok_or(IO)?;
    let (status, tail) = b.write(&f, id_b, 1)?;
    assert_eq!(verifier(status, &tail), Some(stable));
    for owner in [&mut a, &mut b] {
        let (status, tail) = owner.commit(&f)?;
        assert_eq!(verifier(status, &tail), Some(stable), "control COMMIT");
    }

    ext4.exhaust_backing()?;
    // Both owners write before either commits, so the second owner's data was
    // lost in the flush the first owner's COMMIT ran. An UNSTABLE WRITE only
    // reaches the page cache, so it may succeed; if it fails, it is an I/O error.
    for (owner, id, page) in [(&mut a, id_a, 2), (&mut b, id_b, 3)] {
        let (status, _) = owner.write(&f, id, page)?;
        assert!(status == 0 || status == IO.0, "WRITE status {status}");
    }
    let mut commits = Vec::new();
    for owner in [&mut a, &mut b] {
        let (status, tail) = owner.commit(&f)?;
        commits.push((status, verifier(status, &tail)));
    }
    // Neither owner's COMMIT succeeds with the verifier the WRITEs returned.
    for (status, seen) in &commits {
        assert!(
            *status != 0 || seen.is_some_and(|v| v != stable),
            "an owner was told the data is stable: {commits:?}"
        );
    }
    // The fixture really failed: a COMMIT reported the kernel's error.
    assert!(
        commits.iter().any(|(status, _)| *status == IO.0),
        "no COMMIT reported the real EIO: {commits:?}"
    );
    Ok(())
}

// RFC 8881 §18.3.3: a flush that fails must not look like a success. Flushing
// a whole file system (the fallback for an object `fsync` cannot reach) on a
// file system that can no longer write must fail, and the failure is reported
// ("recovery required") for the operator.
#[test]
fn a_failed_file_system_flush_is_an_error_and_is_reported() -> Result<()> {
    let ext4 = Ext4::on_small_backing()?;
    let volume = ext4.attach()?;
    ext4.exhaust_backing()?;
    let before = crate::server::reported();
    assert!(volume.dirty_and_sync_export_for_test().is_err());
    assert_eq!(crate::server::reported(), before + 1);
    Ok(())
}

//! COMPOUND-level tests for the volume's operation rows (state, locks, I/O,
//! namespace). Each call is a real COMPOUND through the dispatcher: SEQUENCE,
//! PUTROOTFH, LOOKUP v000 (the export), an optional LOOKUP of one name, then
//! the operation under test. Every expectation is quoted from RFC 8881 at the
//! test; the server's behaviour was not consulted.
use super::*;

mod absent;
mod attrs;
mod deep;
mod escape;
mod faults;
mod fenced;
mod forged;
mod free;
mod handles;
mod io;
mod isolation;
mod locks;
mod lockwire;
mod machine;
mod matrix;
mod names;
mod namespace;
mod open;
mod persist;
mod publication;
mod reclaim;
mod refusals;
mod rfc_fx;
mod rfc_li;
mod rows;
mod staged;
mod state;
mod state_rows;
mod writeback_wire;

/// Where the current filehandle points when the operation under test runs.
#[derive(Clone, Copy)]
pub(super) enum Place<'a> {
    /// No current filehandle: SEQUENCE and the operation alone.
    Nothing,
    /// The pseudo-root (PUTROOTFH).
    Pseudo,
    /// The export root.
    Root,
    /// A child of the export root, by name.
    Child(&'a [u8]),
    /// A filehandle from an earlier GETFH.
    Handle(&'a [u8]),
}

pub(super) type Stateid = [u32; 4];

pub(super) const ANONYMOUS: Stateid = [0; 4];
pub(super) const BYPASS: Stateid = [u32::MAX; 4];
pub(super) const OP_GETATTR: u32 = 9;
pub(super) const OP_CLOSE: u32 = 4;
pub(super) const OP_COMMIT: u32 = 5;
pub(super) const OP_LOCK: u32 = 12;
pub(super) const OP_LOCKT: u32 = 13;
pub(super) const OP_LOCKU: u32 = 14;
pub(super) const OP_OPEN: u32 = 18;
pub(super) const OP_OPEN_DOWNGRADE: u32 = 21;
pub(super) const OP_READ: u32 = 25;
pub(super) const OP_SETATTR: u32 = 34;
pub(super) const OP_WRITE: u32 = 38;
pub(super) const OP_FREE_STATEID: u32 = 45;
pub(super) const OP_TEST_STATEID: u32 = 55;
/// OPEN4_NOCREATE, CLAIM_FH.
pub(super) const CLAIM_FH: &[u32] = &[0, 4];
/// OPEN4_NOCREATE, CLAIM_PREVIOUS, no delegation.
pub(super) const CLAIM_PREVIOUS: &[u32] = &[0, 1, 0];
/// WRITE_LT, the exclusive byte-range lock type.
pub(super) const WRITE_LT: u32 = 2;

/// One client's session.
pub(super) struct Peer {
    session: [u8; 16],
    serial: u32,
}

/// The reply of one COMPOUND.
pub(super) struct Reply {
    /// The COMPOUND status: the status of the first failed operation.
    pub(super) status: u32,
    /// The result of the last operation after its (opcode, status) words.
    pub(super) body: Vec<u8>,
    /// The whole reply record, without the record marker.
    pub(super) bytes: usize,
    /// Every result after the setup operations, each with its opcode and
    /// status: the reply of a COMPOUND of several operations under test.
    pub(super) results: Vec<u8>,
}

impl Reply {
    pub(super) fn words(&self) -> Vec<u32> {
        self.body
            .chunks_exact(4)
            .filter_map(|c| c.try_into().ok().map(u32::from_be_bytes))
            .collect()
    }

    /// The stateid every OPEN, LOCK and LOCKU reply begins with.
    pub(super) fn stateid(&self) -> Result<Stateid> {
        let w = self.words();
        match w.get(..4) {
            Some(&[a, b, c, d]) => Ok([a, b, c, d]),
            _ => Err(BAD_XDR),
        }
    }
}

impl Fixture {
    /// A client with a session. `complete` sends its RECLAIM_COMPLETE.
    pub(super) fn caller(&self, complete: bool) -> Result<Peer> {
        self.caller_sized(complete, 8192, 256)
    }

    /// As `peer`, with the session's request and response size limits.
    pub(super) fn caller_sized(&self, complete: bool, request: u32, response: u32) -> Result<Peer> {
        Ok(self.caller_client(complete, request, response)?.0)
    }

    /// As `caller_sized`, with the client id behind the session.
    pub(super) fn caller_client(
        &self,
        complete: bool,
        request: u32,
        response: u32,
    ) -> Result<(Peer, crate::ids::ClientId)> {
        let (session, client) = self.sized_session(256, request, response)?;
        let mut peer = Peer { session, serial: 0 };
        if complete {
            // RECLAIM_COMPLETE (§18.51.3), global.
            let mut done = Output::default();
            done.words(&[58, 0]);
            assert_eq!(self.at(&mut peer, Place::Nothing, &done)?.status, 0);
        }
        Ok((peer, client))
    }

    /// A second session of `client`, as a caller of its own.
    pub(super) fn another_session(&self, client: crate::ids::ClientId) -> Result<Peer> {
        let session = self.create_session(client, 2, 256)?;
        Ok(Peer { session, serial: 0 })
    }

    /// One COMPOUND on `peer`: the export root (or its child `name`) is the
    /// current filehandle, then `op` runs.
    pub(super) fn on(&self, peer: &mut Peer, name: &[u8], op: &Output) -> Result<Reply> {
        let at = if name.is_empty() {
            Place::Root
        } else {
            Place::Child(name)
        };
        self.at(peer, at, op)
    }

    /// One COMPOUND on `peer` whose current filehandle is `place`, then `op`.
    pub(super) fn at(&self, peer: &mut Peer, place: Place<'_>, op: &Output) -> Result<Reply> {
        self.at_all(peer, place, &[op])
    }

    /// As `at`, with several operations after the current filehandle is set:
    /// the status is the first failure, the body the first operation's.
    pub(super) fn at_all(
        &self,
        peer: &mut Peer,
        place: Place<'_>,
        ops: &[&Output],
    ) -> Result<Reply> {
        peer.serial += 1;
        let mut x = self.steps(peer.session, peer.serial, &[PUTROOTFH])?;
        let mut count = 2;
        let mut setup = 1; // PUTROOTFH
        match place {
            Place::Nothing => {
                x.0.truncate(x.0.len() - 4);
                count = 1;
                setup = 0;
            }
            Place::Pseudo => {}
            Place::Root | Place::Child(_) => {
                x.words(&[15, 4, 0x7630_3030]); // LOOKUP v000
                count += 1;
                setup += 1;
            }
            Place::Handle(_) => {}
        }
        match place {
            Place::Child(name) => {
                x.word(15);
                x.opaque(name)?;
                count += 1;
                setup += 1;
            }
            Place::Handle(fh) => {
                // PUTFH replaces the PUTROOTFH just written.
                x.0.truncate(x.0.len() - 4);
                x.word(22);
                x.opaque(fh)?;
            }
            Place::Nothing | Place::Pseudo | Place::Root => {}
        }
        for op in ops {
            x.0.extend_from_slice(&op.0);
        }
        count += u32::try_from(ops.len()).map_err(|_| BAD_XDR)?;
        x.patch(8, count)?;
        let out = self.dispatch(&x)?;
        let mut r = Input(&out.0);
        r.take(28)?;
        let status = r.word()?;
        r.opaque(1024)?;
        if r.word()? == 0 {
            // The COMPOUND did not decode (RFC 8881 16.2.3): no results, and
            // SEQUENCE never ran, so the slot's sequence id is not consumed.
            peer.serial -= 1;
            return Ok(Reply {
                status,
                body: Vec::new(),
                bytes: out.0.len() - 4,
                results: Vec::new(),
            });
        }
        r.word()?; // SEQUENCE
        if r.word()? == 0 {
            r.take(36)?; // session, sequence, slots and status flags
        }
        // Skip the setup results, then the operation's own opcode and status.
        let body = if status == 0 {
            r.0.get(8 * setup + 8..).unwrap_or_default().to_vec()
        } else {
            Vec::new()
        };
        let results = r.0.get(8 * setup..).unwrap_or_default().to_vec();
        Ok(Reply {
            status,
            body,
            bytes: out.0.len() - 4,
            results,
        })
    }

    /// The filehandle of the export's child `name`.
    pub(super) fn handle_of(&self, peer: &mut Peer, name: &[u8]) -> Result<Vec<u8>> {
        let mut getfh = Output::default();
        getfh.word(10);
        let reply = self.expect(peer, name, &getfh, 0, "GETFH")?;
        Ok(Input(&reply.body).opaque(128)?.to_vec())
    }

    /// `on`, requiring the COMPOUND status to be `want`.
    pub(super) fn expect(
        &self,
        peer: &mut Peer,
        name: &[u8],
        op: &Output,
        want: u32,
        why: &str,
    ) -> Result<Reply> {
        let reply = self.on(peer, name, op)?;
        assert_eq!(reply.status, want, "{why}");
        Ok(reply)
    }
}

pub(super) fn stateid_words(out: &mut Output, id: Stateid) {
    out.words(&id);
}

/// OPEN of the current file (CLAIM_FH).
pub(super) fn open_fh(access: u32, deny: u32, owner: &[u8]) -> Result<Output> {
    open_claim(access, deny, owner, CLAIM_FH)
}

/// OPEN with the given open-how and claim words after the owner.
pub(super) fn open_claim(access: u32, deny: u32, owner: &[u8], tail: &[u32]) -> Result<Output> {
    open_named(access, deny, owner, tail, b"")
}

/// OPEN with the open-how and claim words, then the name a CLAIM_NULL carries.
pub(super) fn open_named(
    access: u32,
    deny: u32,
    owner: &[u8],
    tail: &[u32],
    name: &[u8],
) -> Result<Output> {
    open_with(0, access, deny, 0, owner, tail, name)
}

/// OPEN with every field of its arguments up to the claim: the seqid, the
/// share modes, the owner's clientid and the owner, then `tail` and `name`.
pub(super) fn open_with(
    seqid: u32,
    access: u32,
    deny: u32,
    clientid: u64,
    owner: &[u8],
    tail: &[u32],
    name: &[u8],
) -> Result<Output> {
    let mut a = Output::default();
    a.words(&[OP_OPEN, seqid, access, deny]);
    a.quad(clientid);
    a.opaque(owner)?;
    a.words(tail);
    if !name.is_empty() {
        a.opaque(name)?;
    }
    Ok(a)
}

/// CLOSE with the stateid.
pub(super) fn close(id: Stateid) -> Output {
    close_seq(0, id)
}

/// CLOSE with an explicit seqid (ignored by the server, RFC 8881 18.2.3).
pub(super) fn close_seq(seqid: u32, id: Stateid) -> Output {
    let mut a = Output::default();
    a.words(&[OP_CLOSE, seqid]);
    stateid_words(&mut a, id);
    a
}

/// LOCK with a new lock-owner over `[offset, offset + len)`.
pub(super) fn lock_new(
    open: Stateid,
    owner: &[u8],
    kind: u32,
    reclaim: u32,
    offset: u64,
    len: u64,
) -> Result<Output> {
    let mut a = Output::default();
    a.words(&[OP_LOCK, kind, reclaim]);
    a.quad(offset);
    a.quad(len);
    a.words(&[1, 0]);
    stateid_words(&mut a, open);
    a.word(0);
    a.quad(0);
    a.opaque(owner)?;
    Ok(a)
}

/// LOCKU over `[0, len)` with the lock stateid.
pub(super) fn unlock(held: Stateid, len: u64) -> Output {
    let mut a = Output::default();
    a.words(&[OP_LOCKU, WRITE_LT, 0]);
    stateid_words(&mut a, held);
    a.quad(0);
    a.quad(len);
    a
}

pub(super) fn free_stateid(id: Stateid) -> Output {
    let mut a = Output::default();
    a.word(OP_FREE_STATEID);
    stateid_words(&mut a, id);
    a
}

/// TEST_STATEID over `ids`.
pub(super) fn test_stateid(ids: &[Stateid]) -> Result<Output> {
    let mut a = Output::default();
    a.words(&[
        OP_TEST_STATEID,
        u32::try_from(ids.len()).map_err(|_| BAD_XDR)?,
    ]);
    for id in ids {
        stateid_words(&mut a, *id);
    }
    Ok(a)
}

pub(super) fn read(id: Stateid, offset: u64, count: u32) -> Output {
    let mut a = Output::default();
    a.word(OP_READ);
    stateid_words(&mut a, id);
    a.quad(offset);
    a.word(count);
    a
}

pub(super) fn write(id: Stateid, offset: u64, stable: u32, data: &[u8]) -> Result<Output> {
    let mut a = Output::default();
    a.word(OP_WRITE);
    stateid_words(&mut a, id);
    a.quad(offset);
    a.word(stable);
    a.opaque(data)?;
    Ok(a)
}

/// SETATTR of the size attribute alone.
pub(super) fn truncate(id: Stateid, size: u64) -> Result<Output> {
    let mut a = Output::default();
    a.word(OP_SETATTR);
    stateid_words(&mut a, id);
    a.words(&[1, 1 << 4]); // bitmap4 with attribute 4, size
    a.opaque(&size.to_be_bytes())?;
    Ok(a)
}

/// LOCK of `[offset, offset + len)` by an existing lock-owner's stateid.
pub(super) fn lock_existing(held: Stateid, kind: u32, offset: u64, len: u64) -> Output {
    let mut a = Output::default();
    a.words(&[OP_LOCK, kind, 0]);
    a.quad(offset);
    a.quad(len);
    a.word(0);
    stateid_words(&mut a, held);
    a.word(0);
    a
}

/// LOCKT of `[offset, offset + len)` for the lock-owner `owner`.
pub(super) fn lock_test(kind: u32, offset: u64, len: u64, owner: &[u8]) -> Result<Output> {
    let mut a = Output::default();
    a.words(&[OP_LOCKT, kind]);
    a.quad(offset);
    a.quad(len);
    a.quad(0);
    a.opaque(owner)?;
    Ok(a)
}

/// OPEN_DOWNGRADE to `access` and `deny`.
pub(super) fn downgrade(id: Stateid, access: u32, deny: u32) -> Output {
    downgrade_seq(0, id, access, deny)
}

/// OPEN_DOWNGRADE with an explicit seqid (ignored, RFC 8881 18.18.3).
pub(super) fn downgrade_seq(seqid: u32, id: Stateid, access: u32, deny: u32) -> Output {
    let mut a = Output::default();
    a.word(OP_OPEN_DOWNGRADE);
    stateid_words(&mut a, id);
    a.words(&[seqid, access, deny]);
    a
}

/// COMMIT of the whole file.
pub(super) fn commit() -> Output {
    let mut a = Output::default();
    a.words(&[OP_COMMIT, 0, 0, 0]); // offset, count
    a
}

/// GETATTR of the change attribute alone (attribute 3).
pub(super) fn getattr_change() -> Output {
    let mut a = Output::default();
    a.words(&[OP_GETATTR, 1, 1 << 3]);
    a
}

/// The change attribute a GETATTR reply carries.
pub(super) fn change_of(reply: &Reply) -> Result<u64> {
    let mut x = Input(&reply.body);
    let words = x.word()?;
    for _ in 0..words {
        x.word()?;
    }
    Ok(Input(x.opaque(8)?).quad()?)
}

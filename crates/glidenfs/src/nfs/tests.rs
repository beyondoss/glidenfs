//! Drive COMPOUND against a real disposable export. Check the backing path
//! independently of both the reply decoder and the slot cache.
use super::*;
use crate::{export::Export, random::random, volume::Volume};
use std::{fs, path::PathBuf};

mod callbacks;
mod concurrency;
mod courtesy;
mod decode;
mod dispatch;
mod independent;
mod independent_b;
mod independent_b_red;
mod independent_c;
mod independent_ss;
mod lifecycle_rows;
mod lifecycle_wire;
mod limits;
mod mutants;
mod mutants_durable;
mod mutants_namespace;
mod mutants_session;
mod mutants_volume;
mod owners;
mod principals;
mod remainder;
mod session_rows;
mod storage;
mod volume;

impl Budget {
    pub(crate) fn for_test(room: usize, following: u32, overflow: u32) -> Self {
        Self::new(room, following, overflow)
    }
}

#[test]
fn reply_space_includes_the_next_error_without_overflow() {
    let setattr = 34_u32.to_be_bytes();
    let getfh = 10_u32.to_be_bytes();
    for (following, input, reserve) in [
        (0, setattr.as_slice(), 0_usize),
        (1, getfh.as_slice(), 8),
        (2, setattr.as_slice(), 12),
        (u32::MAX, &[0, 0, 0], 8),
        (1, &[], 8),
    ] {
        for overflow in [10066, 10067] {
            for bytes in [0, 8, usize::MAX - reserve, usize::MAX] {
                let fit = bytes.checked_add(reserve);
                let limit = fit.unwrap_or(usize::MAX);
                for room in [0, limit.saturating_sub(1), limit, usize::MAX] {
                    let budget = Budget::new(room, following, overflow);
                    let expected = if fit.is_some_and(|need| need <= room) {
                        Ok(())
                    } else {
                        Err(Status(overflow))
                    };
                    assert_eq!(budget.peeking(&Input(input)).check(bytes), expected);
                }
            }
        }
    }
}

struct Fixture {
    root: PathBuf,
    export: std::sync::Arc<Export>,
    /// The file system `root` is on, when the fixture made it. After `export`,
    /// so that it is detached once nothing is served from it.
    disk: Option<crate::volume::ext4::Ext4>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Fixture {
    /// A volume on an ext4 of its own: a handle is opened from the disk only
    /// there.
    fn new() -> Result<Self> {
        let disk = crate::volume::ext4::Ext4::new()?;
        let mut fixture = Self::under(&disk.export())?;
        fixture.disk = Some(disk);
        Ok(fixture)
    }

    /// On the disk the sources are on: the temporary directory may be tmpfs,
    /// which cannot say whether a read would block.
    fn on_disk() -> Result<Self> {
        // A recorder builds in a `/dev/shm` scratch tree, and tmpfs cannot say
        // what is cached, so every READ there would leave the reader.
        const MEMORY_BACKED: [u64; 2] = [0x0102_1994, 0x8584_58f6];
        let target = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
        fs::create_dir_all(&target)?;
        let memory = MEMORY_BACKED.contains(&rustix::fs::statfs(&target)?.f_type.cast_unsigned());
        Self::under(if memory {
            std::path::Path::new("/var/tmp")
        } else {
            &target
        })
    }

    /// The export, to change before anything serves it.
    fn export_mut(&mut self) -> Result<&mut Export> {
        std::sync::Arc::get_mut(&mut self.export).ok_or(crate::status::SERVERFAULT)
    }

    fn under(parent: &std::path::Path) -> Result<Self> {
        let root = parent.join(format!(
            "glidenfs-budget-{:x}",
            u64::from_be_bytes(random()?)
        ));
        fs::create_dir(&root)?;
        let export = crate::testing::export(Volume::new(&root)?)?;
        Ok(Self {
            root,
            export: export.into(),
            disk: None,
        })
    }
    // A confirmed client whose RECLAIM_COMPLETE has been sent.
    fn session(&self, cached: u32) -> Result<[u8; 16]> {
        let (session, client) = self.fresh_session(cached)?;
        self.export.reclaim_completed(client)?;
        Ok(session)
    }

    fn fresh_session(&self, cached: u32) -> Result<([u8; 16], crate::ids::ClientId)> {
        self.sized_session(cached, 8192, 256)
    }

    // A session whose channels carry at most `request` and `response` bytes.
    fn sized_session(
        &self,
        cached: u32,
        request: u32,
        response: u32,
    ) -> Result<([u8; 16], crate::ids::ClientId)> {
        self.owned_session(&random::<8>()?, cached, request, response)
    }

    // As `sized_session`, for the client whose EXCHANGE_ID owner is `owner`:
    // a restarted server sees the same owner again.
    fn owned_session(
        &self,
        owner: &[u8],
        cached: u32,
        request: u32,
        response: u32,
    ) -> Result<([u8; 16], crate::ids::ClientId)> {
        let mut arg = Output::default();
        arg.quad(1);
        arg.opaque(owner)?;
        arg.words(&[0, 0, 0]);
        let mut reply = Output::default();
        self.export.exchange(&arg.0, &mut reply)?;
        let client = crate::ids::ClientId(Input(&reply.0).quad()?);
        Ok((
            self.create_session_sized(client, 1, cached, (request, response))?,
            client,
        ))
    }

    // CREATE_SESSION for `client` with CREATE_SESSION sequence `sequence`:
    // 1 confirms a fresh client, 2 adds a second session to it.
    fn create_session(
        &self,
        client: crate::ids::ClientId,
        sequence: u32,
        cached: u32,
    ) -> Result<[u8; 16]> {
        self.create_session_sized(client, sequence, cached, (8192, 256))
    }

    // As `create_session`, with the channels' (request, response) byte limits.
    fn create_session_sized(
        &self,
        client: crate::ids::ClientId,
        sequence: u32,
        cached: u32,
        (request, response): (u32, u32),
    ) -> Result<[u8; 16]> {
        let mut arg = Output::default();
        arg.quad(client.0);
        arg.words(&[sequence, 0]);
        for _ in 0..2 {
            arg.words(&[0, request, response, cached, 16, 1, 0]);
        }
        arg.words(&[0, 0]);
        let mut reply = Output::default();
        self.export
            .create_session(&arg.0, &mut reply, &mut Bindings::default())?;
        let mut grant = Input(&reply.0);
        let session = grant.fixed()?;
        grant.take(12)?; // sequence, flags and forechannel header padding
        assert_eq!(grant.word()?, request); // ca_maxrequestsize
        assert_eq!(grant.word()?, response); // ca_maxresponsesize
        assert_eq!(grant.word()?, cached); // ca_maxresponsesize_cached
        assert_eq!(grant.word()?, 16); // ca_maxoperations
        Ok(session)
    }

    // Empty tag, SEQUENCE, PUTROOTFH and LOOKUP v000 consume exactly
    // 96 bytes including the RPC accepted reply and the COMPOUND header.
    fn request(&self, cached: u32, ops: u32) -> Result<Output> {
        let mut x = Output::default();
        x.words(&[0, 1, 3 + ops, 53]);
        x.0.extend_from_slice(&self.session(cached)?);
        x.words(&[1, 0, 0, 1, 24, 15]);
        x.opaque(b"v000")?;
        Ok(x)
    }

    fn dispatch(&self, request: &Output) -> Result<Output> {
        // A large reply buffer, as the reader gives a large READ.
        let mut out = Output(Vec::with_capacity(crate::limits::LARGE_BUFFER));
        // TCP marker and AUTH_NONE-verifier RPC accepted header.
        out.words(&[0, 1, 1, 0, 0, 0, 0]);
        compound(
            &mut Input(&request.0),
            &mut out,
            &self.export,
            &mut Call::new(request.0.len() + 64, &mut Bindings::default()),
        )?;
        Ok(out)
    }

    /// (status, result count) of the COMPOUND reply.
    fn outcome(&self, request: &Output) -> Result<(u32, u32)> {
        let out = self.dispatch(request)?;
        let mut x = Input(&out.0);
        x.take(28)?;
        let status = x.word()?;
        x.opaque(usize::MAX)?;
        Ok((status, x.word()?))
    }

    /// The last operation does not decode: it answers BADXDR as the fourth
    /// result, after SEQUENCE, PUTROOTFH and LOOKUP (RFC 8881 §15.1.1.1,
    /// §16.2.3).
    fn assert_undecodable(&self, request: &Output) -> Result<()> {
        assert_eq!(self.outcome(request)?, (10036, 4));
        Ok(())
    }

    fn run(&self, request: &Output, status: u32, count: u32) -> Result<Vec<u8>> {
        let out = self.dispatch(request)?;
        let mut x = Input(&out.0);
        x.take(28)?;
        assert_eq!(x.word()?, status);
        let tag = x.opaque(1024)?;
        assert_eq!(x.word()?, count);
        x.take(44)?; // replay may recompute SEQUENCE status flags
        assert_eq!(out.0.len() - 4, 80 + tag.len() + x.0.len());
        Ok(x.0.to_vec())
    }
}

#[test]
fn malformed_tag_neither_executes_remove_nor_consumes_the_slot() -> Result<()> {
    let f = Fixture::new()?;
    let path = f.root.join("file");
    fs::write(&path, b"untouched")?;
    let mut valid = f.request(256, 1)?;
    valid.word(28);
    valid.opaque(b"file")?;
    for (minor, expected) in [(2, 10021), (1, 22)] {
        let mut request = Output::default();
        let tag = b"\xc0\xc1";
        request.opaque(tag)?;
        request.word(minor);
        request
            .0
            .extend_from_slice(valid.0.get(8..).ok_or(BAD_XDR)?);
        let mut out = Output::default();
        out.words(&[0, 1, 1, 0, 0, 0, 0]);
        compound(
            &mut Input(&request.0),
            &mut out,
            &f.export,
            &mut Call::new(request.0.len() + 64, &mut Bindings::default()),
        )?;
        let mut reply = Input(&out.0);
        reply.take(28)?;
        assert_eq!(reply.word()?, expected);
        assert_eq!(reply.opaque(1024)?, tag);
        assert_eq!(reply.word()?, 0);
        reply.end()?;
        assert_eq!(fs::read(&path)?, b"untouched");
    }
    f.run(&valid, 0, 4)?;
    assert!(!path.try_exists()?);
    Ok(())
}

#[test]
fn remove_is_rejected_before_unlink_and_exact_fit_succeeds() -> Result<()> {
    let f = Fixture::new()?;
    let path = f.root.join("file");
    fs::write(&path, b"original")?;
    for (cache, status) in [(120, 10067), (124, 0)] {
        let mut x = f.request(cache, 1)?;
        x.word(28);
        x.opaque(b"file")?;
        let reply = f.run(&x, status, 4)?;
        assert_eq!(path.try_exists()?, status != 0);
        assert_eq!(reply, f.run(&x, status, 4)?);
        assert!(80 + reply.len() <= cache as usize);
    }
    Ok(())
}

#[test]
fn setattr_failure_contains_a_bitmap_and_does_not_truncate() -> Result<()> {
    let f = Fixture::new()?;
    let path = f.root.join("file");
    fs::write(&path, b"original")?;
    let mut x = f.request(116, 2)?;
    x.word(15);
    x.opaque(b"file")?;
    x.words(&[34, 0, 0, 0, 0, 1, 16, 8, 0, 0]);
    let reply = f.run(&x, 10067, 5)?;
    assert_eq!(fs::read(&path)?, b"original");
    assert!(reply.ends_with(&[0, 0, 0, 0]));
    assert_eq!(reply.len() + 80, 116);
    assert_eq!(reply, f.run(&x, 10067, 5)?);
    Ok(())
}

#[test]
fn include_following_getfh_in_create_and_open_budget() -> Result<()> {
    for (op, limit, name) in [(6, 160, b"dir".as_slice()), (18, 184, b"file".as_slice())] {
        let f = Fixture::new()?;
        for (cached, status, count) in [(limit - 4, 10067, 4), (limit, 0, 5)] {
            let mut x = f.request(cached, 2)?;
            if op == 6 {
                x.words(&[6, 2]);
                x.opaque(name)?;
                x.words(&[0, 0]);
            } else {
                x.words(&[18, 0, 3, 0, 0, 0]);
                x.opaque(b"owner")?;
                x.words(&[1, 1, 0, 0, 0]);
                x.opaque(name)?;
            }
            x.word(10);
            let reply = f.run(&x, status, count)?;
            assert_eq!(
                f.root
                    .join(if op == 6 { "dir" } else { "file" })
                    .try_exists()?,
                status == 0
            );
            assert_eq!(reply, f.run(&x, status, count)?);
            if status == 0 {
                assert_eq!(reply.len() + 80, limit as usize);
            }
        }
    }
    Ok(())
}

/// RFC 8881 §2.10.6.4: "A replier MAY return NFS4ERR_REP_TOO_BIG as the
/// status for the first operation (SEQUENCE or CB_SEQUENCE) in the request, or
/// it MAY opt to return it on a subsequent operation". This server refuses
/// CREATE before running it unless its result and the next operation's reply
/// fit (the audit row is the dispatcher's no-side-effect refusal). A CREATE
/// result is 52 bytes. With GETFH next the reserve is GETFH's 28-byte success
/// (§18.8.2) plus the failure of the operation after it; with another
/// operation next it is only that operation's failure (8 bytes, 12 for
/// SETATTR).
#[test]
fn create_reserves_the_failure_after_the_pinned_handle() -> Result<()> {
    // 96 (through LOOKUP v000) + 52 (CREATE) + 8 (LOOKUP "none" fails NOENT).
    // 96 + 52 + 28 (GETFH) + 12 (SETATTR, empty attrsset bitmap).
    let cases: [(&[u32], u32, u32, u32); 2] = [
        (&[15, 4, 0x6e6f_6e65], 2, 140, 2),
        (&[10, 34, 0, 0, 0, 0, 0, 0], 3, 172, 10067),
    ];
    for (tail, ops, exact, status) in cases {
        let f = Fixture::new()?;
        for (cached, created) in [(exact - 1, false), (exact, true)] {
            let mut x = f.request(cached, ops)?;
            x.words(&[6, 2]);
            x.opaque(b"dir")?;
            x.words(&[0, 0]);
            x.words(tail);
            let (code, count) = f.outcome(&x)?;
            assert_eq!(f.root.join("dir").try_exists()?, created, "cache {cached}");
            if !created {
                assert_eq!((code, count), (10067, 4));
            } else if ops == 2 {
                assert_eq!((code, count), (status, 5));
            }
            if created {
                fs::remove_dir(f.root.join("dir"))?;
            }
        }
    }
    Ok(())
}

/// RFC 8881 §18.30.2 (SETATTR returns "attrsset", a bitmap4) with §2.10.6.4
/// (REP_TOO_BIG_TO_CACHE refuses the operation, so the attributes must not
/// change). The reply bitmap spans as many words as the highest attribute set. time_modify_set is attribute 54, in the second bitmap
/// word, so the reply is 8 + 4 + 2 * 4 bytes: 124 in all after the 96-byte
/// prefix and a LOOKUP.
#[test]
fn setattr_budget_counts_every_word_of_the_attribute_bitmap() -> Result<()> {
    let f = Fixture::new()?;
    let path = f.root.join("file");
    fs::write(&path, b"original")?;
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000);
    fs::File::options()
        .write(true)
        .open(&path)?
        .set_modified(old)?;
    for (cached, set) in [(123, false), (124, true)] {
        let mut x = f.request(cached, 2)?;
        x.word(15);
        x.opaque(b"file")?;
        // SETATTR, anonymous stateid, bitmap {0, 1 << 22}, 4 bytes: server time.
        x.words(&[34, 0, 0, 0, 0, 2, 0, 1 << 22, 4, 0]);
        let (code, count) = f.outcome(&x)?;
        assert_eq!(
            fs::metadata(&path)?.modified()? != old,
            set,
            "cache {cached}"
        );
        assert_eq!((code, count), if set { (0, 5) } else { (10067, 5) });
    }
    Ok(())
}

/// RFC 8881 §2.10.6.4 (a reply must carry "at least" the next operation's
/// failure: the replier may refuse "as the status for the first operation
/// (SEQUENCE or CB_SEQUENCE) in the request") with §18.36.3 (the reply, RPC
/// headers included, may not exceed ca_maxresponsesize, 256 here). The RPC
/// reply header, COMPOUND header and SEQUENCE result are 80 bytes plus the
/// echoed tag, so the tag takes the room left for the next failure: 8 bytes
/// (opcode and status) for PUTROOTFH, 12 for SETATTR, whose failure carries an
/// empty attrsset bitmap (§18.30.3). A tag leaving room for that failure runs
/// the next operation; one byte-word more is refused at SEQUENCE.
#[test]
fn sequence_leaves_room_for_the_next_operations_failure() -> Result<()> {
    const PUTROOTFH: &[u32] = &[24];
    const SETATTR: &[u32] = &[34, 0, 0, 0, 0, 0, 0];
    // (next operation, largest tag leaving room, status when it runs)
    for (next, tag, ran) in [(PUTROOTFH, 168, 0), (SETATTR, 164, 10020)] {
        let f = Fixture::new()?;
        for (len, refused) in [(tag, false), (tag + 4, true)] {
            let mut x = Output::default();
            x.opaque(&vec![b't'; len])?;
            x.words(&[1, 2, 53]);
            x.0.extend_from_slice(&f.session(256)?);
            x.words(&[1, 0, 0, 0]);
            x.words(next);
            let (status, count) = f.outcome(&x)?;
            assert_eq!(
                (status, count),
                if refused { (10066, 1) } else { (ran, 2) },
                "tag {len}"
            );
        }
    }
    Ok(())
}

/// RFC 8881 §18.36.3 ("if a requester sends a request for which the size of
/// the reply would exceed this value, the replier will return
/// NFS4ERR_REP_TOO_BIG") with §2.10.6.4 (that status may come on a subsequent
/// operation). The server decides before it acts: a refused EXCHANGE_ID
/// creates no client and a refused CREATE_SESSION no session. The reply is
/// the 80 bytes of RPC header, COMPOUND header and SEQUENCE, the echoed tag,
/// the operation's 8, and its result: 80 bytes for EXCHANGE_ID (clientid 8,
/// sequenceid 4, flags 4, spa_how 4, minor id 8, major id and scope 24 each
/// for the 18-byte server owner, implementation ids 4) and 80 for
/// CREATE_SESSION (session id 16, sequence 4, flags 4, two 28-byte channels).
/// With maxresponsesize 256 the tag that fits exactly is 256 - 80 - 8 - 80 = 88.
#[test]
fn session_operations_are_refused_before_they_run_when_the_reply_would_not_fit() -> Result<()> {
    const EXCHANGE_ID: u32 = 42;
    const CREATE_SESSION: u32 = 43;
    const FITS: usize = 88;
    let f = Fixture::new()?;
    // SEQUENCE on a fresh session, a tag of `tag` bytes, then `op`.
    let call = |tag: usize, op: &Output| -> Result<(u32, u32)> {
        let mut x = Output::default();
        x.opaque(&vec![b't'; tag])?;
        x.words(&[1, 2, 53]);
        x.0.extend_from_slice(&f.session(256)?);
        x.words(&[1, 0, 0, 0]);
        x.0.extend_from_slice(&op.0);
        f.outcome(&x)
    };
    let exchange = || -> Result<Output> {
        let mut op = Output::default();
        op.word(EXCHANGE_ID);
        op.quad(1);
        op.opaque(&random::<8>()?)?;
        op.words(&[0, 0, 0]);
        Ok(op)
    };
    // EXCHANGE_ID: the exact fit runs; one word more is refused unrun.
    let (clients, sessions) = f.export.census();
    assert_eq!(call(FITS + 4, &exchange()?)?, (10066, 2));
    // Only the SEQUENCE session's own client and session exist.
    assert_eq!(f.export.census(), (clients + 1, sessions + 1));
    assert_eq!(call(FITS, &exchange()?)?, (0, 2));
    assert_eq!(f.export.census(), (clients + 3, sessions + 2));
    // CREATE_SESSION for an unconfirmed client.
    let mut arg = Output::default();
    arg.quad(1);
    arg.opaque(&random::<8>()?)?;
    arg.words(&[0, 0, 0]);
    let mut reply = Output::default();
    f.export.exchange(&arg.0, &mut reply)?;
    let mut create = Output::default();
    create.word(CREATE_SESSION);
    create.quad(Input(&reply.0).quad()?);
    create.words(&[1, 0]);
    for _ in 0..2 {
        create.words(&[0, 8192, 256, 256, 16, 1, 0]);
    }
    create.words(&[0, 0]);
    let (_, sessions) = f.export.census();
    assert_eq!(call(FITS + 4, &create)?, (10066, 2));
    assert_eq!(f.export.census().1, sessions + 1);
    assert_eq!(call(FITS, &create)?, (0, 2));
    assert_eq!(f.export.census().1, sessions + 3);
    Ok(())
}

/// RFC 8881 §18.36.3: NFS4ERR_TOOSMALL answers channel attributes that cannot
/// carry the smallest operation. The least this server accepts is its stated
/// minimum: a forechannel of 256 request and 256 response bytes, and a
/// backchannel that holds one CB_SEQUENCE with AUTH_NONE (request 40 + 16 +
/// 40 = 96 bytes, reply 24 + 12 + 40 = 76). Each limit is exact: one byte
/// under it is refused, the limit itself is granted.
#[test]
fn create_session_channel_minimums_are_exact() -> Result<()> {
    let least = [256_u32, 256, 96, 76];
    for under in [None, Some(0), Some(1), Some(2), Some(3)] {
        let f = Fixture::new()?;
        let mut arg = Output::default();
        arg.quad(1);
        arg.opaque(&random::<8>()?)?;
        arg.words(&[0, 0, 0]);
        let mut reply = Output::default();
        f.export.exchange(&arg.0, &mut reply)?;
        let mut sizes = least;
        if let Some(size) = under.and_then(|n| sizes.get_mut(n)) {
            *size -= 1;
        }
        let [fore_request, fore_response, back_request, back_response] = sizes;
        let mut create = Output::default();
        create.quad(Input(&reply.0).quad()?);
        create.words(&[1, 0]);
        create.words(&[0, fore_request, fore_response, 256, 16, 1, 0]);
        create.words(&[0, back_request, back_response, 0, 1, 1, 0]);
        create.words(&[0, 0]);
        let result =
            f.export
                .create_session(&create.0, &mut Output::default(), &mut Bindings::default());
        assert_eq!(
            result.err(),
            under.map(|_| crate::status::TOOSMALL),
            "{under:?}"
        );
    }
    Ok(())
}

#[test]
fn cached_successful_prefix_survives_failed_tail() -> Result<()> {
    let f = Fixture::new()?;
    let path = f.root.join("file");
    fs::write(&path, b"original")?;
    let mut x = f.request(132, 2)?;
    x.word(28);
    x.opaque(b"file")?;
    x.words(&[9, 1, 16]);
    let reply = f.run(&x, 10067, 5)?;
    assert_eq!(reply.len() + 80, 132);
    assert!(!path.try_exists()?);
    fs::write(&path, b"new")?;
    assert_eq!(reply, f.run(&x, 10067, 5)?);
    assert_eq!(fs::read(path)?, b"new");
    Ok(())
}

struct CommitRequests {
    first: Output,
    next: Output,
    success: Vec<u8>,
}

fn dirty_file(f: &Fixture) -> Result<CommitRequests> {
    fs::write(f.root.join("file"), b"original")?;
    // Get the filehandle and verifier from a real anonymous UNSTABLE WRITE.
    let mut write = f.request(256, 3)?;
    write.word(15);
    write.opaque(b"file")?;
    write.words(&[38, 0, 0, 0, 0, 0, 0, 0]);
    write.opaque(b"written!")?;
    write.word(10);
    let reply = f.run(&write, 0, 6)?;
    let mut result = Input(&reply);
    for word in [24, 0, 15, 0, 15, 0, 38, 0, 8, 0] {
        assert_eq!(result.word()?, word);
    }
    let verifier = result.fixed::<8>()?;
    assert_eq!(result.word()?, 10);
    assert_eq!(result.word()?, 0);
    let handle = result.opaque(128)?;
    assert!(!handle.is_empty());
    result.end()?;

    let session = f.session(256)?;
    let commit = |serial| -> Result<Output> {
        let mut request = Output::default();
        request.words(&[0, 1, 4, 53]);
        request.0.extend_from_slice(&session);
        request.words(&[serial, 0, 0, 1, 22]);
        request.opaque(handle)?;
        request.words(&[5, 0, 0, 0, 10]);
        Ok(request)
    };
    let mut expected = Output::default();
    expected.words(&[22, 0, 5, 0]);
    expected.0.extend_from_slice(&verifier);
    expected.words(&[10, 0]);
    expected.opaque(handle)?;
    Ok(CommitRequests {
        first: commit(1)?,
        next: commit(2)?,
        success: expected.0,
    })
}

fn sequence_error(f: &Fixture, request: &Output, status: u32) -> Result<()> {
    let mut expected = Output::default();
    expected.words(&[status, 0, 1, 53, status]);
    assert_eq!(
        f.dispatch(request)?.0.get(28..),
        Some(expected.0.as_slice())
    );
    Ok(())
}

#[test]
fn commit_reply_counts_rpc_verifier_and_trailer_on_execution_and_replay() -> Result<()> {
    // RFC 8881 §§18.36.3 and 2.10.6.4. RPC 24, wrapper 8, trailer
    // length 4, COMPOUND 12, SEQUENCE 44, PUTROOTFH and two LOOKUPs 24,
    // READ 24 and COMMIT 16 total 156 before the two padded token bodies.
    for (cache, header, trailer, limit, overflow) in
        [(true, 28, 28, 212, 10067), (false, 48, 52, 256, 10066)]
    {
        for (extra_header, extra_trailer) in [(0, 0), (1, 0), (0, 1)] {
            let f = Fixture::new()?;
            let file = dirty_file(&f)?;
            let mut request = f.request(212, 3)?;
            request.patch(44, u32::from(cache))?;
            request.word(15);
            request.opaque(b"file")?;
            request.words(&[25, 0, 0, 0, 0, 0, 0, 8, 5, 0, 0, 0]);
            let fits = extra_header + extra_trailer == 0;
            let status = if fits { 0 } else { overflow };
            let mut expected = Output::default();
            expected.words(&[24, 0, 15, 0, 15, 0, 25, 0, 1]);
            expected.opaque(b"written!")?;
            expected.words(&[5, status]);
            if fits {
                // dirty_file saved the verifier from the UNSTABLE WRITE.
                expected
                    .0
                    .extend_from_slice(file.success.get(16..24).ok_or(BAD_XDR)?);
            }

            // Synthetic accepted reply. Supply independent token widths to
            // the dispatcher without invoking a security mechanism.
            let dispatch = |v: usize, t: usize, replay_too_large: bool| -> Result<()> {
                let mut out = Output::default();
                out.words(&[0, 1, 1, 0, 6]);
                out.opaque(&vec![1; v])?;
                out.words(&[0, 0, 1]);
                let start = out.0.len();
                let mut bindings = Bindings::default();
                let mut call = Call::new(request.0.len() + 64, &mut bindings);
                call.trailer = 4 + t.next_multiple_of(4);
                compound(&mut Input(&request.0), &mut out, &f.export, &mut call)?;
                let mut x = Input(out.0.get(start..).ok_or(BAD_XDR)?);
                if replay_too_large {
                    for word in [10067, 0, 1, 53, 10067] {
                        assert_eq!(x.word()?, word);
                    }
                    x.end()?;
                } else {
                    for word in [status, 0, 6, 53, 0] {
                        assert_eq!(x.word()?, word);
                    }
                    assert_eq!(x.take(24)?, request.0.get(16..40).ok_or(BAD_XDR)?);
                    x.take(12)?; // highest, target, callback flags
                    assert_eq!(x.0, expected.0);
                }
                let wrapped = u32::try_from(out.0.len() - start + 4).map_err(|_| BAD_XDR)?;
                out.patch(start - 8, wrapped)?;
                out.opaque(&vec![2; t])?;
                let bytes = out.0.len() - 4; // exclude the TCP marker
                assert!(bytes <= limit);
                // A SEQUENCE error replaces the 108 bytes of operations
                // after the COMPOUND header with 8. A COMMIT error omits
                // only the 8-byte write verifier.
                let saved = if replay_too_large {
                    100
                } else if fits {
                    0
                } else {
                    8
                };
                let excess = if v > header || t > trailer { 4 } else { 0 };
                assert_eq!(bytes + saved, limit + excess);
                Ok(())
            };
            let pending = || f.export.pending_for_test(b"file");
            assert!(pending()?);
            dispatch(header + extra_header, trailer + extra_trailer, false)?;
            assert_eq!(pending()?, !fits);
            if cache {
                // A wider envelope must not evict the original success.
                // A smaller one must not re-execute a cached COMMIT error.
                fs::write(f.root.join("file"), b"changed!")?;
                if fits {
                    dispatch(header + 1, trailer, true)?;
                    dispatch(header, trailer + 1, true)?;
                }
                dispatch(header, trailer, false)?;
                assert_eq!(pending()?, !fits);
            }
        }
    }
    Ok(())
}

#[test]
fn commit_slot_retries_across_wrap_preserve_read_and_later_error() -> Result<()> {
    for cached in [false, true] {
        let f = Fixture::new()?;
        let file = dirty_file(&f)?;
        let mut header = Input(&file.first.0);
        header.take(16)?;
        let id = header.fixed::<16>()?;
        assert!(f.export.seed_before_wrap(id), "a new session");

        // Use the opposite cache mode after wrap. Each dispatch starts
        // with new transport bindings. The slot belongs to the session.
        for (serial, cache, before, after) in [
            (u32::MAX, cached, b"written!", b"changed!"),
            (0, !cached, b"changed!", b"changed?"),
        ] {
            let mut request = Output(file.first.0.clone());
            let (status, count) = if serial == 0 { (20, 6) } else { (0, 5) };
            request.patch(8, count)?;
            request.patch(32, serial)?;
            request.patch(44, u32::from(cache))?;
            // PUTFH, COMMIT, GETFH, READ, then optionally LOOKUP on a file.
            request.words(&[25, 0, 0, 0, 0, 0, 0, 8]);
            let mut expected = Output(file.success.clone());
            expected.words(&[25, 0, 1]);
            expected.opaque(before)?;
            if status != 0 {
                request.word(15);
                request.opaque(b"child")?;
                expected.words(&[15, 20]);
            }
            assert!(f.export.pending_for_test(b"file")?);
            assert_eq!(f.run(&request, status, count)?, expected.0);
            assert!(!f.export.pending_for_test(b"file")?);

            // A new UNSTABLE WRITE changes the bytes READ would return
            // and leaves a pending witness a repeated COMMIT would drain.
            let mut write = f.request(256, 2)?;
            write.word(15);
            write.opaque(b"file")?;
            write.words(&[38, 0, 0, 0, 0, 0, 0, 0]);
            write.opaque(after)?;
            f.run(&write, 0, 5)?;
            assert_eq!(fs::read(f.root.join("file"))?, after);
            assert!(f.export.pending_for_test(b"file")?);

            let mut skipped = Output(request.0.clone());
            skipped.patch(32, serial.wrapping_add(2))?;
            sequence_error(&f, &skipped, 10063)?;
            if cache {
                assert_eq!(f.run(&request, status, count)?, expected.0);
            } else {
                let mut retry = Output::default();
                retry.words(&[22, 10068]);
                assert_eq!(f.run(&request, 10068, 2)?, retry.0);
            }
            assert!(f.export.pending_for_test(b"file")?);
        }
        // A fresh serial after the failed LOOKUP can flush the last write.
        assert_eq!(f.run(&file.first, 0, 4)?, file.success);
        assert!(!f.export.pending_for_test(b"file")?);
    }
    Ok(())
}

#[test]
fn pending_commit_rejects_duplicate_and_next_serial_until_completion() -> Result<()> {
    let f = Fixture::new()?;
    let file = dirty_file(&f)?;
    let mut input = Input(&file.first.0);
    input.take(8)?;
    let identity = input.0;
    // SEQUENCE admits the request, and its operations are left to run.
    let mut bindings = Bindings::default();
    let mut call = Call::new(file.first.0.len() + 64, &mut bindings);
    call.defer = true;
    let mut out = Output::default();
    compound(&mut Input(&file.first.0), &mut out, &f.export, &mut call)?;
    let admitted = call.deferred.take().ok_or(BAD_XDR)?;
    sequence_error(&f, &file.first, 10008)?;
    sequence_error(&f, &file.next, 10063)?;
    sequence_error(&f, &file.first, 10008)?;
    assert!(f.export.pending_for_test(b"file")?);

    let start = out.0.len();
    assert!(
        admitted
            .run(identity, &mut out, &f.export, None, true)?
            .is_none()
    );
    // Status 0, an empty tag, four results.
    assert_eq!(
        out.0.get(..12),
        Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4].as_slice())
    );
    assert_eq!(out.0.get(start..).ok_or(BAD_XDR)?, file.success);
    assert!(!f.export.pending_for_test(b"file")?);
    assert_eq!(f.run(&file.first, 0, 4)?, file.success);
    assert_eq!(f.run(&file.next, 0, 4)?, file.success);
    Ok(())
}

#[test]
fn commit_reopen_error_stops_before_getfh_and_preserves_the_pending_write() -> Result<()> {
    use rustix::io::Errno;
    for (errno, status) in [
        (Errno::STALE, 70),
        (Errno::COMM, 5),
        (Errno::MFILE, 10008),
        (Errno::ROFS, 10006),
    ] {
        let f = Fixture::new()?;
        let file = dirty_file(&f)?;
        let volume = &f.export.volume;
        volume.fail_next_commit_reopen(errno)?;
        let mut expected = Output::default();
        expected.words(&[22, 0, 5, status]);
        assert_eq!(f.run(&file.first, status, 3)?, expected.0);
        assert!(f.export.pending_for_test(b"file")?);
        // A duplicate sees the cached error after the fault has cleared.
        // A new attempt advances the serial.
        assert_eq!(f.run(&file.first, status, 3)?, expected.0);
        assert!(f.export.pending_for_test(b"file")?);
        assert_eq!(f.run(&file.next, 0, 4)?, file.success);
        assert!(!f.export.pending_for_test(b"file")?);
        assert_eq!(fs::read(f.root.join("file"))?, b"written!");
    }
    Ok(())
}

#[test]
fn commit_error_stops_before_remove_and_success_removes_only_once() -> Result<()> {
    let f = Fixture::new()?;
    let mut file = dirty_file(&f)?;
    let path = f.root.join("victim");
    fs::write(&path, b"original")?;
    // Extend both COMMIT GETFH requests with PUTROOTFH, LOOKUP and REMOVE.
    for request in [&mut file.first, &mut file.next] {
        request.patch(8, 7)?;
        request.words(&[24, 15]);
        request.opaque(b"v000")?;
        request.word(28);
        request.opaque(b"victim")?;
    }

    // Read the directory change attribute before either attempt so the
    // expected REMOVE result does not depend on the reply under test.
    let mut probe = f.request(256, 1)?;
    probe.words(&[9, 1, 8]);
    let attrs = f.run(&probe, 0, 4)?;
    let mut attrs = Input(&attrs);
    for word in [24, 0, 15, 0, 9, 0, 1, 8, 8] {
        assert_eq!(attrs.word()?, word);
    }
    let before = attrs.quad()?;
    attrs.end()?;

    // Compare the entire COMPOUND, including SEQUENCE on this single
    // slot session without a backchannel. Skip only the dummy RPC header.
    let session = file.first.0.get(16..32).ok_or(BAD_XDR)?;
    let check = |request: &Output, serial, status, count, tail: &[u8]| -> Result<()> {
        let mut expected = Output::default();
        expected.words(&[status, 0, count, 53, 0]);
        expected.0.extend_from_slice(session);
        expected.words(&[serial, 0, 0, 0, 1]);
        expected.0.extend_from_slice(tail);
        assert_eq!(
            f.dispatch(request)?.0.get(28..),
            Some(expected.0.as_slice())
        );
        Ok(())
    };

    // A one-shot error leaves REMOVE executable. The replay must still
    // stop at COMMIT even though the next reopen would now succeed.
    let volume = &f.export.volume;
    volume.fail_next_commit_reopen(rustix::io::Errno::MFILE)?;
    let mut failure = Output::default();
    failure.words(&[22, 0, 5, 10008]);
    for _ in 0..2 {
        check(&file.first, 1, 10008, 3, &failure.0)?;
        assert_eq!(fs::read(&path)?, b"original");
        assert!(f.export.pending_for_test(b"file")?);
    }

    let mut success = Output(file.success);
    success.words(&[24, 0, 15, 0, 28, 0, 1]);
    success.quad(before);
    success.quad(before.wrapping_add(1));
    check(&file.next, 2, 0, 7, &success.0)?;
    assert!(!f.export.pending_for_test(b"file")?);
    assert!(!path.try_exists()?);
    fs::write(&path, b"replacement")?;
    check(&file.next, 2, 0, 7, &success.0)?;
    assert_eq!(fs::read(path)?, b"replacement");
    Ok(())
}

#[test]
fn cached_commit_survives_export_fence_but_fresh_commit_reports_io() -> Result<()> {
    let f = Fixture::new()?;
    let file = dirty_file(&f)?;
    fs::write(f.root.join("other"), b"other")?;
    assert_eq!(f.run(&file.first, 0, 4)?, file.success);

    // Re-execution would now hit the fence. Only the next sequence may
    // report IO, with no verifier or trailing GETFH.
    f.export.fail_commit_for_test(b"other")?;
    assert_eq!(f.run(&file.first, 0, 4)?, file.success);
    let mut failure = Output::default();
    failure.words(&[22, 0, 5, 5]);
    assert_eq!(f.run(&file.next, 5, 3)?, failure.0);
    assert_eq!(fs::read(f.root.join("file"))?, b"written!");
    Ok(())
}

#[test]
fn reserve_setattr_error_bitmap_before_earlier_removal() -> Result<()> {
    let f = Fixture::new()?;
    let path = f.root.join("file");
    fs::write(&path, b"original")?;
    // REMOVE would leave 8 bytes. SETATTR needs 12 even on error.
    let mut x = f.request(132, 2)?;
    x.word(28);
    x.opaque(b"file")?;
    x.words(&[34, 0, 0, 0, 0, 0, 0]);
    let reply = f.run(&x, 10067, 4)?;
    assert_eq!(reply, f.run(&x, 10067, 4)?);
    assert_eq!(fs::read(path)?, b"original");
    Ok(())
}

#[test]
fn tagged_sequence_error_preserves_reply_and_slot() -> Result<()> {
    let f = Fixture::new()?;
    f.export.core.freeze_for_test();
    f.export.core.run_to_for_test(100);
    let session = f.session(256)?;
    let path = f.root.join("file");
    fs::write(&path, b"original")?;

    // Cache an effect whose repetition the backing file would expose.
    let mut remove = Output::default();
    remove.words(&[0, 1, 4, 53]);
    remove.0.extend_from_slice(&session);
    remove.words(&[1, 0, 0, 1, 24, 15]);
    remove.opaque(b"v000")?;
    remove.word(28);
    remove.opaque(b"file")?;
    let original = f.run(&remove, 0, 4)?;
    assert!(!path.try_exists()?);
    fs::write(&path, b"replacement")?;

    let commit = |tag: &[u8]| -> Result<Output> {
        let mut call = Output::default();
        call.opaque(tag)?;
        call.words(&[1, 2, 53]);
        call.0.extend_from_slice(&session);
        call.words(&[2, 0, 0, 0, 5, 0, 0, 0]);
        Ok(call)
    };
    // RFC 8881 §18.46.3. Seed an unexpired lease in the past so each
    // call can be checked independently without waiting for a clock tick.
    let baseline = 99;
    // What the client had last renewed at, ageing it again.
    let reset = || -> Result<u64> {
        let was = f.export.renewed(session).ok_or(BAD_XDR)?;
        f.export.set_renewed(session, baseline)?;
        Ok(was)
    };
    let _ = reset()?;

    // RFC 8881 §2.10.6.4 permits REP_TOO_BIG at SEQUENCE even if the
    // echoed tag makes that error itself exceed ca_maxresponsesize.
    //= rfc8881.txt#section-2.10.6.4
    //= type=test
    //# A replier MAY return
    //# NFS4ERR_REP_TOO_BIG in the reply to SEQUENCE or CB_SEQUENCE, even if
    //# the response would still exceed ca_maxresponsesize.
    for (length, bytes) in [(212, 256), (213, 260)] {
        let tag = vec![b't'; length];
        let request = commit(&tag)?;
        let mut out = Output::default();
        out.words(&[0, 1, 1, 0, 0, 0, 0]);
        compound(
            &mut Input(&request.0),
            &mut out,
            &f.export,
            &mut Call::new(request.0.len() + 64, &mut Bindings::default()),
        )?;
        assert_eq!(out.0.len() - 4, bytes);
        let mut reply = Input(&out.0);
        reply.take(28)?;
        assert_eq!(reply.word()?, 10066);
        assert_eq!(reply.opaque(1024)?, tag);
        assert_eq!(reply.word()?, 1);
        assert_eq!(reply.word()?, 53);
        assert_eq!(reply.word()?, 10066);
        reply.end()?;
        assert_eq!(reset()?, baseline);
        //= rfc8881.txt#section-2.10.6.1.2
        //= type=test
        //# The replier MUST NOT modify the reply
        //# cache entry for the slot whenever an error is returned from SEQUENCE
        //# or CB_SEQUENCE.
        assert_eq!(f.run(&remove, 0, 4)?, original);
        assert!(reset()? > baseline);
        assert_eq!(fs::read(&path)?, b"replacement");
    }

    // SEQUENCE succeeds on both the corrected request and its uncached
    // retry. NOFILEHANDLE and RETRY_UNCACHED_REP occur at COMMIT.
    // Both rejected calls carried sequence 2; the corrected call reuses it.
    //= rfc8881.txt#section-2.10.6.1.2
    //= type=test
    //# Any time SEQUENCE or CB_SEQUENCE returns an error, the sequence ID of
    //# the slot MUST NOT change.
    let corrected = commit(b"")?;
    for status in [10020, 10068] {
        let result = f.run(&corrected, status, 2)?;
        let mut reply = Input(&result);
        assert_eq!(reply.word()?, 5);
        assert_eq!(reply.word()?, status);
        reply.end()?;
        assert!(reset()? > baseline);
    }
    Ok(())
}

#[test]
fn uncached_tagged_write_obeys_full_reply_limit() -> Result<()> {
    let f = Fixture::new()?;
    let path = f.root.join("file");
    fs::write(&path, b"original")?;
    for (tag, status) in [(132, 10066), (128, 0)] {
        let mut x = Output::default();
        x.opaque(&vec![b't'; tag])?;
        x.words(&[1, 5, 53]);
        x.0.extend_from_slice(&f.session(64)?);
        x.words(&[1, 0, 0, 0, 24, 15]);
        x.opaque(b"v000")?;
        x.word(15);
        x.opaque(b"file")?;
        x.words(&[38, 0, 0, 0, 0, 0, 0, 0]);
        x.opaque(b"replaced")?;
        let reply = f.run(&x, status, 5)?;
        assert!(80 + tag + reply.len() <= 256);
        assert_eq!(
            fs::read(&path)?,
            if status == 0 {
                b"replaced"
            } else {
                b"original"
            }
        );
        // The slot advanced, but an uncached retry may not repeat the write.
        fs::write(&path, b"original")?;
        let retry = f.run(&x, 10068, 2)?;
        let mut r = Input(&retry);
        assert_eq!(r.word()?, 24);
        assert_eq!(r.word()?, 10068);
        r.end()?;
        assert_eq!(fs::read(&path)?, b"original");
    }
    Ok(())
}

#[test]
fn short_read_preserves_space_for_next_error() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("file"), b"abcdefgh")?;
    let mut x = f.request(132, 3)?;
    x.word(15);
    x.opaque(b"file")?;
    x.words(&[25, 0, 0, 0, 0, 0, 0, 8, 10]);
    let reply = f.run(&x, 10067, 6)?;
    let mut decoded = Input(&reply);
    decoded.take(24)?;
    assert_eq!(decoded.word()?, 25);
    assert_eq!(decoded.word()?, 0);
    assert!(!decoded.boolean()?);
    assert_eq!(decoded.opaque(8)?, b"abcd");
    assert_eq!(decoded.word()?, 10);
    assert_eq!(decoded.word()?, 10067);
    Ok(decoded.end()?)
}

#[test]
fn readdir_separates_client_maxcount_from_channel_limit() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("a"), [])?;
    fs::write(f.root.join("b"), [])?;
    // Fixed body, verifier, one entry with empty attributes, list terminator and EOF.
    for (cached, max, expected, count) in [
        (144, 1024, 10067, 4),
        (176, 32, 10005, 4),
        (176, 1024, 0, 5),
    ] {
        let mut x = f.request(cached, 2)?;
        x.words(&[26, 0, 0, 0, 0, 1024, max, 0, 10]);
        let reply = f.run(&x, expected, count)?;
        assert!(80 + reply.len() <= cached as usize);
        if expected == 0 {
            // Exactly one entry plus the following export-root GETFH.
            assert_eq!(80 + reply.len(), 176);
        }
    }
    Ok(())
}

#[test]
fn mandatory_errors_survive_an_uncached_retry() -> Result<()> {
    let f = Fixture::new()?;
    for (opcode, expected_op, status) in [
        (20, 20, 10004),
        (30, 30, 10004),
        (35, 35, 10004),
        (36, 36, 10004),
        (39, 39, 10004),
        (59, 10044, 10044),
        (10044, 10044, 10044),
    ] {
        let mut req = Output::default();
        req.words(&[0, 1, 2, 53]);
        req.0.extend_from_slice(&f.session(256)?);
        req.words(&[1, 0, 0, 0, opcode]);
        let first = f.run(&req, status, 2)?;
        let mut x = Input(&first);
        assert_eq!(x.word()?, expected_op);
        assert_eq!(x.word()?, status);
        x.end()?;
        assert_eq!(first, f.run(&req, status, 2)?);
    }
    Ok(())
}

#[test]
fn set_ssv_requires_negotiated_state_protection() -> Result<()> {
    let f = Fixture::new()?;
    let mut req = f.request(256, 1)?;
    req.words(&[54, 0, 0]);
    let first = f.run(&req, 22, 4)?;
    assert_eq!(first, f.run(&req, 22, 4)?);
    Ok(())
}

fn standalone(op: u32, id: &[u8; 16], args: &[u32]) -> Output {
    let mut request = Output::default();
    request.words(&[0, 1, 1, op]);
    request.0.extend_from_slice(id);
    request.words(args);
    request
}

fn status(f: &Fixture, bindings: &mut Bindings, request: &Output) -> Result<u32> {
    let mut out = Output::default();
    out.words(&[0, 1, 1, 0, 0, 0, 0]);
    compound(
        &mut Input(&request.0),
        &mut out,
        &f.export,
        &mut Call::new(request.0.len() + 64, bindings),
    )?;
    let mut x = Input(&out.0);
    x.take(28)?;
    Ok(x.word()?)
}

#[test]
fn destruction_requires_association_with_the_target_session() -> Result<()> {
    let f = Fixture::new()?;
    let id = f.session(256)?;
    let destroy = standalone(44, &id, &[]);
    let sibling = f.session(256)?;
    let mut link = Bindings::default();
    let mut second = Bindings::default();
    assert_eq!(status(&f, &mut link, &destroy)?, 10055);
    let mut other = standalone(53, &sibling, &[1, 0, 0, 1]);
    other.patch(8, 2)?;
    other.word(44);
    other.0.extend_from_slice(&id);
    assert_eq!(status(&f, &mut link, &other)?, 10055);
    // SP4_NONE sequence and a replay associate two different transports.
    let sequence = standalone(53, &id, &[1, 0, 0, 1]);
    assert_eq!(status(&f, &mut link, &sequence)?, 0);
    assert_eq!(status(&f, &mut second, &sequence)?, 0);
    assert_eq!(status(&f, &mut second, &destroy)?, 0);
    assert_eq!(status(&f, &mut link, &destroy)?, 10052);
    assert_eq!(status(&f, &mut link, &standalone(44, &sibling, &[]))?, 0);
    Ok(())
}

// DSESS9006. RFC 8881 18.37.3: DESTROY_SESSION discards the reply cache but
// "locks, delegations, layouts, wants, and the lease, which are all tied to
// the client ID, are not affected". A request still running on the session
// (the LOCK of the pynfs race) is never torn down underneath: the destroy is
// DELAY until the request has finished, and the state its OPEN created is
// still the client's afterwards, so DESTROY_CLIENTID is CLIENTID_BUSY.
#[test]
fn destroying_a_session_waits_for_a_running_request_and_keeps_the_clients_state() -> Result<()> {
    let f = Fixture::new()?;
    let id = f.session(256)?;
    let open = open_in(&f, id, 1, CREATE_NULL, b"item")?;
    f.run(&open, 0, 4)?;
    let client = f.export.client_of(id)?;
    assert!(f.export.has_state(client));
    let mut link = Bindings::default();
    let sequence = standalone(53, &id, &[2, 0, 0, 1]);
    assert_eq!(status(&f, &mut link, &sequence)?, 0);
    let destroy = standalone(44, &id, &[]);
    let running = f.export.hold_slot(id, 0, 3)?;
    assert_eq!(status(&f, &mut link, &destroy)?, 10008, "request in flight");
    drop(running);
    assert_eq!(status(&f, &mut link, &destroy)?, 0);
    assert_eq!(status(&f, &mut link, &destroy)?, 10052);
    assert!(f.export.has_state(client), "the client's state stays");
    let mut destroy_client = Output::default();
    destroy_client.words(&[0, 1, 1, 57]);
    destroy_client.quad(client.0);
    assert_eq!(status(&f, &mut link, &destroy_client)?, 10074);
    Ok(())
}

#[test]
fn destruction_from_a_sibling_forechannel_accepts_a_back_bound_target() -> Result<()> {
    let f = Fixture::new()?;
    let target = f.session(256)?;
    let sibling = f.session(256)?;
    let mut link = Bindings::default();
    assert_eq!(status(&f, &mut link, &standalone(41, &target, &[2, 0]))?, 0);
    let mut destroy = standalone(53, &sibling, &[1, 0, 0, 1]);
    destroy.patch(8, 2)?;
    destroy.word(44);
    destroy.0.extend_from_slice(&target);
    assert_eq!(status(&f, &mut link, &destroy)?, 0);
    Ok(())
}

#[test]
fn binding_preserves_the_direction_of_each_association() -> Result<()> {
    let f = Fixture::new()?;
    let id = f.session(256)?;
    let mut link = Bindings::default();
    // RFC 8881 §15.1.1.1: a value outside channel_dir_from_client4 is BADXDR.
    for dir in [0, 4, 5, 6, 8, u32::MAX] {
        assert_eq!(
            status(&f, &mut link, &standalone(41, &id, &[dir, 0]))?,
            10036
        );
    }
    assert_eq!(status(&f, &mut link, &standalone(44, &id, &[]))?, 10055);
    for dir in [1, 3, 1] {
        assert_eq!(status(&f, &mut link, &standalone(41, &id, &[dir, 1]))?, 0);
    }
    assert_eq!(status(&f, &mut link, &standalone(41, &id, &[2, 0]))?, 22);
    assert_eq!(status(&f, &mut link, &standalone(41, &id, &[7, 0]))?, 22);
    for cases in [
        [(2, 0), (7, 0), (2, 0), (1, 22), (3, 22)],
        [(7, 0), (3, 0), (7, 0), (1, 22), (2, 22)],
    ] {
        let mut other = Bindings::default();
        for (dir, expected) in cases {
            assert_eq!(
                status(&f, &mut other, &standalone(41, &id, &[dir, 0]))?,
                expected
            );
        }
    }
    assert_eq!(status(&f, &mut link, &standalone(44, &id, &[]))?, 0);
    Ok(())
}

#[test]
fn exact_request_grant_excludes_every_rpc_fragment_marker() -> Result<()> {
    use std::sync::atomic::AtomicBool;

    const LAST: u32 = 1 << 31;
    const GRANT: usize = 8192;
    // AUTH_SYS stamp, counted machine name, uid, gid and empty group list.
    // The second name needs three padding bytes. Both verifiers are AUTH_NONE.
    for (machine, credential, header) in [
        (b"node".as_slice(), 24, 64),
        (b"benchmark".as_slice(), 32, 72),
    ] {
        // Ten extra PUTROOTFH operations exceed ca_maxoperations.
        // Test both limits together, with operation count taking priority.
        for (split, total, extra, status) in [
            (false, GRANT, 0, 0),
            (true, GRANT, 0, 0),
            (false, GRANT + 4, 0, 10065),
            (true, GRANT + 4, 0, 10065),
            (true, GRANT, 10, 10070),
            (true, GRANT + 4, 10, 10070),
        ] {
            // Independent first calls keep both framing choices on the execute path.
            let f = Fixture::new()?;
            let path = f.root.join("file");
            fs::write(&path, [])?;
            let mut rpc = Output::default();
            rpc.words(&[7, 0, 2, 100003, 4, 1, 1, credential, 0]);
            rpc.opaque(machine)?;
            rpc.words(&[1000, 1000, 0, 0, 0]);
            assert_eq!(rpc.0.len(), header);

            // COMPOUND 12, SEQUENCE 36, PUTROOTFH 4, two LOOKUPs 24,
            // WRITE 36 plus data, COMMIT 16 and READ 32.
            let mut body = f.request(256, 4 + extra)?;
            body.word(15);
            body.opaque(b"file")?;
            body.words(&[38, 0, 0, 0, 0, 0, 0, 0]);
            let end = total - extra as usize * 4;
            let length = end - header - (12 + 36 + 4 + 24 + 36 + 16 + 32);
            let data: Vec<_> = (0..=255u8).cycle().take(length).collect();
            body.opaque(&data)?;
            body.words(&[5, 0, 0, 0, 25, 0, 0, 0, 0]);
            body.quad(u64::try_from(length - 32).map_err(|_| BAD_XDR)?);
            body.word(32);
            for _ in 0..extra {
                body.word(24);
            }
            rpc.0.extend_from_slice(&body.0);
            assert_eq!(rpc.0.len(), total);

            // Split inside XID, credential, verifier, WRITE data, COMMIT and READ.
            let cuts = [3, 41, header - 3, 4097, end - 39, end - 6];
            let mut wire = Output::default();
            let mut start = 0;
            for &end in if split { cuts.as_slice() } else { &[] } {
                wire.word(u32::try_from(end - start).map_err(|_| BAD_XDR)?);
                wire.0
                    .extend_from_slice(rpc.0.get(start..end).ok_or(BAD_XDR)?);
                start = end;
            }
            wire.word(LAST | u32::try_from(total - start).map_err(|_| BAD_XDR)?);
            wire.0.extend_from_slice(rpc.0.get(start..).ok_or(BAD_XDR)?);

            // A finite reader reaches EOF when the server asks for the next RPC.
            let mut reply = Vec::new();
            let result = crate::rpc::connection(
                wire.0.as_slice(),
                &mut reply,
                &f.export,
                &AtomicBool::new(false),
            );
            assert_eq!(
                result.err().map(|e| e.kind()),
                Some(std::io::ErrorKind::UnexpectedEof)
            );
            let mut x = Input(&reply);
            if status != 0 {
                for word in [LAST | 44, 7, 1, 0, 0, 0, 0, status, 0, 1, 53, status] {
                    assert_eq!(x.word()?, word);
                }
                x.end()?;
                assert!(fs::read(path)?.is_empty());
                continue;
            }
            for word in [LAST | 192, 7, 1, 0, 0, 0, 0, 0, 0, 7, 53, 0] {
                assert_eq!(x.word()?, word);
            }
            assert_eq!(x.take(16)?, body.0.get(16..32).ok_or(BAD_XDR)?);
            assert_eq!(x.word()?, 1);
            x.take(16)?; // slot, highest, target and callback flags
            for word in [24, 0, 15, 0, 15, 0, 38, 0] {
                assert_eq!(x.word()?, word);
            }
            assert_eq!(x.word()? as usize, length);
            assert_eq!(x.word()?, 0); // UNSTABLE
            let verifier = x.fixed::<8>()?;
            assert_eq!((x.word()?, x.word()?), (5, 0));
            assert_eq!(x.fixed::<8>()?, verifier);
            assert_eq!((x.word()?, x.word()?, x.boolean()?), (25, 0, true));
            assert_eq!(x.opaque(32)?, data.get(length - 32..).ok_or(BAD_XDR)?);
            x.end()?;
            assert_eq!(fs::read(path)?, data);
        }
    }
    Ok(())
}

#[test]
fn request_limits_are_inclusive_before_slot_selection() {
    use glidenfs_kernels::session_replay::admit_request;
    for (ops, bytes) in [(0, 0), (4, 8192), (16, 69632), (u32::MAX, u32::MAX)] {
        let len = bytes as usize;
        assert_eq!(admit_request(ops, len, len, ops, bytes), Ok(()));
        if let Some(over) = len.checked_add(1) {
            assert_eq!(admit_request(ops, over, 0, ops, bytes), Err(10065));
            assert_eq!(admit_request(ops, len, over, ops, bytes), Err(10065));
        }
        if let Some(extra) = ops.checked_add(1) {
            assert_eq!(admit_request(extra, len, len, ops, bytes), Err(10070));
            assert_eq!(admit_request(extra, usize::MAX, 0, ops, bytes), Err(10070));
        }
    }
}

#[test]
fn commit_compound_status_follows_the_last_executed_operation() -> Result<()> {
    let f = Fixture::new()?;
    // COMMIT outside a session stops immediately, even with a trailing GETFH.
    let mut expected = Output::default();
    expected.words(&[10071, 0, 1, 5, 10071]);
    for count in [1, 2] {
        let mut request = Output::default();
        request.words(&[0, 1, count, 5, 0, 37, 601]);
        if count == 2 {
            request.word(10);
        }
        assert_eq!(
            f.dispatch(&request)?.0.get(28..),
            Some(expected.0.as_slice())
        );
    }

    // After a successful COMMIT and GETFH, LOOKUP on this regular file
    // fails with NOTDIR. The final GETFH must have no result.
    let mut file = dirty_file(&f)?;
    file.first.patch(8, 6)?;
    file.first.word(15);
    file.first.opaque(b"child")?;
    file.first.word(10);
    let mut result = Output(file.success);
    result.words(&[15, 20]);
    for _ in 0..2 {
        assert_eq!(f.run(&file.first, 20, 5)?, result.0);
    }
    Ok(())
}

#[test]
fn oversized_commit_preserves_remove_and_write_prefix() -> Result<()> {
    let f = Fixture::new()?;
    let victim = f.root.join("name");
    let file = f.root.join("data");
    fs::write(&victim, b"first")?;
    fs::write(&file, [])?;

    // Re-executing serial 1 would remove the replacement.
    let mut prior = f.request(256, 1)?;
    prior.word(28);
    prior.opaque(b"name")?;
    let saved = f.run(&prior, 0, 4)?;
    assert!(!victim.try_exists()?);
    fs::write(&victim, b"second")?;

    // At the exact grant the same prefix must remove the name and write
    // the other file. RPC 64, COMPOUND 12, SEQUENCE 36, PUTROOTFH 4,
    // LOOKUP, REMOVE and LOOKUP 36, WRITE 36 plus data, COMMIT 16.
    const DATA: usize = 8192 - (64 + 12 + 36 + 4 + 36 + 36 + 16);
    let request = |excess: usize, cache| -> Result<Output> {
        let mut x = Output(prior.0.clone());
        x.patch(8, 7)?;
        x.patch(32, 2)?;
        x.patch(44, cache)?;
        x.word(15);
        x.opaque(b"data")?;
        x.words(&[38, 0, 0, 0, 0, 0, 0, 0]);
        x.opaque(&vec![b'x'; DATA + excess])?;
        x.words(&[5, 0, 0, 0]);
        assert_eq!(64 + x.0.len(), 8192 + excess);
        Ok(x)
    };
    for cache in [0, 1] {
        // Cross at each word of COMMIT, then in the preceding WRITE.
        for excess in [4, 8, 12, 16, 20] {
            let reply = f.dispatch(&request(excess, cache)?)?;
            let mut expected = Output::default();
            expected.words(&[10065, 0, 1, 53, 10065]);
            assert_eq!(reply.0.get(28..), Some(expected.0.as_slice()));
            assert_eq!(fs::read(&victim)?, b"second");
            assert!(fs::read(&file)?.is_empty());
            assert_eq!(f.run(&prior, 0, 4)?, saved);
            assert_eq!(fs::read(&victim)?, b"second");
        }
    }
    let exact = request(0, 1)?;
    let success = f.run(&exact, 0, 7)?;
    assert!(!victim.try_exists()?);
    assert_eq!(fs::read(&file)?, vec![b'x'; DATA]);
    fs::write(&victim, b"third")?;
    assert_eq!(f.run(&exact, 0, 7)?, success);
    assert_eq!(fs::read(victim)?, b"third");
    Ok(())
}

#[test]
fn session_operations_without_sequence_must_be_the_only_operation() -> Result<()> {
    // RFC 8881 §§18.34.3, 18.35.3, 18.36.3, 18.37.3, 18.50.3: without a
    // SEQUENCE these operations MUST be alone, else NFS4ERR_NOT_ONLY_OP.
    let f = Fixture::new()?;
    for op in [41, 42, 43, 44, 57] {
        let mut request = Output::default();
        request.words(&[0, 1, 2, op]);
        let mut link = Bindings::default();
        assert_eq!(status(&f, &mut link, &request)?, 10081, "op {op}");
    }
    Ok(())
}

#[test]
fn sequence_after_the_first_operation_is_sequence_pos() -> Result<()> {
    // RFC 8881 §18.46.3: SEQUENCE MUST be first, else NFS4ERR_SEQUENCE_POS.
    let f = Fixture::new()?;
    let id = f.session(256)?;
    let mut request = standalone(53, &id, &[1, 0, 0, 1]);
    request.patch(8, 2)?;
    request.word(53);
    request.0.extend_from_slice(&id);
    request.words(&[2, 0, 0, 1]);
    assert_eq!(status(&f, &mut Bindings::default(), &request)?, 10064);
    Ok(())
}

#[test]
fn bind_to_an_unknown_session_is_badsession() -> Result<()> {
    // RFC 8881 §18.34.3 and §15.1.11.1: the session ID is unknown.
    let f = Fixture::new()?;
    let request = standalone(41, &[9; 16], &[1, 0]);
    assert_eq!(status(&f, &mut Bindings::default(), &request)?, 10052);
    Ok(())
}

#[test]
fn bind_grants_the_requested_channel_and_stays_off_rdma() -> Result<()> {
    // RFC 8881 §18.34.3: FORE->FORE, BACK->BACK, FORE_OR_BOTH->FORE or BOTH,
    // BACK_OR_BOTH->BACK or BOTH. This transport never uses RDMA mode.
    let f = Fixture::new()?;
    let id = f.session(256)?;
    for (asked, allowed) in [(1, &[1][..]), (2, &[2]), (3, &[1, 3]), (7, &[2, 3])] {
        let mut out = Output::default();
        out.words(&[0, 1, 1, 0, 0, 0, 0]);
        let request = standalone(41, &id, &[asked, 1]);
        compound(
            &mut Input(&request.0),
            &mut out,
            &f.export,
            &mut Call::new(request.0.len() + 64, &mut Bindings::default()),
        )?;
        let mut x = Input(&out.0);
        x.take(28)?;
        assert_eq!(x.word()?, 0);
        x.opaque(1024)?;
        assert_eq!((x.word()?, x.word()?, x.word()?), (1, 41, 0));
        assert_eq!(x.fixed::<16>()?, id);
        let granted = x.word()?;
        assert!(
            allowed.contains(&granted),
            "asked {asked}, granted {granted}"
        );
        assert_eq!(x.word()?, 0);
    }
    Ok(())
}

#[test]
fn destroy_clientid_is_busy_while_the_client_has_a_session() -> Result<()> {
    // RFC 8881 §18.50.3: a client ID with sessions MUST get CLIENTID_BUSY,
    // also from a SEQUENCE on a session of the same client; an unknown
    // client ID is STALE_CLIENTID.
    let f = Fixture::new()?;
    let id = f.session(256)?;
    let client = f.export.client_of(id)?;
    let mut standalone_destroy = Output::default();
    standalone_destroy.words(&[0, 1, 1, 57]);
    standalone_destroy.quad(client.0);
    let mut link = Bindings::default();
    assert_eq!(status(&f, &mut link, &standalone_destroy)?, 10074);
    let mut inside = standalone(53, &id, &[1, 0, 0, 1]);
    inside.patch(8, 2)?;
    inside.word(57);
    inside.quad(client.0);
    assert_eq!(status(&f, &mut link, &inside)?, 10074);
    let mut unknown = Output::default();
    unknown.words(&[0, 1, 1, 57]);
    unknown.quad(client.0 ^ 1);
    assert_eq!(status(&f, &mut link, &unknown)?, 10022);
    Ok(())
}

// RFC 8881 18.51 and 18.16.3 through the COMPOUND dispatcher. A client that
// has not sent its global RECLAIM_COMPLETE is not "complete" (Fixture::session
// sends it, `fresh_session` does not).
impl Fixture {
    // SEQUENCE (slot 0, `serial`) followed by the given operations.
    fn steps(&self, session: [u8; 16], serial: u32, ops: &[&[u32]]) -> Result<Output> {
        let mut x = Output::default();
        x.words(&[0, 1, 1 + u32::try_from(ops.len()).map_err(|_| BAD_XDR)?, 53]);
        x.0.extend_from_slice(&session);
        x.words(&[serial, 0, 0, 0]);
        for op in ops {
            x.words(op);
        }
        Ok(x)
    }
}

fn be(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

const PUTROOTFH: &[u32] = &[24];
const RECLAIM_COMPLETE: &[u32] = &[58, 0];

// PUTROOTFH, LOOKUP v000, then OPEN of "item" with the given tail after the
// owner: the open-how and claim words, then the name for CLAIM_NULL.
fn open_in(
    f: &Fixture,
    session: [u8; 16],
    serial: u32,
    tail: &[u32],
    name: &[u8],
) -> Result<Output> {
    let mut x = f.steps(session, serial, &[PUTROOTFH, &[15, 4, 0x7630_3030]])?;
    x.patch(8, 4)?; // SEQUENCE, PUTROOTFH, LOOKUP and the OPEN below
    x.words(&[18, 0, 3, 0, 0, 0]);
    x.opaque(b"owner")?;
    x.words(tail);
    if !name.is_empty() {
        x.opaque(name)?;
    }
    Ok(x)
}

const CREATE_NULL: &[u32] = &[1, 1, 0, 0, 0]; // OPEN4_CREATE, GUARDED, no attrs, CLAIM_NULL
const PREVIOUS: &[u32] = &[0, 1, 0]; // NOCREATE, CLAIM_PREVIOUS, no delegation

#[test]
fn reclaim_complete_for_one_fs_needs_a_filehandle_and_completes_nothing() -> Result<()> {
    let f = Fixture::new()?;
    let (session, _) = f.fresh_session(256)?;
    // 18.51.3: rca_one_fs TRUE requires a current filehandle.
    let bare = f.steps(session, 1, &[&[58, 1]])?;
    assert_eq!(f.run(&bare, 10020, 2)?, be(&[58, 10020]));
    // With one, a filesystem that is not migrating makes it a no-op: OK.
    let with = f.steps(session, 2, &[PUTROOTFH, &[58, 1]])?;
    assert_eq!(f.run(&with, 0, 3)?, be(&[24, 0, 58, 0]));
    // It did not complete the global recovery: a non-reclaim OPEN is GRACE.
    let open = open_in(&f, session, 3, CREATE_NULL, b"item")?;
    assert_eq!(f.run(&open, 10013, 4)?, be(&[24, 0, 15, 0, 18, 10013]));
    Ok(())
}

// ST-O39. RFC 8881 2.10.6.1.3: a request retransmitted on the same slot with
// the same sequence ID gets the cached reply and does not execute again. A
// GUARDED create is the witness: a second execution would be NFS4ERR_EXIST,
// and a second OPEN of the file would bump the stateid's seqid.
#[test]
fn a_replayed_open_returns_the_cached_reply_and_does_not_open_again() -> Result<()> {
    const CACHE_THIS: usize = 44; // byte offset of sa_cachethis in the request
    let f = Fixture::new()?;
    let session = f.session(256)?;
    let mut open = open_in(&f, session, 1, CREATE_NULL, b"item")?;
    open.patch(CACHE_THIS, 1)?;
    let first = f.dispatch(&open)?;
    let second = f.dispatch(&open)?;
    assert_eq!(first.0, second.0);
    let mut x = Input(&first.0);
    x.take(28)?;
    assert_eq!(x.word()?, 0, "the first OPEN succeeded");
    // The next sequence ID runs: the file exists now, so the same create is EXIST.
    let mut again = open_in(&f, session, 2, CREATE_NULL, b"item")?;
    again.patch(CACHE_THIS, 1)?;
    f.run(&again, 17, 4)?;
    Ok(())
}

// ST-O28. RFC 8881 18.16.4: a server that does not grant BIND_PRINC_STATEID
// "MUST NOT require" the credentials of a later READ or WRITE to match the
// OPEN's. This server never grants it, so a stateid works for whichever
// principal the session's RPCs carry.
#[test]
fn an_open_stateid_works_for_another_principal_of_the_same_session() -> Result<()> {
    const LOOKUP_ITEM: &[u32] = &[15, 4, 0x6974_656d];
    let f = Fixture::new()?;
    fs::write(f.root.join("item"), b"data")?;
    let session = f.session(256)?;
    let open = open_in(&f, session, 1, &[0, 0], b"item")?;
    let out = f.dispatch(&open)?;
    let mut x = Input(&out.0);
    x.take(28)?;
    assert_eq!(x.word()?, 0);
    x.opaque(1024)?;
    assert_eq!(x.word()?, 4);
    x.take(44)?;
    assert_eq!([x.word()?, x.word()?, x.word()?, x.word()?], [24, 0, 15, 0]);
    assert_eq!((x.word()?, x.word()?), (18, 0));
    let stateid: [u8; 16] = x.fixed()?;
    let bob = kernels_principal_bob();
    for (serial, who) in [(2, None), (3, Some(bob))] {
        let mut read = f.steps(
            session,
            serial,
            &[PUTROOTFH, &[15, 4, 0x7630_3030], LOOKUP_ITEM],
        )?;
        read.patch(8, 5)?;
        read.word(25);
        read.0.extend_from_slice(&stateid);
        read.words(&[0, 0, 4]);
        let mut bindings = Bindings::default();
        if let Some(who) = who {
            bindings.principal = Some(std::sync::Arc::new(who));
        }
        let mut out = Output::default();
        out.words(&[0, 1, 1, 0, 0, 0, 0]);
        compound(
            &mut Input(&read.0),
            &mut out,
            &f.export,
            &mut Call::new(read.0.len() + 64, &mut bindings),
        )?;
        let mut x = Input(&out.0);
        x.take(28)?;
        assert_eq!(x.word()?, 0, "serial {serial}");
        assert!(out.0.ends_with(b"data"), "serial {serial}");
    }
    Ok(())
}

fn kernels_principal_bob() -> glidenfs_kernels::admission::Principal {
    crate::testing::named("bob")
}

#[test]
fn a_non_reclaim_open_waits_for_the_global_reclaim_complete() -> Result<()> {
    let f = Fixture::new()?;
    let (session, _) = f.fresh_session(256)?;
    let open = open_in(&f, session, 1, CREATE_NULL, b"item")?;
    assert_eq!(f.run(&open, 10013, 4)?, be(&[24, 0, 15, 0, 18, 10013]));
    assert!(!f.root.join("item").try_exists()?);
    let done = f.steps(session, 2, &[RECLAIM_COMPLETE])?;
    assert_eq!(f.run(&done, 0, 2)?, be(&[58, 0]));
    let open = open_in(&f, session, 3, CREATE_NULL, b"item")?;
    f.run(&open, 0, 4)?;
    assert!(f.root.join("item").try_exists()?);
    Ok(())
}

#[test]
fn a_reclaim_after_reclaim_complete_is_no_grace() -> Result<()> {
    let f = Fixture::new()?;
    let (session, _) = f.fresh_session(256)?;
    // This server has no recovery in progress, so a reclaim never has a role.
    let before = open_in(&f, session, 1, PREVIOUS, b"")?;
    assert_eq!(f.run(&before, 10033, 4)?, be(&[24, 0, 15, 0, 18, 10033]));
    let done = f.steps(session, 2, &[RECLAIM_COMPLETE])?;
    f.run(&done, 0, 2)?;
    let after = open_in(&f, session, 3, PREVIOUS, b"")?;
    assert_eq!(f.run(&after, 10033, 4)?, be(&[24, 0, 15, 0, 18, 10033]));
    Ok(())
}

const LOOKUP_ITEM: &[u32] = &[15, 4, 0x6974_656d];
const LOOKUP_V000: &[u32] = &[15, 4, 0x7630_3030];
const BAD_STATEID: u32 = 10025;

// CLOSE of `stateid` (seqid word ignored, 18.2.3) on /v000/item.
fn close_item(f: &Fixture, session: [u8; 16], serial: u32, stateid: &[u32; 4]) -> Result<Output> {
    let mut close = vec![4, 0];
    close.extend_from_slice(stateid);
    f.steps(
        session,
        serial,
        &[PUTROOTFH, LOOKUP_V000, LOOKUP_ITEM, &close],
    )
}

// RFC 8881 2.10.2.2 ("successive operations from one state owner MAY go over
// different sessions") and 18.46.4 ("the server MUST maintain a mapping of
// session ID to client ID to validate stateid-taking operations"): a stateid
// belongs to the client of the session it arrived on, not to the session.
#[test]
fn a_stateid_belongs_to_the_client_of_the_session_it_arrives_on() -> Result<()> {
    let f = Fixture::new()?;
    let (opener, client) = f.fresh_session(256)?;
    let sibling = f.create_session(client, 2, 256)?;
    let (stranger, other) = f.fresh_session(256)?;
    f.export.reclaim_completed(client)?;
    f.export.reclaim_completed(other)?;
    let open = open_in(&f, opener, 1, CREATE_NULL, b"item")?;
    let reply = f.run(&open, 0, 4)?;
    // PUTROOTFH, LOOKUP, then OPEN: status, then the stateid (seqid, other).
    let mut x = Input(&reply);
    x.take(24)?;
    let stateid = [x.word()?, x.word()?, x.word()?, x.word()?];
    // Another client's session cannot close it, and the open survives.
    let stolen = close_item(&f, stranger, 1, &stateid)?;
    assert_eq!(
        f.run(&stolen, BAD_STATEID, 5)?,
        be(&[24, 0, 15, 0, 15, 0, 4, BAD_STATEID])
    );
    // A second session of the same client can.
    let closed = close_item(&f, sibling, 1, &stateid)?;
    let reply = f.run(&closed, 0, 5)?;
    assert!(reply.starts_with(&be(&[24, 0, 15, 0, 15, 0, 4, 0])));
    // The stateid is gone for every session of the client afterwards.
    let again = close_item(&f, opener, 2, &stateid)?;
    assert_eq!(
        f.run(&again, BAD_STATEID, 5)?,
        be(&[24, 0, 15, 0, 15, 0, 4, BAD_STATEID])
    );
    Ok(())
}

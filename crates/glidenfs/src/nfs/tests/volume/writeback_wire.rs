//! WRITE and COMMIT rows that used to be unit tests of
//! `volume/writeback/tests.rs`, through COMPOUND (RFC 8881 §18.3, §18.32).
//! Each test quotes the RFC text its expectation comes from.
use super::namespace::{named, raw};
use super::state_rows::{ACCESS_BOTH, CURRENT};
use super::*;
use crate::status::{BAD_XDR, IO, ISDIR, SYMLINK};

const OP_REMOVE: u32 = 28;
const OP_SAVEFH: u32 = 32;
const OP_RESTOREFH: u32 = 31;
const OP_GETFH: u32 = 10;
const OP_PUTROOTFH: u32 = 24;
const OP_LOOKUP: u32 = 15;
const UNSTABLE: u32 = 0;
const DATA_SYNC: u32 = 1;
const FILE_SYNC: u32 = 2;

fn two_files(f: &Fixture) -> Result<()> {
    fs::write(f.root.join("item"), b"original")?;
    fs::write(f.root.join("other"), b"original")?;
    Ok(())
}

/// WRITE of `data` at 0 under the anonymous stateid: (committed, verifier).
fn put(f: &Fixture, p: &mut Peer, name: &[u8], stable: u32, data: &[u8]) -> Result<(u32, [u8; 8])> {
    let reply = f.on(p, name, &write(ANONYMOUS, 0, stable, data)?)?;
    assert_eq!(reply.status, 0, "WRITE stable_how {stable}");
    let w = reply.words();
    assert_eq!(
        w.first(),
        Some(&u32::try_from(data.len()).map_err(|_| BAD_XDR)?)
    );
    let committed = *w.get(1).ok_or(BAD_XDR)?;
    let verifier = reply.body.get(8..16).ok_or(BAD_XDR)?;
    Ok((committed, verifier.try_into().map_err(|_| BAD_XDR)?))
}

/// COMMIT of the whole file: its verifier.
fn flush(f: &Fixture, p: &mut Peer, name: &[u8]) -> Result<[u8; 8]> {
    let reply = f.on(p, name, &commit())?;
    assert_eq!(reply.status, 0, "COMMIT");
    reply
        .body
        .get(..8)
        .ok_or(BAD_XDR)?
        .try_into()
        .map_err(|_| BAD_XDR)
}

// RFC 8881 §18.32.3 and §18.3.3: "the write verifier ... MUST be unchanged
// during a single instance of the server", whichever client, file or
// stability level; a stable WRITE (§18.32.3: DATA_SYNC4 and FILE_SYNC4
// "committed to stable storage") has its data on disk when it returns.
#[test]
fn wb_one_write_verifier_across_clients_files_and_stability_levels() -> Result<()> {
    let f = Fixture::new()?;
    two_files(&f)?;
    let (mut a, mut b) = (f.caller(true)?, f.caller(true)?);
    let expected = flush(&f, &mut a, b"item")?;
    for (p, name) in [(&mut a, &b"item"[..]), (&mut b, &b"other"[..])] {
        assert_eq!(put(&f, p, name, UNSTABLE, b"unstable")?, (0, expected));
    }
    assert_eq!(flush(&f, &mut b, b"item")?, expected);
    let (level, verifier) = put(&f, &mut a, b"other", DATA_SYNC, b"datasync")?;
    assert!(matches!(level, DATA_SYNC | FILE_SYNC), "committed {level}");
    assert_eq!(verifier, expected);
    assert_eq!(flush(&f, &mut b, b"other")?, expected);
    assert_eq!(
        put(&f, &mut b, b"item", FILE_SYNC, b"filesync")?,
        (2, expected)
    );
    assert_eq!(flush(&f, &mut a, b"item")?, expected);
    assert_eq!(fs::read(f.root.join("item"))?, b"filesync");
    assert_eq!(fs::read(f.root.join("other"))?, b"datasync");
    Ok(())
}

// RFC 8881 §18.32.3: the verifier "MUST be unchanged during a single instance
// of the NFSv4.1 server and MUST be unique between instances". A new server
// instance over the same directory draws a new one, and loses no data.
#[test]
fn wb_a_new_server_instance_draws_a_new_write_verifier_without_data_loss() -> Result<()> {
    let f = Fixture::new()?;
    two_files(&f)?;
    let mut p = f.caller(true)?;
    let mut seen = std::collections::HashSet::from([flush(&f, &mut p, b"item")?]);
    for _ in 0..8 {
        let next = Fixture {
            root: PathBuf::from("/nonexistent/glidenfs-second-instance"),
            export: crate::testing::export(Volume::new(&f.root)?)?.into(),
            disk: None,
        };
        let mut q = next.caller(true)?;
        let before = flush(&next, &mut q, b"item")?;
        assert!(
            seen.insert(before),
            "a verifier was reused across instances"
        );
        assert_eq!(
            put(&next, &mut q, b"item", FILE_SYNC, b"original")?,
            (2, before)
        );
        assert_eq!(flush(&next, &mut q, b"item")?, before);
    }
    assert_eq!(fs::read(f.root.join("item"))?, b"original");
    Ok(())
}

// RFC 8881 §16.2.3.1.1: "COMMIT ... the current filehandle is not changed",
// and §16.2.3.1.2: an operation that "uses a stateid but returns none" leaves
// the current stateid, and SAVEFH/RESTOREFH carry the saved one. One COMPOUND
// opens `other`, saves it, opens `item`, commits it, closes the current
// stateid (which names `item`'s open), restores `other` and reads it with the
// restored current stateid: every step succeeds only if COMMIT changed none
// of them.
#[test]
fn wb_a_successful_commit_preserves_current_and_saved_handles_and_stateids() -> Result<()> {
    let f = Fixture::new()?;
    fs::write(f.root.join("item"), b"current")?;
    fs::write(f.root.join("other"), b"saved")?;
    let mut p = f.caller_sized(true, 8192, 8192)?;
    assert_eq!(put(&f, &mut p, b"item", UNSTABLE, b"flushed")?.0, 0);
    let steps = [
        open_fh(ACCESS_BOTH, 0, b"saved")?,
        raw(OP_SAVEFH, &[]),
        raw(OP_PUTROOTFH, &[]),
        named(OP_LOOKUP, b"v000")?,
        named(OP_LOOKUP, b"item")?,
        open_fh(ACCESS_BOTH, 0, b"current")?,
        commit(),
        close(CURRENT),
        raw(OP_RESTOREFH, &[]),
        read(CURRENT, 0, 5),
    ];
    let refs: Vec<&Output> = steps.iter().collect();
    let reply = f.at_all(&mut p, Place::Child(b"other"), &refs)?;
    assert_eq!(reply.status, 0, "the whole COMPOUND");
    assert!(
        reply.results.ends_with(b"saved\0\0\0"),
        "READ with the restored stateid returned the saved file"
    );
    assert_eq!(fs::read(f.root.join("item"))?, b"flushed");
    Ok(())
}

// RFC 8881 §18.3.3 and §18.32.3: a server event that may lose uncommitted
// data must change the write verifier. A failed durability barrier is such an
// event and the export has no in-place recovery, so it fails closed: no WRITE
// or COMMIT on any file of the fenced export returns a verifier, the old one
// included, so a client holding it never sees a success that hides the loss.
#[test]
fn wb_a_fenced_export_returns_no_verifier_from_any_write_or_commit() -> Result<()> {
    let f = Fixture::new()?;
    two_files(&f)?;
    let mut p = f.caller(true)?;
    f.export.fail_commit_for_test(b"item")?;
    for name in [&b"item"[..], b"other"] {
        assert_eq!(
            f.on(&mut p, name, &commit())?.status,
            IO.0,
            "COMMIT {name:?}"
        );
        for stable in [UNSTABLE, DATA_SYNC, FILE_SYNC] {
            let got = f.on(&mut p, name, &write(ANONYMOUS, 0, stable, b"x")?)?;
            assert_eq!(got.status, IO.0, "WRITE {name:?} stable {stable}");
            assert!(got.body.is_empty(), "no verifier in a failed reply");
        }
    }
    Ok(())
}

// RFC 8881 §18.32.3: "stable_how ... FILE_SYNC4": the server "may" commit at
// a stronger level; a file that was unlinked while open has nowhere to defer
// unstable data to, so a later WRITE through the open is committed
// FILE_SYNC4 and carries the instance's verifier.
#[test]
fn wb_a_write_to_an_unlinked_open_file_is_committed_stable() -> Result<()> {
    let f = Fixture::new()?;
    two_files(&f)?;
    let mut p = f.caller_sized(true, 8192, 8192)?;
    let fh = f.handle_of(&mut p, b"item")?;
    let expected = flush(&f, &mut p, b"item")?;
    let opened = f.on(&mut p, b"item", &open_fh(ACCESS_BOTH, 0, b"owner")?)?;
    assert_eq!(opened.status, 0);
    let held = opened.stateid()?;
    let first = f.at(&mut p, Place::Handle(&fh), &write(held, 0, UNSTABLE, b"a")?)?;
    assert_eq!(
        first.words().get(..2),
        Some(&[1, 0][..]),
        "an ordinary file defers it"
    );
    let mut remove = Output::default();
    remove.word(OP_REMOVE);
    remove.opaque(b"item")?;
    assert_eq!(f.on(&mut p, b"", &remove)?.status, 0, "REMOVE");
    assert!(!f.root.join("item").exists());
    let later = f.at(&mut p, Place::Handle(&fh), &write(held, 0, UNSTABLE, b"b")?)?;
    assert_eq!(later.status, 0);
    assert_eq!(
        later.words().get(..2),
        Some(&[1, 2][..]),
        "committed FILE_SYNC4"
    );
    assert_eq!(later.body.get(8..16), Some(&expected[..]));
    Ok(())
}

// RFC 8881 §18.3.2: COMMIT4args is `offset4 offset; count4 count`, twelve
// bytes. Fewer do not decode (BADXDR) and flush nothing; exactly twelve are
// consumed so the operation after COMMIT decodes (GETFH answers).
#[test]
fn wb_commit_consumes_exactly_twelve_bytes() -> Result<()> {
    let f = Fixture::new()?;
    two_files(&f)?;
    let mut p = f.caller(true)?;
    let mut args = Output::default();
    args.quad(0x0102_0304_0506_0708);
    args.word(0x090a_0b0c);
    for len in 0..12 {
        let short = raw(OP_COMMIT, args.0.get(..len).ok_or(BAD_XDR)?);
        let got = f.on(&mut p, b"item", &short)?.status;
        assert_eq!(got, BAD_XDR.0, "{len} bytes");
    }
    let (full, getfh) = (raw(OP_COMMIT, &args.0), raw(OP_GETFH, &[]));
    let reply = f.at_all(&mut p, Place::Child(b"item"), &[&full, &getfh])?;
    assert_eq!(reply.status, 0, "COMMIT then GETFH");
    Ok(())
}

// RFC 8881 §2.10.6.4 with §18.3: a COMMIT refused because its reply cannot
// fit has flushed nothing: the bytes stay pending for the COMMIT that follows.
#[test]
fn wb_a_commit_refused_for_its_reply_size_flushes_nothing() -> Result<()> {
    const REP_TOO_BIG: u32 = 10_066;
    let f = Fixture::new()?;
    two_files(&f)?;
    let mut p = f.caller_sized(true, 8192, 256)?;
    let change = getattr_change();
    let commit = commit();
    let mut refused = 0;
    for fill in 0..12 {
        put(&f, &mut p, b"item", UNSTABLE, b"unstable")?;
        let mut ops: Vec<&Output> = vec![&change; fill];
        ops.push(&commit);
        let status = f.at_all(&mut p, Place::Child(b"item"), &ops)?.status;
        let pending = f.export.pending_for_test(b"item")?;
        match status {
            0 => assert!(!pending, "{fill}: a COMMIT that succeeded flushed"),
            REP_TOO_BIG => {
                assert!(pending, "{fill}: a refused COMMIT flushed");
                refused += 1;
            }
            other => assert_eq!(other, 0, "{fill}"),
        }
    }
    assert!(refused > 0, "no COMPOUND was too big for COMMIT's reply");
    Ok(())
}

// §18.32.3: what the server answered UNSTABLE4 it still owes: an export that
// stops flushes it through the descriptor it kept, and says so when it cannot.
#[test]
fn wb_a_draining_export_flushes_what_is_pending_or_reports_it() -> Result<()> {
    let f = Fixture::new()?;
    two_files(&f)?;
    let mut p = f.caller(true)?;
    put(&f, &mut p, b"item", UNSTABLE, b"unstable")?;
    f.export.drain()?;
    put(&f, &mut p, b"other", UNSTABLE, b"unstable")?;
    // A descriptor that cannot be synced: the drain has to meet it.
    f.export.break_witness_for_test(b"other")?;
    assert!(
        f.export.drain().is_err(),
        "a lost flush is not a clean stop"
    );
    Ok(())
}

/// bitmap4 of attribute 33, mode (§5.8.2.15).
const MODE_ONLY: [u32; 3] = [2, 0, 1 << 1];

// RFC 8881 §18.32.3: UNSTABLE4 asks for no commitment, and §18.3.3 COMMIT
// "forces or flushes uncommitted, modified data to stable storage". A file
// created with a mode its creator cannot reopen is written through the open:
// its writes owe no flush each, and the open that wrote them can commit them.
// Audit reaudit-7b3490ae finding 4.
#[test]
fn wb_a_file_created_read_only_is_not_flushed_on_every_write() -> Result<()> {
    crate::volume::unprivileged::run(
        "nfs::tests::volume::writeback_wire::wb_a_file_created_read_only_is_not_flushed_on_every_write",
        || {
            for mode in [0o444, 0o000] {
                read_only_created(mode).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
            }
            Ok(())
        },
    )?;
    Ok(())
}

fn read_only_created(mode: u32) -> Result<()> {
    let f = Fixture::new()?;
    let mut a = f.caller(true)?;
    // OPEN4_CREATE, GUARDED4, mode, CLAIM_NULL.
    let mut how = vec![1, 1];
    how.extend(MODE_ONLY);
    how.extend([4, mode, 0]);
    let create = open_named(ACCESS_BOTH, 0, b"writer", &how, b"pack")?;
    let opened = f.at(&mut a, Place::Root, &create)?;
    assert_eq!(opened.status, 0, "OPEN create {mode:o}");
    let open = opened.stateid()?;
    let flushes = || f.export.volume.barriers_for_test().0;
    let mut offset = 0;
    for batch in 0..2 {
        let before = flushes();
        for _ in 0..3 {
            let reply = f.on(&mut a, b"pack", &write(open, offset, UNSTABLE, b"data")?)?;
            assert_eq!(reply.status, 0, "WRITE {mode:o}");
            assert_eq!(reply.words().get(1), Some(&UNSTABLE), "committed {mode:o}");
            offset += 4;
        }
        assert_eq!(
            flushes(),
            before,
            "WRITE flushed, mode {mode:o} batch {batch}"
        );
        assert_eq!(
            f.on(&mut a, b"pack", &commit())?.status,
            0,
            "COMMIT {mode:o}"
        );
        assert_eq!(flushes(), before + 1, "COMMIT, mode {mode:o} batch {batch}");
    }
    assert_eq!(f.on(&mut a, b"pack", &close(open))?.status, 0, "CLOSE");
    // A file made writable and then changed is as before: the open may not
    // commit, so its writes are made stable.
    let mut how = vec![1, 1];
    how.extend(MODE_ONLY);
    how.extend([4, 0o644, 0]);
    let create = open_named(ACCESS_BOTH, 0, b"writer", &how, b"plain")?;
    let plain = f.at(&mut a, Place::Root, &create)?;
    assert_eq!(plain.status, 0, "OPEN create 644");
    let plain = plain.stateid()?;
    fs::set_permissions(
        f.root.join("plain"),
        std::os::unix::fs::PermissionsExt::from_mode(mode),
    )?;
    let reply = f.on(&mut a, b"plain", &write(plain, 0, UNSTABLE, b"data")?)?;
    assert_eq!(reply.words().get(1), Some(&FILE_SYNC), "chmod {mode:o}");
    let path = f.root.join("pack");
    fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    assert_eq!(fs::read(path)?, b"data".repeat(6));
    Ok(())
}

// RFC 8881 §18.3.4 (COMMIT): only a regular file has data to commit; a
// symbolic link is NFS4ERR_SYMLINK and a directory NFS4ERR_ISDIR (§15.2 lists
// both for COMMIT), also for their owner.
#[test]
fn wb_commit_of_what_is_no_regular_file_names_its_type() -> Result<()> {
    let f = Fixture::new()?;
    std::os::unix::fs::symlink("target", f.root.join("l"))?;
    fs::create_dir(f.root.join("d"))?;
    let mut a = f.caller(true)?;
    for (name, status) in [(&b"l"[..], SYMLINK), (b"d", ISDIR)] {
        assert_eq!(f.on(&mut a, name, &commit())?.status, status.0);
    }
    Ok(())
}

// RFC 8881 §18.32.3: "If stable is UNSTABLE4, the server is free to commit any
// part of the data and the metadata to stable storage, including all or none".
// The server holds a writer back by writing its pages out itself, so what it
// answers does not change. COMMIT (§18.3.3) and FILE_SYNC4 (§18.32.3) leave
// nothing of the file unwritten. Audit row of onep/limits/bounds.md: dirty
// pages.
#[test]
fn a_volume_past_its_share_writes_out_and_a_small_writer_does_not_wait() -> Result<()> {
    const CHUNK: u64 = 4 << 10;
    let mut f = Fixture::new()?;
    fs::write(f.root.join("item"), b"")?;
    let mut a = f.caller(true)?;
    let open = open_fh(ACCESS_BOTH, 0, b"writer")?;
    let open = f.at(&mut a, Place::Child(b"item"), &open)?.stateid()?;
    let data = vec![7; 4 << 10];
    let mut send = |f: &mut Fixture, at: u64, stable: u32| -> Result<()> {
        let request = write(open, at * CHUNK, stable, &data)?;
        assert_eq!(f.on(&mut a, b"item", &request)?.status, 0, "WRITE {at}");
        Ok(())
    };
    let counts = |f: &Fixture| f.export.volume.account().unwritten().counts();
    // Every other volume of the machine is full of unwritten pages.
    f.export.volume.account().unwritten().others_hold(1 << 40);
    for at in 0..1024 {
        send(&mut f, at, UNSTABLE)?;
    }
    assert_eq!(
        counts(&f),
        (1024 * CHUNK, 0),
        "up to the floor nothing waits"
    );
    send(&mut f, 1024, UNSTABLE)?;
    assert_eq!(counts(&f), (0, 1), "past it the volume writes out its own");
    send(&mut f, 1025, UNSTABLE)?;
    send(&mut f, 1026, FILE_SYNC)?;
    assert_eq!(counts(&f), (0, 1), "a stable write covers what was before");
    send(&mut f, 1027, UNSTABLE)?;
    assert_eq!(f.on(&mut a, b"item", &commit())?.status, 0, "COMMIT");
    assert_eq!(counts(&f), (0, 1), "COMMIT leaves nothing counted");
    Ok(())
}

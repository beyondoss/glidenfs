//! Independent dispatcher tests for the gap rows of `verify/audit/io-recovery.md`.
//! Every expectation is derived from the RFC 8881 text cited at the test,
//! never from what the code returns. Tables are enumerated, not sampled.
#![allow(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::type_complexity,
    reason = "test tables on small known sizes"
)]
use super::*;
use crate::status::{
    BAD_STATE, FBIG, GRACE, ISDIR, NO_FH, RECLAIM_BAD, RECLAIM_CONFLICT, SHARE_DENIED,
};
use std::process::Command;

pub(super) const ANONYMOUS: [u8; 16] = [0; 16];
const BYPASS: [u8; 16] = [0xff; 16];
const READ: u32 = 1;
const WRITE: u32 = 2;
const BOTH: u32 = 3;

pub(super) fn export(
    content: &[u8],
    test: impl FnOnce(&Volume, &Arc<Node>, &Path) -> Result<()>,
) -> Result<()> {
    let root =
        std::env::temp_dir().join(format!("glidenfs-gaps-{:x}", u64::from_be_bytes(random()?)));
    std::fs::create_dir(&root)?;
    let run = || -> Result<()> {
        let path = root.join("file");
        std::fs::write(&path, content)?;
        let volume = Volume::new(&root)?;
        let node = volume.open_child(&volume.root, b"file")?;
        test(&volume, &node, &path)
    };
    let result = run();
    std::fs::remove_dir_all(root)?;
    result
}

fn id_bytes(id: StateId) -> [u8; 16] {
    let mut out = Output::default();
    id.encode(&mut out);
    out.0.try_into().unwrap_or([0; 16])
}

fn read(
    files: &mut Files<'_>,
    id: [u8; 16],
    offset: u64,
    count: u32,
    budget: Budget,
) -> Result<(bool, Vec<u8>)> {
    let mut args = Output::default();
    args.0.extend_from_slice(&id);
    args.quad(offset);
    args.word(count);
    let mut out = Output::default();
    files.operation(25, &mut Input(&args.0), &mut out, budget)?;
    let mut x = Input(&out.0);
    let eof = x.word()?;
    let data = x.opaque(usize::MAX)?.to_vec();
    x.end()?;
    Ok((eof == 1, data))
}

pub(super) fn write_op(
    files: &mut Files<'_>,
    id: [u8; 16],
    offset: u64,
    stable: u32,
    data: &[u8],
) -> Result<u32> {
    let mut args = Output::default();
    args.0.extend_from_slice(&id);
    args.quad(offset);
    args.word(stable);
    args.opaque(data)?;
    let mut out = Output::default();
    files.operation(38, &mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    Input(&out.0).word()
}

fn truncate(files: &mut Files<'_>, id: [u8; 16], size: u64) -> Result<()> {
    let mut args = Output::default();
    args.0.extend_from_slice(&id);
    args.words(&[1, 1 << 4]); // bitmap4 with attribute 4, size
    args.opaque(&size.to_be_bytes())?;
    files.operation(
        34,
        &mut Input(&args.0),
        &mut Output::default(),
        Budget::UNLIMITED,
    )
}

fn open(files: &mut Files<'_>, owner: &[u8], access: u32, deny: u32) -> Result<StateId> {
    let mut args = Output::default();
    args.words(&[0, access, deny]);
    args.quad(0);
    args.opaque(owner)?;
    args.words(&[0, 4]); // OPEN4_NOCREATE, CLAIM_FH
    let mut out = Output::default();
    files.reclaimed()?;
    files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    StateId::decode(&mut Input(&out.0))
}

fn close(files: &mut Files<'_>, id: StateId) -> Result<()> {
    let mut args = Output::default();
    args.word(0);
    id.encode(&mut args);
    files.operation(
        4,
        &mut Input(&args.0),
        &mut Output::default(),
        Budget::UNLIMITED,
    )
}

// RFC 8881 18.22.3: "If offset is greater than or equal to the size of the
// file, the status NFS4_OK is returned with a data length set to zero and eof
// is set to TRUE." Count zero succeeds with zero bytes. eof is TRUE when
// offset + count reaches the size, otherwise FALSE; an empty file is always
// TRUE. The expected tuple is (data length, eof), derived from those words.
#[test]
fn read_offset_count_and_eof_table() -> Result<()> {
    const SIZES: [usize; 4] = [0, 1, 8, 4096];
    for size in SIZES {
        let content: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        export(&content, |volume, node, _| {
            let mut files = volume.compound(ClientId(1));
            files.set(Handle::Real(node.clone()));
            let size = size as u64;
            let offsets = [
                0,
                1,
                size.saturating_sub(1),
                size,
                size + 1,
                1 << 40,
                1 << 63,
                u64::MAX,
            ];
            let counts = [0u64, 1, 2, size.saturating_sub(1), size, size + 1, 65_536];
            for id in [ANONYMOUS, BYPASS] {
                for offset in offsets {
                    for count in counts {
                        let (eof, data) =
                            read(&mut files, id, offset, count as u32, Budget::UNLIMITED).map_err(
                                |e| {
                                    eprintln!("size {size} offset {offset} count {count}: {e:?}");
                                    e
                                },
                            )?;
                        let available = size.saturating_sub(offset);
                        let expected = count.min(available).min(65_536);
                        let reaches = offset.saturating_add(expected) >= size;
                        assert_eq!(
                            data.len() as u64,
                            expected,
                            "size {size} offset {offset} count {count}"
                        );
                        assert_eq!(eof, reaches, "size {size} offset {offset} count {count}");
                        let start = offset.min(size) as usize;
                        assert_eq!(data, content[start..start + data.len()], "bytes");
                    }
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

// RFC 8881 18.22.3: "The server may choose to return fewer bytes than
// specified" and (18.22.4) a short read leaves eof FALSE so the client reads
// again. The reply must never exceed the negotiated space (2.10.6.4).
#[test]
fn read_is_capped_by_the_wire_and_the_reply_budget() -> Result<()> {
    export(&vec![9; 70_000], |volume, node, _| {
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(node.clone()));
        let (eof, data) = read(&mut files, ANONYMOUS, 0, 70_000, Budget::UNLIMITED)?;
        assert!(!eof && data.len() == 65_536);
        for room in [20_usize, 64, 100, 1_000, 4_000, 40_000] {
            let budget = Budget::for_test(room, 0, 10_066);
            let mut out = Output::default();
            let mut args = Output::default();
            args.0.extend_from_slice(&ANONYMOUS);
            args.quad(0);
            args.word(70_000);
            files.operation(25, &mut Input(&args.0), &mut out, budget)?;
            assert!(
                out.0.len() <= room,
                "room {room}: reply {} bytes",
                out.0.len()
            );
            let mut x = Input(&out.0);
            let eof = x.word()?;
            let n = x.word()? as usize;
            assert!(
                n > 0 && n < 70_000 && eof == 0,
                "room {room}: n {n} eof {eof}"
            );
        }
        Ok(())
    })
}

// RFC 8881 18.32.3: WRITE beyond EOF extends the file, the gap reads as
// zeros (POSIX hole, 5.8.2.17 size), and the change attribute (5.8.1.4)
// differs after any modifying WRITE. UNSTABLE data is visible to READ.
#[test]
fn write_past_eof_extends_zero_fills_and_bumps_change() -> Result<()> {
    export(b"original", |volume, node, path| {
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(node.clone()));
        for stable in 0..3 {
            let (_, before) = node.snapshot()?;
            let offset = 20 + 100 * u64::from(stable);
            assert_eq!(write_op(&mut files, ANONYMOUS, offset, stable, b"xy")?, 2);
            let (meta, after) = node.snapshot()?;
            assert_ne!(before, after, "stable {stable}: change unchanged");
            assert_eq!(meta.len(), offset + 2);
            let (eof, data) = read(&mut files, ANONYMOUS, 8, 100_000, Budget::UNLIMITED)?;
            assert!(eof);
            let mut expected = vec![0u8; (offset - 8) as usize];
            expected.extend_from_slice(b"xy");
            assert!(data.starts_with(&expected[..12]) && data.ends_with(b"xy"));
            assert!(data.iter().take(12).all(|b| *b == 0));
        }
        commit_all(&mut files)?;
        assert_eq!(&std::fs::read(path)?[..8], b"original");
        Ok(())
    })
}

fn commit_all(files: &mut Files<'_>) -> Result<()> {
    files.operation(
        5,
        &mut Input(&[0; 12]),
        &mut Output::default(),
        Budget::UNLIMITED,
    )
}

// RFC 8881 Table 12 and 15.1: WRITE may fail with NOSPC, DQUOT, FBIG, ROFS or
// IO. The kernel reports the same conditions as ENOSPC 28, EDQUOT 122, EFBIG
// 27, EROFS 30, EIO 5. NFS status values are fixed by RFC 8881 section 15.1.
#[test]
fn storage_errors_map_to_the_nfs_status_of_table_12() {
    use rustix::io::Errno;
    for (errno, status) in [
        (Errno::NOSPC, 28),
        (Errno::DQUOT, 69),
        (Errno::FBIG, 27),
        (Errno::ROFS, 30),
        (Errno::IO, 5),
        (Errno::DOM, 5),
    ] {
        assert_eq!(Status::from(errno), Status(status), "{errno:?}");
    }
}

// RFC 8881 9.1.8 (lines "Every stateid ... defines an access mode"): WRITE
// and SETATTR with a size MUST return OPENMODE when the access mode forbids
// writing. READ MAY be allowed on a write-only open. Special stateids use no
// access mode. A stateid of another file or client, an unknown "other", a
// newer seqid is BAD_STATEID; an older seqid is OLD_STATEID (8.2.2).
#[test]
fn stateid_kind_by_access_mode_matrix() -> Result<()> {
    export(b"original", |volume, node, _| {
        let mut a = volume.compound(ClientId(1));
        a.set(Handle::Real(node.clone()));
        let mut other = volume.compound(ClientId(2));
        other.set(Handle::Real(node.clone()));
        const BAD: u32 = 10025;
        const OLD: u32 = 10024;
        const OPENMODE: u32 = 10038;
        let outcome = |r: Result<()>| match r {
            Ok(()) => 0,
            Err(Status(s)) => s,
        };
        for access in [READ, WRITE, BOTH] {
            let id = open(&mut a, format!("o{access}").as_bytes(), access, 0)?;
            let bytes = id_bytes(id);
            let ops: [(&str, u32, Box<dyn Fn(&mut Files<'_>, [u8; 16]) -> u32>); 3] = [
                (
                    "READ",
                    READ,
                    Box::new(|f, i| outcome(read(f, i, 0, 4, Budget::UNLIMITED).map(drop))),
                ),
                (
                    "WRITE",
                    WRITE,
                    Box::new(|f, i| outcome(write_op(f, i, 0, 0, b"zz").map(drop))),
                ),
                (
                    "SETATTR",
                    WRITE,
                    Box::new(|f, i| outcome(truncate(f, i, 8))),
                ),
            ];
            for (name, needs, op) in &ops {
                let got = op(&mut a, bytes);
                let allowed: &[u32] = if access & needs != 0 {
                    &[0]
                } else if *needs == READ {
                    &[0, OPENMODE] // 9.1.8: a server MAY allow READ on a write-only open
                } else {
                    &[OPENMODE] // 9.1.8: MUST
                };
                assert!(allowed.contains(&got), "access {access} {name}: {got}");
                // seqid zero names the current state; a newer or older seqid and
                // an unknown "other" are errors independent of the access mode.
                let mut zero = bytes;
                zero[..4].fill(0);
                assert_eq!(op(&mut a, zero), got, "seqid 0, {name}");
                let mut newer = bytes;
                newer[..4].copy_from_slice(&(id.seq + 1).to_be_bytes());
                assert_eq!(op(&mut a, newer), BAD, "newer seqid, {name}");
                let mut unknown = bytes;
                unknown[4..].fill(0x5a);
                assert_eq!(op(&mut a, unknown), BAD, "unknown other, {name}");
                // The stateid of another client never authorizes this one.
                assert_eq!(op(&mut other, bytes), BAD, "foreign client, {name}");
                // Special stateids carry no access mode and no deny: all succeed.
                assert_eq!(op(&mut a, ANONYMOUS), 0, "anonymous {name}");
                assert_eq!(op(&mut a, BYPASS), 0, "bypass {name}");
            }
            // An upgrade bumps the seqid and the earlier one is OLD_STATEID.
            let upgraded = open(&mut a, format!("o{access}").as_bytes(), BOTH, 0)?;
            assert_eq!(upgraded.other, id.other);
            if upgraded.seq != id.seq {
                assert_eq!(
                    outcome(read(&mut a, bytes, 0, 1, Budget::UNLIMITED).map(drop)),
                    OLD
                );
            }
            close(&mut a, upgraded)?;
            // A closed stateid designates nothing (8.2.4).
            assert_eq!(
                outcome(read(&mut a, id_bytes(upgraded), 0, 1, Budget::UNLIMITED).map(drop)),
                BAD
            );
        }
        Ok(())
    })
}

// RFC 8881 9.1.8 and 18.22.3: with the anonymous stateid READ is "subject to
// ... the current share deny modes". 18.22.3: all-ones "MAY allow READ to
// bypass locking checks" so either result is lawful for READ; WRITE and
// size SETATTR with all-ones MUST NOT bypass and behave as anonymous.
// Table 12/READ lists LOCKED, not SHARE_DENIED, as the denial.
#[test]
fn special_stateids_honor_share_deny_modes() -> Result<()> {
    const LOCKED: u32 = 10012;
    export(b"original", |volume, node, _| {
        let mut a = volume.compound(ClientId(1));
        a.set(Handle::Real(node.clone()));
        let mut holder = volume.compound(ClientId(2));
        holder.set(Handle::Real(node.clone()));
        let code = |r: Result<()>| match r {
            Ok(()) => 0,
            Err(Status(s)) => s,
        };
        let operations = |a: &mut Files<'_>, id: [u8; 16]| {
            [
                code(read(a, id, 0, 4, Budget::UNLIMITED).map(drop)),
                code(write_op(a, id, 0, 0, b"zz").map(drop)),
                code(truncate(a, id, 8)),
            ]
        };
        for (deny, blocks) in [
            (0, [false, false]),
            (1, [true, false]),
            (2, [false, true]),
            (3, [true, true]),
        ] {
            let held = open(&mut holder, b"holder", READ, deny)?;
            let anonymous = operations(&mut a, ANONYMOUS);
            assert_eq!(
                anonymous[0],
                if blocks[0] { LOCKED } else { 0 },
                "deny {deny} READ"
            );
            assert_eq!(
                anonymous[1],
                if blocks[1] { LOCKED } else { 0 },
                "deny {deny} WRITE"
            );
            assert_eq!(
                anonymous[2],
                if blocks[1] { LOCKED } else { 0 },
                "deny {deny} SETATTR"
            );
            let bypass = operations(&mut a, BYPASS);
            assert!(
                bypass[0] == anonymous[0] || bypass[0] == 0,
                "deny {deny} bypass READ may bypass"
            );
            assert_eq!(
                bypass[1..],
                anonymous[1..],
                "deny {deny}: bypass WRITE/SETATTR must not bypass"
            );
            close(&mut holder, held)?;
        }
        Ok(())
    })
}

// RFC 8881 18.30.3 and 18.32.3: data written UNSTABLE before a size change
// is not lost by the change; truncating drains the pending data first so the
// bytes below the new size survive and the verifier does not change.
#[test]
fn truncate_after_unstable_write_keeps_the_prefix_and_the_verifier() -> Result<()> {
    export(b"original", |volume, node, path| {
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(node.clone()));
        assert_eq!(write_op(&mut files, ANONYMOUS, 0, 0, b"abcdefghij")?, 10);
        truncate(&mut files, ANONYMOUS, 4)?;
        assert!(lock(&node.pending)?.is_empty());
        assert_eq!(std::fs::read(path)?, b"abcd");
        let mut out = Output::default();
        files.operation(5, &mut Input(&[0; 12]), &mut out, Budget::UNLIMITED)?;
        assert_eq!(out.0, volume.verifier);
        Ok(())
    })
}

// RFC 8881 2.4 of nothing but 8.1.5 and 9.1.8: a regular file reached through
// a stateid of a different file is BAD_STATEID, never a read of the other file.
#[test]
fn a_stateid_of_another_file_is_bad_stateid() -> Result<()> {
    export(b"original", |volume, node, path| {
        std::fs::write(path.with_file_name("second"), b"second")?;
        let second = volume.open_child(&volume.root, b"second")?;
        let mut on_second = volume.compound(ClientId(1));
        on_second.set(Handle::Real(second));
        let id = open(&mut on_second, b"owner", BOTH, 0)?;
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(node.clone()));
        assert_eq!(
            read(&mut files, id_bytes(id), 0, 4, Budget::UNLIMITED).err(),
            Some(BAD_STATE)
        );
        assert_eq!(
            write_op(&mut files, id_bytes(id), 0, 2, b"x").err(),
            Some(BAD_STATE)
        );
        Ok(())
    })
}

// B-5: RLIMIT_FSIZE. A write crossing the limit is partial (RFC 18.32.3: the
// server MAY write fewer bytes), a write at the limit writes nothing and
// fails FBIG (Table 12), and the process survives SIGXFSZ. Without the
// handler the kernel ends the process; the second child proves the test
// would catch a missing handler. The work runs in children because the
// limit is process-wide. A child's output goes to pipes: inherited, it could
// be a file past the limit (cargo test > log), where the harness's own
// print would fail with EFBIG and end the child for a reason unrelated to
// the write under test.
const CHILD: &str = "GLIDENFS_FSIZE_CHILD";

fn child(mode: &str) -> Result<std::process::Output> {
    Ok(Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "volume::gaps::rlimit_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, mode)
        .output()?)
}

#[test]
fn rlimit_fsize_fails_the_write_and_keeps_the_process() -> Result<()> {
    let out = child("handled")?;
    assert!(
        out.status.success(),
        "{:?}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn without_the_handler_rlimit_fsize_ends_the_process() -> Result<()> {
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(child("unhandled")?.status.signal(), Some(25));
    Ok(())
}

#[test]
fn rlimit_child() -> Result<()> {
    let Ok(mode) = std::env::var(CHILD) else {
        return Ok(());
    };
    if mode == "handled" {
        crate::ignore_file_size_signal()?;
    }
    let limit = rustix::process::Rlimit {
        current: Some(4096),
        maximum: Some(4096),
    };
    rustix::process::setrlimit(rustix::process::Resource::Fsize, limit)?;
    export(b"", |volume, node, _| {
        let mut files = volume.compound(ClientId(1));
        files.set(Handle::Real(node.clone()));
        for stable in [0, 2] {
            // Crossing the limit writes the part below it.
            let n = write_op(&mut files, ANONYMOUS, 0, stable, &vec![1; 8192])?;
            assert_eq!(n, 4096, "stable {stable}");
            // At the limit nothing can be written: an error, not a count.
            let at = write_op(&mut files, ANONYMOUS, 4096, stable, b"x");
            assert_eq!(at, Err(FBIG), "stable {stable}");
        }
        Ok(())
    })
}

// ---- recovery rows: two clients were eligible when the server stopped ----

const FIRST: ClientId = ClientId(1);
const SECOND: ClientId = ClientId(2);

fn recovering(path: &Path) -> Result<Volume> {
    let mut volume = Volume::new(&path.join("v000"))?;
    volume.test_grace(path)?;
    Ok(volume)
}

fn restart(test: impl FnOnce(&Volume, Arc<Node>) -> Result<()>) -> Result<()> {
    let path = std::env::temp_dir().join(format!(
        "glidenfs-gaps-grace-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&path)?;
    std::fs::create_dir(path.join("v000"))?;
    std::fs::write(path.join("v000/item"), b"data")?;
    let run = || -> Result<()> {
        {
            let before = recovering(&path)?;
            for (client, owner) in [(FIRST, &b"first"[..]), (SECOND, &b"second"[..])] {
                before.confirm(client, owner, 1, None)?;
                before.complete(client)?;
                grace::Grant::install(before.grant(client, false)?, || Ok(()))?;
            }
        }
        let after = recovering(&path)?;
        after.confirm(FIRST, b"first", 1, None)?;
        after.confirm(SECOND, b"second", 1, None)?;
        let node = after.open_child(&after.root, b"item")?;
        test(&after, node)
    };
    let result = run();
    std::fs::remove_dir_all(path)?;
    result
}

fn reclaim_open(
    files: &mut Files<'_>,
    owner: &[u8],
    access: u32,
    deny: u32,
    delegation: u32,
) -> Result<StateId> {
    let mut args = Output::default();
    args.words(&[0, access, deny]);
    args.quad(0);
    args.opaque(owner)?;
    args.words(&[0, 1, delegation]); // OPEN4_NOCREATE, CLAIM_PREVIOUS, delegate_type
    let mut out = Output::default();
    files.open(&mut Input(&args.0), &mut out, Budget::UNLIMITED)?;
    StateId::decode(&mut Input(&out.0))
}

// RFC 8881 8.4.2.1: "NFS4ERR_GRACE" for READ, WRITE and SETATTR while a
// reclaim is pending (15.1.9.2 lists them), and the ordinary operations
// resume once every pending client completed. The server MAY refuse all
// I/O until then (8.4.2.1.1 note about DAC). None of the three may run.
#[test]
fn read_write_and_size_setattr_wait_for_the_grace_period() -> Result<()> {
    restart(|volume, node| {
        let mut stranger = volume.compound(ClientId(3));
        stranger.set(Handle::Real(node));
        let status = |r: Result<()>| r.err();
        for _ in 0..2 {
            assert_eq!(
                status(read(&mut stranger, ANONYMOUS, 0, 4, Budget::UNLIMITED).map(drop)),
                Some(GRACE)
            );
            assert_eq!(
                status(write_op(&mut stranger, ANONYMOUS, 0, 0, b"x").map(drop)),
                Some(GRACE)
            );
            assert_eq!(status(truncate(&mut stranger, ANONYMOUS, 1)), Some(GRACE));
        }
        for client in [FIRST, SECOND] {
            volume.complete(client)?;
        }
        read(&mut stranger, ANONYMOUS, 0, 4, Budget::UNLIMITED)?;
        write_op(&mut stranger, ANONYMOUS, 0, 2, b"x")?;
        truncate(&mut stranger, ANONYMOUS, 1)?;
        Ok(())
    })
}

// RFC 8881 15.1.9.5: a reclaim that "has encountered a conflict" is
// RECLAIM_CONFLICT. OPEN lists it (Table 14). A conflicting share
// reservation between two reclaims is that conflict.
#[test]
fn an_open_reclaim_that_conflicts_with_a_reclaimed_open_is_reclaim_conflict() -> Result<()> {
    restart(|volume, node| {
        let mut first = volume.compound(FIRST);
        first.set(Handle::Real(node.clone()));
        let mut second = volume.compound(SECOND);
        second.set(Handle::Real(node));
        reclaim_open(&mut first, b"first", BOTH, 3, 0)?;
        let denied = reclaim_open(&mut second, b"second", READ, 0, 0);
        assert_eq!(denied.err(), Some(RECLAIM_CONFLICT));
        // Outside grace the same overlap is an ordinary share denial (18.16.4).
        for client in [FIRST, SECOND] {
            volume.complete(client)?;
        }
        assert_eq!(
            open(&mut second, b"second", READ, 0).err(),
            Some(SHARE_DENIED)
        );
        Ok(())
    })
}

// RFC 8881 15.1.9.4: the server granted no delegation, so a claimed one
// "could not possibly have existed": RECLAIM_BAD. open_delegation_type4 is an
// XDR enum (RFC 4506 4.3): an undefined value is a decoding error.
#[test]
fn claiming_a_delegation_never_granted_is_reclaim_bad() -> Result<()> {
    restart(|volume, node| {
        let mut first = volume.compound(FIRST);
        first.set(Handle::Real(node));
        for delegation in [1, 2] {
            let r = reclaim_open(&mut first, b"first", READ, 0, delegation);
            assert_eq!(r.err(), Some(RECLAIM_BAD), "delegation type {delegation}");
        }
        let r = reclaim_open(&mut first, b"first", READ, 0, 99);
        assert_eq!(r.err(), Some(BAD_XDR));
        // None is a valid reclaim afterwards: the refusals changed nothing.
        reclaim_open(&mut first, b"first", READ, 0, 0)?;
        Ok(())
    })
}

// ST-H18. RFC 8881 9.11 and 18.16.3: CLAIM_PREVIOUS names the file by the
// current filehandle alone, so it needs one (15.2: NFS4ERR_NOFILEHANDLE) and
// it must be a file: a directory is NFS4ERR_ISDIR (an OPEN of a directory).
// The refusals leave the client's reclaim intact.
#[test]
fn a_reclaim_open_needs_the_file_as_the_current_filehandle() -> Result<()> {
    restart(|volume, node| {
        let mut first = volume.compound(FIRST);
        let r = reclaim_open(&mut first, b"first", READ, 0, 0);
        assert_eq!(r.err(), Some(NO_FH), "no current filehandle");
        first.set(Handle::Real(volume.root.clone()));
        let r = reclaim_open(&mut first, b"first", READ, 0, 0);
        assert_eq!(r.err(), Some(ISDIR), "directory");
        first.set(Handle::Real(node));
        reclaim_open(&mut first, b"first", READ, 0, 0)?;
        Ok(())
    })
}

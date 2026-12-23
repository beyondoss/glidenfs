//! The durable half of revocation, over the real controller pipe and the real
//! binary (ARCHITECTURE.md "trusted controller", verify/kerberos.md
//! "Revocation across restart", verify/isolation-design.md M5). Run under
//! `verify/kerberos.sh`; without the realm no listener starts and the tests
//! fail.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
#![cfg(feature = "krb5i")]

mod support;

use std::{
    io::{BufRead, BufReader, Error, ErrorKind, Result, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use support::{Controlled, PRINCIPAL, SERVICE, Signed, eventually, free_port, fresh_root};

const MARKER: &str = ".glidenfs-revoked";
const SECS: Duration = Duration::from_secs(10);

fn marker(root: &Path) -> PathBuf {
    root.join(MARKER)
}

// ARCHITECTURE.md: "Every controlled listener writes a terminal revocation
// marker in the private export directory"; "At startup, the server locks each
// volume before checking the marker ... It closes incoming connections";
// verify/kerberos.md: "A retired listener closes TCP connections even after a
// port, principal or mode change", and "A repeated command ... shares its
// reply". So after REVOKED the marker is a private, empty file, a repeat of
// the command is acknowledged again, and a restarted server on the same
// roots admits nothing on the revoked export while the other one still serves.
#[test]
fn a_revocation_is_durable_and_a_restart_keeps_the_export_closed() -> Result<()> {
    let (pa, pb) = (free_port()?, free_port()?);
    let roots = [(pa, fresh_root("rev-a")?), (pb, fresh_root("rev-b")?)];
    let mut server = Controlled::start_on(&roots)?;
    eventually(pa, SECS)?.null(3)?;
    server.revoke(pa)?;
    server.revoke(pa)?;
    let stat = std::fs::symlink_metadata(marker(&roots[0].1))?;
    assert!(
        stat.is_file() && stat.len() == 0,
        "marker is not an empty file"
    );
    assert_eq!(stat.mode() & 0o7777, 0o600, "marker mode");
    assert!(
        !marker(&roots[1].1).exists(),
        "the other export got a marker"
    );
    drop(server);

    let _server = Controlled::start_on(&roots)?;
    assert!(
        Signed::connect(pa).is_err(),
        "a restarted server admitted the revoked export"
    );
    eventually(pb, SECS)?.null(3)?;
    Ok(())
}

/// Make `<root>/.glidenfs-revoked` as `setup` describes, then revoke `port`.
/// The export is retired at startup (the name exists), so the answer shows
/// only whether the marker is acceptable to the server.
fn revoke_over(name: &str, setup: impl FnOnce(&Path) -> Result<()>) -> Result<String> {
    let port = free_port()?;
    let root = fresh_root(name)?;
    setup(&root)?;
    let mut server = Controlled::start_on(&[(port, root)])?;
    server.send_line(&format!("REVOKE {port}"))?;
    let answer = server.line()?;
    assert!(
        answer.ends_with(&format!(" {port}")),
        "answer {answer:?} names another port"
    );
    Ok(answer.split(' ').next().unwrap_or_default().to_owned())
}

fn make(marker: &Path, mode: u32, bytes: &[u8]) -> Result<()> {
    std::fs::write(marker, bytes)?;
    std::fs::set_permissions(marker, std::fs::Permissions::from_mode(mode))
}

// ARCHITECTURE.md: "Even a malformed marker disables that listener", and a
// failed write "returns REVOKE_FAILED"; only a marker that is exactly what the
// server writes (one regular file, empty, mode 0600, one link, our uid) is a
// persisted revocation. A previous process may have died before syncing it,
// so the valid one is acknowledged; each other shape is not.
#[test]
fn an_existing_marker_is_accepted_only_when_it_is_exactly_the_server_s_own() -> Result<()> {
    assert_eq!(
        revoke_over("rev-valid", |r| make(&marker(r), 0o600, b""))?,
        "REVOKED"
    );
    type Case = (&'static str, fn(&Path) -> Result<()>);
    let cases: [Case; 4] = [
        ("rev-mode", |r| make(&marker(r), 0o644, b"")),
        ("rev-bytes", |r| make(&marker(r), 0o600, b"x")),
        ("rev-links", |r| {
            make(&marker(r), 0o600, b"")?;
            std::fs::hard_link(marker(r), r.join("second-name"))
        }),
        ("rev-fifo", |r| {
            let made = Command::new("mkfifo")
                .args(["-m", "600"])
                .arg(marker(r))
                .status()?;
            made.success()
                .then_some(())
                .ok_or_else(|| Error::other("mkfifo"))
        }),
    ];
    for (name, setup) in cases {
        assert_eq!(revoke_over(name, setup)?, "REVOKE_FAILED", "{name}");
    }
    Ok(())
}

// verify/kerberos.md: "Keep each ROOT under launcher control, owned by the
// server UID and writable only by it." A root another user can write to could
// have its marker replaced, so the server does not start with a controller.
#[test]
fn a_controlled_root_that_others_can_write_is_refused() -> Result<()> {
    for (mode, ok) in [(0o755, true), (0o775, false), (0o757, false)] {
        let port = free_port()?;
        let root = fresh_root(&format!("rev-perm-{mode:o}"))?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode))?;
        let started = Controlled::start_on(&[(port, root)]);
        assert_eq!(started.is_ok(), ok, "root mode {mode:o}");
    }
    Ok(())
}

// ARCHITECTURE.md: "Losing the controller stops admission", and the command
// is `REVOKE <port>` of at most twelve bytes naming a served port. A line the
// server cannot read as that, or one that names no export, is a broken
// controller: the server stops rather than guess.
#[test]
fn a_broken_controller_stops_the_server() -> Result<()> {
    let port = free_port()?;
    for line in [
        "REVOKE nonsense".to_owned(),
        "REVOKE 1".to_owned(),
        "revoke 1024".to_owned(),
        format!("REVOKE {}", port.wrapping_add(1)),
        "X".repeat(13),
    ] {
        let mut server = Controlled::start_on(&[(port, fresh_root("rev-broken")?)])?;
        // A thirteenth byte without a newline is already too long.
        if line.len() > 12 {
            server.send_raw(&line)?;
        } else {
            server.send_line(&line)?;
        }
        assert!(
            server.exited_within(SECS)?,
            "{line:?} did not stop the server"
        );
    }
    Ok(())
}

// ARCHITECTURE.md: "Losing the controller stops admission before waiting for
// outstanding syncs": end of the pipe ends the server.
#[test]
fn losing_the_controller_stops_the_server() -> Result<()> {
    let port = free_port()?;
    let mut server = Controlled::start_on(&[(port, fresh_root("rev-lost")?)])?;
    server.close_pipe();
    assert!(
        server.exited_within(SECS)?,
        "the server outlived its controller"
    );
    Ok(())
}

// server/revocation.rs `persist`: "A previous process may have died before
// syncing" the marker, so a marker that is exactly what the server writes is
// acknowledged by the next one. The marker an export's process leaves when it
// dies right after creating it is the one it created: owner-only (0600 under
// the harness umask), empty, one link. ARCHITECTURE.md "One process per
// export": the supervisor then writes the marker itself and answers, before
// any process for that export starts again.
#[test]
fn a_marker_left_by_a_crash_right_after_its_creation_is_acknowledged_on_restart() -> Result<()> {
    let port = free_port()?;
    let root = fresh_root("rev-crash")?;
    let roots = [(port, root.clone())];
    let mut server =
        Controlled::start_env(&[("GLIDENFS_FAULT", "marker-created=kill")], &[], &roots)?;
    server.revoke(port)?;
    assert!(
        Signed::connect(port).is_err(),
        "the replacement admitted the revoked export"
    );
    drop(server);
    let left = std::fs::symlink_metadata(marker(&root))?;
    assert!(left.is_file() && left.len() == 0, "marker shape");
    assert_eq!(
        left.mode() & 0o7777,
        0o600,
        "mode of the marker the crash left"
    );
    let mut again = Controlled::start_on(&roots)?;
    again.send_line(&format!("REVOKE {port}"))?;
    again.expect(&format!("REVOKED {port}"))
}

// verify/kerberos.md: "Every controlled export requires a private root on the
// same mount as its data, including when `--recovery` is omitted." A root
// whose `v000` is a mount of its own (so an acknowledged marker would sit on a
// different, perhaps disposable, filesystem than the data it revokes) is
// refused at startup: the server never says READY.
#[test]
fn a_controlled_root_whose_data_is_another_mount_is_refused() -> Result<()> {
    let port = free_port()?;
    let root = fresh_root("rev-xdev-data")?;
    let _mount = support::Mounted::tmpfs(&root.join("v000"))?;
    assert!(
        Controlled::start_on(&[(port, root)]).is_err(),
        "a controlled root on another mount than its data started"
    );
    Ok(())
}

// verify/kerberos.md: "Both must succeed before acknowledgment", and the
// marker is the revocation. A file mounted over the marker's name (here a bind
// mount of an acceptable, empty 0600 file) is not the private root's own file:
// the server does not follow the name across the mount, so the revocation is
// not acknowledged.
#[test]
fn a_marker_name_that_is_a_mount_point_is_not_acknowledged() -> Result<()> {
    let port = free_port()?;
    let root = fresh_root("rev-xdev-marker")?;
    let elsewhere = root.join("elsewhere");
    make(&elsewhere, 0o600, b"")?;
    make(&marker(&root), 0o600, b"")?;
    let _mount = support::Mounted::bind(&elsewhere, &marker(&root))?;
    let mut server = Controlled::start_on(&[(port, root)])?;
    server.send_line(&format!("REVOKE {port}"))?;
    server.expect(&format!("REVOKE_FAILED {port}"))
}

// verify/kerberos.md: "Wait for the matching `REVOKED PORT` line before
// treating revocation as drained", and the marker is written "while calls
// drain. Both must succeed before acknowledgment." A call whose reply is still
// being sent holds the listener's grant (rpc.rs: "Include the entire send in
// the revocation barrier"), so REVOKED must not come while one is stalled in
// its send, however quickly the marker itself is written, and must come once
// the client reads and the call is over. The client pipelines signed NULLs and
// never reads: when its own writes stop, the server is blocked sending a reply.
#[test]
fn a_revocation_is_not_acknowledged_while_a_reply_is_still_being_sent() -> Result<()> {
    let port = free_port()?;
    let mut server = Controlled::start_on(&[(port, fresh_root("rev-inflight")?)])?;
    let mut client = Signed::connect_throttled(port, 4096)?;
    client
        .stream
        .set_write_timeout(Some(Duration::from_millis(500)))?;
    let (mut sent, mut seq) = (0u32, 3u32);
    loop {
        let call = Signed::null_call(&mut client.ctx, &client.handle, seq)?;
        match support::send(&mut client.stream, &call) {
            Ok(()) => {
                sent += 1;
                seq += 1;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => break,
            Err(e) => return Err(e),
        }
        assert!(sent < 1_000_000, "the server never stopped reading");
    }
    server.send_line(&format!("REVOKE {port}"))?;
    assert_eq!(
        server.line_within(Duration::from_secs(2))?,
        None,
        "REVOKED came while a reply was still being sent"
    );
    // Read every reply: the call ends, and the revocation is acknowledged.
    client.stream.set_read_timeout(Some(SECS))?;
    for _ in 0..sent {
        support::record(&mut client.stream)?;
    }
    server.expect(&format!("REVOKED {port}"))
}

// RFC 2203 section 5: the services are none (krb5), integrity (krb5i) and
// privacy (krb5p); a server accepts the ones its administrator names. The
// list is `krb5`, `krb5i`, `krb5p`, each at most once; anything else is
// refused at startup. A list without integrity admits no integrity client,
// one with it does.
#[test]
fn the_service_list_names_what_a_listener_accepts() -> Result<()> {
    for (list, starts) in [
        ("krb5", true),
        ("krb5i", true),
        ("krb5p", true),
        ("krb5,krb5i,krb5p", true),
        ("krb5i,krb5i", false),
        ("krb6", false),
        ("", false),
    ] {
        let port = free_port()?;
        let started = Controlled::start_with(
            &["--krb5-services", list],
            &[(port, fresh_root("rev-svc")?)],
        );
        assert_eq!(started.is_ok(), starts, "list {list:?}");
    }
    Ok(())
}

// ARCHITECTURE.md: "A repeated command ... shares its reply" is for the same
// port only; two revocations that arrive in one write are two commands, and
// each export gets its own acknowledgement and its own marker.
#[test]
fn revocations_of_two_exports_in_one_write_are_both_acknowledged() -> Result<()> {
    let (pa, pb) = (free_port()?, free_port()?);
    let roots = [
        (pa, fresh_root("rev-two-a")?),
        (pb, fresh_root("rev-two-b")?),
    ];
    let mut server = Controlled::start_on(&roots)?;
    server.send_raw(&format!("REVOKE {pa}\nREVOKE {pb}\n"))?;
    let mut answers = [server.line()?, server.line()?];
    answers.sort();
    let mut want = [format!("REVOKED {pa}"), format!("REVOKED {pb}")];
    want.sort();
    assert_eq!(answers, want);
    assert!(marker(&roots[0].1).exists() && marker(&roots[1].1).exists());
    Ok(())
}

// ARCHITECTURE.md "One process per export": "Revoked, process dies before
// answering: no process starts until the supervisor has written the marker.
// If it cannot, the export stays down and the answer is REVOKE_FAILED." Here
// no process runs at all (every start fails), so the supervisor writes the
// marker for one export and, on a root it cannot write, fails for the other
// without ever serving it.
#[test]
fn a_revocation_while_no_process_runs_is_written_by_the_supervisor() -> Result<()> {
    let (pa, pb, pc) = (free_port()?, free_port()?, free_port()?);
    let roots = [
        (pa, fresh_root("rev-down-a")?),
        (pb, fresh_root("rev-down-b")?),
        (pc, fresh_root("rev-down-c")?),
    ];
    for (_, root) in &roots[..2] {
        std::fs::write(root.join(".glidenfs-fault"), "start")?;
    }
    let mut server = Controlled::spawn_on(&roots)?;
    // The two give up in either order.
    let mut down = [server.line()?, server.line()?];
    down.sort();
    let mut want = [format!("DOWN {pa}"), format!("DOWN {pb}")];
    want.sort();
    assert_eq!(down, want);
    server.expect("READY")?;
    server.revoke(pa)?;
    assert!(marker(&roots[0].1).exists());
    std::fs::set_permissions(&roots[1].1, std::fs::Permissions::from_mode(0o500))?;
    server.send_line(&format!("REVOKE {pb}"))?;
    let answer = server.line();
    std::fs::set_permissions(&roots[1].1, std::fs::Permissions::from_mode(0o700))?;
    assert_eq!(answer?, format!("REVOKE_FAILED {pb}"));
    assert!(Signed::connect(pa).is_err() && Signed::connect(pb).is_err());
    eventually(pc, SECS)?.null(3)
}

// design-launcher: two exports may share a port, so `REVOKE` must never be
// able to mean the wrong one. Under `--control-stdin` alone a shared port is
// refused at start; a launcher names `ADDRESS PORT`, and only that export is
// cut off.
#[test]
fn a_revocation_on_a_shared_port_names_the_address() -> Result<()> {
    let port = free_port()?;
    let (first, second) = (fresh_root("rev-shared-a")?, fresh_root("rev-shared-b")?);
    let run = |launcher: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_glidenfs"));
        command
            .args(launcher)
            .args(["--krb5i", SERVICE, "--control-stdin"]);
        for (address, root) in [("127.0.0.1", &first), ("127.0.0.2", &second)] {
            command.arg(address).arg(port.to_string());
            command.arg(root).arg(PRINCIPAL);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    };
    let refused = run(&[])?.wait_with_output()?;
    assert!(!refused.status.success(), "a shared port was accepted");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("by its port"));

    let mut server = run(&["--launcher", "2"])?;
    let outcome = (|| -> Result<()> {
        let mut pipe = server.stdin.take().ok_or_else(|| Error::other("stdin"))?;
        let out = server.stdout.take().ok_or_else(|| Error::other("stdout"))?;
        let mut lines = BufReader::new(out).lines();
        // `IDLE` and `BUSY` come between.
        let mut next = |starting: &str| -> Result<String> {
            for line in lines.by_ref() {
                let line = line?;
                if line.starts_with(starting) {
                    return Ok(line);
                }
            }
            Err(Error::other(format!("no {starting} line")))
        };
        next("READY")?;
        next("READY")?;
        next("READY")?;
        writeln!(pipe, "REVOKE 127.0.0.2 {port}")?;
        assert_eq!(next("REVOKE")?, format!("REVOKED 127.0.0.2 {port}"));
        assert!(marker(&second).exists());
        assert!(!marker(&first).exists(), "the neighbour was revoked");
        eventually(port, SECS)?.null(3)
    })();
    server.kill()?;
    server.wait()?;
    outcome
}

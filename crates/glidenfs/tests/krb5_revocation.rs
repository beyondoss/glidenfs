//! The durable half of revocation, over the real controller pipe and the real
//! binary (ARCHITECTURE.md "trusted controller", verify/kerberos.md
//! "Revocation across restart", verify/isolation-design.md M5). Run under
//! `verify/kerberos.sh`; without the realm no listener starts and the tests
//! fail.
#![cfg(feature = "krb5i")]

mod support;

use std::{
    io::{Error, Result},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use support::{Controlled, Signed, eventually, free_port, fresh_root};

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
    let cases: [(&str, fn(&Path) -> Result<()>); 4] = [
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

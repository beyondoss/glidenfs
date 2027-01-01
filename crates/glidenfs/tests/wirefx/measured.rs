//! `glidenfs metrics` of a running server: what a client does moves the
//! numbers by exactly that much, each volume's under its own name.
use crate::{
    grace::{BOTH, DENY_NONE},
    launched::LO,
    launched::Launched,
    launcher::folders,
    ops::exec,
    server::Turn,
    wire::{Enc, How, Res, fail, nfs},
};
use std::process::Command;

const NOTDIR: u32 = 20;

#[test]
fn what_a_client_does_is_counted_by_volume() -> Res<()> {
    let _turn = Turn::real_lease();
    let folders = folders("measured", 2)?;
    let mut server = Launched::start(&[])?;
    server.serve(&folders[0], "")?;
    server.serve(&folders[1], "")?;
    let mut client = folders[0].client(b"measured", false)?;
    let open = client.open(BOTH, DENY_NONE, b"o", How::Create(b"f"))?;
    let mut write = Enc::default();
    write.stateid(open.id).quad(0).word(0).opaque(b"counted");
    for _ in 0..3 {
        assert_eq!(exec(&mut client, &open.fh, nfs::WRITE, &write)?.0, nfs::OK);
    }
    let mut commit = Enc::default();
    commit.quad(0).word(0);
    assert_eq!(
        exec(&mut client, &open.fh, nfs::COMMIT, &commit)?.0,
        nfs::OK
    );
    let mut name = Enc::default();
    name.opaque(b"in-a-file");
    for _ in 0..2 {
        assert_eq!(exec(&mut client, &open.fh, nfs::LOOKUP, &name)?.0, NOTDIR);
    }

    let out = Command::new(env!("CARGO_BIN_EXE_glidenfs"))
        .args(["metrics", "--control"])
        .arg(&server.socket)
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() {
        return fail(format!("metrics failed: {}", server.stderr()));
    }
    let volume = |at: usize| format!("volume=\"{LO}:{}\"", folders[at].port);
    let (used, idle) = (volume(0), volume(1));
    for (series, value) in [
        (
            format!("glidenfs_operations_total{{{used},op=\"write\"}}"),
            "3",
        ),
        (
            format!("glidenfs_request_seconds_count{{{used},kind=\"write\"}}"),
            "3",
        ),
        (
            format!("glidenfs_errors_total{{{used},op=\"lookup\",status=\"notdir\"}}"),
            "2",
        ),
        (format!("glidenfs_volume_serving{{{used}}}"), "1"),
        (format!("glidenfs_volume_serving{{{idle}}}"), "1"),
        (
            format!("glidenfs_requests_in_flight{{{used},state=\"running\"}}"),
            "0",
        ),
    ] {
        let line = format!("{series} {value}");
        assert!(text.lines().any(|l| l == line), "no `{line}`:\n{text}");
    }
    let syncs = format!("glidenfs_fsync_seconds_count{{{used}}} ");
    let synced = text.lines().find_map(|l| l.strip_prefix(&syncs));
    assert!(synced.is_some_and(|n| n != "0"), "no sync counted:\n{text}");
    let others = format!("glidenfs_operations_total{{{idle}");
    assert!(!text.contains(&others), "the idle volume's:\n{text}");
    server.stop(&folders[0])?;
    server.stop(&folders[1])?;
    Ok(())
}

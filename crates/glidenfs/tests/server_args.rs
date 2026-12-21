//! Startup refusals of the server binary's entry point. A refused command line
//! returns `InvalidInput` before any socket is bound; a preset stop flag ends
//! a server that wrongly starts, so a regression fails instead of hanging.
#![cfg(feature = "fixture")]

use std::{
    ffi::OsString,
    io::{ErrorKind, Result},
    path::PathBuf,
    sync::atomic::AtomicBool,
};

fn root(name: &str) -> Result<PathBuf> {
    let root =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("v000"))?;
    Ok(root)
}

// verify/isolation-design.md section 3.1: an attested listener's address is
// "one tenant's own path": the host guarantees that address is reachable only
// from that tenant. The wildcard 0.0.0.0 (every interface), a multicast group
// and the limited broadcast address (every host on the link) name no single
// tenant's path, so the server refuses to listen on them, whatever the
// attestation says. A tenant address is not refused at this step.
#[test]
fn an_attested_listener_needs_one_tenant_address() -> Result<()> {
    let export = root("args-tenant-path")?;
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port()
        .to_string();
    for (address, refused) in [
        ("0.0.0.0", true),
        ("224.0.0.1", true),
        ("239.255.255.250", true),
        ("255.255.255.255", true),
        ("127.0.0.1", false),
    ] {
        let args: Vec<OsString> = [
            "--attested",
            address,
            port.as_str(),
            export.to_str().unwrap_or_default(),
            "127.0.0.1",
        ]
        .map(OsString::from)
        .to_vec();
        let ended = glidenfs::serve_until(&args, &AtomicBool::new(true));
        let invalid = ended
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::InvalidInput);
        assert_eq!(invalid, refused, "{address}: {ended:?}");
    }
    Ok(())
}

//! Startup refusals of the server binary's entry point. A refused command line
//! returns `InvalidInput` before any socket is bound; a preset stop flag ends
//! a server that wrongly starts, so a regression fails instead of hanging.
#![allow(clippy::disallowed_methods, reason = "a test makes its own trees")]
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

fn run(args: &[&str], stop: bool) -> Result<()> {
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    glidenfs::serve_until(&args, &AtomicBool::new(stop))
}

fn free_port() -> Result<String> {
    Ok(std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port()
        .to_string())
}

fn invalid(ended: &Result<()>) -> bool {
    ended
        .as_ref()
        .is_err_and(|e| e.kind() == ErrorKind::InvalidInput)
}

// ARCHITECTURE.md "Who can access a volume?": a volume has one owner, so an
// export root that equals, contains or lies inside another served root is
// refused before any listener binds; the
// controller and service-list flags belong to Kerberos listeners only, so
// they are not accepted anywhere else (verify/kerberos.md). Two distinct
// roots, each its own export, start.
#[test]
fn startup_refuses_overlapping_roots_and_misplaced_flags() -> Result<()> {
    let (a, b) = (root("args-a")?, root("args-b")?);
    let inner = a.join("v000").join("inner");
    std::fs::create_dir_all(inner.join("v000"))?;
    let (a, b, inner) = (
        a.to_str().unwrap_or_default(),
        b.to_str().unwrap_or_default(),
        inner.to_str().unwrap_or_default(),
    );
    let (p, q) = (free_port()?, free_port()?);
    let lo = "127.0.0.1";
    assert!(
        run(&[lo, &p, a, lo, lo, &q, b, lo], true).is_ok(),
        "two roots"
    );
    for (what, args) in [
        ("same root twice", vec![lo, &p, a, lo, lo, &q, a, lo]),
        (
            "root inside another",
            vec![lo, &p, a, lo, lo, &q, inner, lo],
        ),
        (
            "root containing another",
            vec![lo, &p, inner, lo, lo, &q, a, lo],
        ),
        (
            "controller without kerberos",
            vec!["--control-stdin", lo, &p, a, lo],
        ),
        (
            "services without kerberos",
            vec!["--krb5-services", "krb5i", lo, &p, a, lo],
        ),
    ] {
        let ended = run(&args, true);
        assert!(invalid(&ended), "{what}: {ended:?}");
    }
    Ok(())
}

// verify/isolation-design.md section 3.1: a listener admits only the peers
// its host attests; every other peer "gets no reply bytes at all". The
// loopback fixture attests one peer address, 127.0.0.1. A connection from
// 127.0.0.2 is closed unanswered; one from 127.0.0.1 gets its NULL answered
// (RFC 5531 section 7.1).
#[test]
fn the_fixture_listener_answers_only_its_peer() -> Result<()> {
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpStream},
        sync::atomic::Ordering,
        time::Duration,
    };
    let export = root("args-fixture-peer")?;
    let port = free_port()?;
    let args: Vec<OsString> = [
        "127.0.0.1",
        port.as_str(),
        export.to_str().unwrap_or_default(),
        "127.0.0.1",
    ]
    .map(OsString::from)
    .to_vec();
    let stop = AtomicBool::new(false);
    let target: SocketAddr = format!("127.0.0.1:{port}")
        .parse()
        .map_err(std::io::Error::other)?;
    let null = {
        let words: [u32; 10] = [1, 0, 2, 100_003, 4, 0, 0, 0, 0, 0];
        let body = words.map(u32::to_be_bytes).concat();
        let mark = (0x8000_0000 | u32::try_from(body.len()).unwrap_or(0)).to_be_bytes();
        [mark.to_vec(), body].concat()
    };
    let answer = |source: &str| -> Result<usize> {
        let source: std::net::Ipv4Addr = source.parse().map_err(std::io::Error::other)?;
        let sock = rustix::net::socket(
            rustix::net::AddressFamily::INET,
            rustix::net::SocketType::STREAM,
            None,
        )?;
        rustix::net::bind(&sock, &std::net::SocketAddrV4::new(source, 0))?;
        let SocketAddr::V4(target) = target else {
            return Err(std::io::Error::other("v4"));
        };
        rustix::net::connect(&sock, &target)?;
        let mut stream = TcpStream::from(sock);
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.write_all(&null)?;
        // One reply record, or nothing when the server closes unanswered.
        let mut mark = [0; 4];
        if stream.read_exact(&mut mark).is_err() {
            return Ok(0);
        }
        let length = (u32::from_be_bytes(mark) & 0x7fff_ffff) as usize;
        stream.read_exact(&mut vec![0; length])?;
        Ok(4 + length)
    };
    std::thread::scope(|scope| -> Result<()> {
        let server = scope.spawn(|| glidenfs::serve_until(&args, &stop));
        let work = || -> Result<()> {
            // The listener is ready once an attested connect is answered.
            let mut got = 0;
            for _ in 0..50 {
                if let Ok(n) = answer("127.0.0.1")
                    && n > 0
                {
                    got = n;
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            assert!(got > 0, "the attested peer was not answered");
            assert_eq!(answer("127.0.0.2")?, 0, "an unattested peer got bytes");
            // ARCHITECTURE.md "Who can access a volume?": a listener holds
            // at most 256 connections, and a closed one no longer counts, so
            // 300 one-call connections in a row are all answered.
            for n in 0..300 {
                assert!(answer("127.0.0.1")? > 0, "connection {n} was refused");
            }
            Ok(())
        };
        let result = work();
        stop.store(true, Ordering::Release);
        server
            .join()
            .map_err(|_| std::io::Error::other("server panicked"))??;
        result
    })
}

// RFC 8881 §4.2.1 (persistent filehandles) and §11.1: a filehandle names an
// object inside the export, so the export itself must be the directory it was
// configured as. A configured export that is a symbolic link (it could be
// swapped for another target) or that is not a directory is refused at
// startup rather than served; a plain directory starts.
#[test]
fn an_export_that_is_a_link_or_not_a_directory_is_refused_at_startup() -> Result<()> {
    let base = root("args-export-kind")?;
    let target = base.join("target");
    std::fs::create_dir(&target)?;
    let (p, lo) = (free_port()?, "127.0.0.1");
    let export = base.join("v000");
    let serve = |base: &PathBuf| run(&[lo, &p, base.to_str().unwrap_or_default(), lo], true);
    assert!(serve(&base).is_ok(), "a directory");
    std::fs::remove_dir(&export)?;
    std::os::unix::fs::symlink(&target, &export)?;
    let ended = serve(&base);
    assert!(ended.is_err(), "a link to a directory: {ended:?}");
    std::fs::remove_file(&export)?;
    std::fs::write(&export, b"")?;
    let ended = serve(&base);
    assert!(ended.is_err(), "a regular file: {ended:?}");
    Ok(())
}

// verify/isolation-design.md section 3.1 and `Peers::fixture`: the trusted
// loopback fixture is one fixed address (127.0.0.1) and admits one peer, the
// same address. A listener named by any other address, or granting any other
// peer, is not the fixture and is refused at startup, as is one whose address
// is not loopback; it must not fall through to an attested listener (which
// would accept "127.0.0.2" as a tenant path and a peer).
#[test]
fn the_fixture_listener_is_loopback_and_grants_only_loopback() -> Result<()> {
    let export = root("args-fixture-grant")?;
    let export = export.to_str().unwrap_or_default();
    let port = free_port()?;
    for (address, grant, refused) in [
        ("127.0.0.1", "127.0.0.1", false),
        ("127.0.0.1", "127.0.0.2", true),
        ("127.0.0.2", "127.0.0.1", true),
        ("127.0.0.1", "127.0.0.1,127.0.0.2", true),
    ] {
        let ended = run(&[address, &port, export, grant], true);
        assert_eq!(invalid(&ended), refused, "{address} {grant}: {ended:?}");
    }
    Ok(())
}

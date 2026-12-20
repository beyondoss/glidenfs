//! Listener admission over real TCP (verify/isolation-design.md M1, T1.1).
//! An attested listener admits the peers the host attests on its own path
//! and gives every other peer no reply bytes at all. Needs the `fixture`
//! feature: loopback is the only path an unprivileged test can use.
#[cfg(not(feature = "fixture"))]
compile_error!(
    "this test drives the trusted loopback fixture: run it with `--features fixture` (mise run check does)"
);

use std::{
    ffi::OsString,
    io::{Read, Write},
    net::TcpStream,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

static STOP: AtomicBool = AtomicBool::new(false);

fn free_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port())
}

fn root(name: &str) -> std::io::Result<PathBuf> {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("v000"))?;
    Ok(root)
}

/// RPC NULL over AUTH_NONE (RFC 5531 section 7.1) in one record.
fn null_call(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let words = [0x8000_0028_u32, 7, 0, 2, 100_003, 4, 0, 0, 0, 0, 0];
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    stream.write_all(&bytes)?;
    let mut reply = Vec::new();
    // A refused peer is closed (EOF) or reset. Neither carries bytes.
    let _ = stream.read_to_end(&mut reply);
    Ok(reply)
}

fn connect(port: u16) -> std::io::Result<TcpStream> {
    for _ in 0..200 {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)) {
            return Ok(stream);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err(std::io::Error::other("the listener never came up"))
}

/// Two attested listeners, one export each. The first attests only
/// 127.0.0.2; the second attests the loopback peer this test connects from.
#[test]
fn attested_listener_admits_only_attested_peers() -> std::io::Result<()> {
    let (one, two) = (root("iso-attested-one")?, root("iso-attested-two")?);
    let (p1, p2) = (free_port()?, free_port()?);
    let args: Vec<OsString> = [
        "--attested".as_ref(),
        "127.0.0.1".as_ref(),
        p1.to_string().as_ref(),
        one.as_os_str(),
        "127.0.0.2".as_ref(),
        "127.0.0.1".as_ref(),
        p2.to_string().as_ref(),
        two.as_os_str(),
        "127.0.0.1".as_ref(),
    ]
    .iter()
    .map(|a: &&std::ffi::OsStr| (*a).to_owned())
    .collect();
    let server = std::thread::spawn(move || glidenfs::serve_until(&args, &STOP));

    // M1: a peer the host did not attest on this path gets nothing.
    let refused = null_call(&mut connect(p1)?)?;
    // Liveness: the attested peer gets the NULL reply (accepted, xid 7).
    let admitted = null_call(&mut connect(p2)?)?;

    STOP.store(true, Ordering::Release);
    let ended = server
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))?;
    assert!(ended.is_ok(), "{ended:?}");
    assert!(refused.is_empty(), "refused peer got {refused:?}");
    let mut expected = Vec::new();
    for w in [0x8000_0018_u32, 7, 1, 0, 0, 0, 0] {
        expected.extend_from_slice(&w.to_be_bytes());
    }
    assert_eq!(admitted.get(..28), Some(expected.as_slice()));
    Ok(())
}

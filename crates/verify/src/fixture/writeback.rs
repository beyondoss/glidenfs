//! Local KVM guest only, with a disposable ext4 volume.
use super::*;
use wire::writeback::Commit;

fn trial(dir: &Path, bin: Option<&Path>, close: bool, nonce: u64) -> Result<[Commit; 2]> {
    fs::create_dir(dir)?;
    let primary = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = primary.local_addr()?;
    let mut cmd = Command::new("bash");
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../verify/linux.sh")
        .canonicalize()?;
    cmd.arg(script)
        .arg(addr.port().to_string())
        .env_remove("SUITE_DIR")
        .env_remove("GLIDENFS_FAULT_NEIGHBOR_PORT")
        .env("GLIDENFS_FAULT", "1")
        .env("GLIDENFS_FAULT_TRIAL", format!("{nonce}-{close}"));
    let healthy = if let Some(bin) = bin {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let other = listener.local_addr()?;
        cmd.arg(bin)
            .env("GLIDENFS_FAULT_NEIGHBOR_PORT", other.port().to_string());
        Some(other)
    } else {
        None
    };
    drop(primary);
    let mut server = Service::start(dir, cmd, addr, "READY")?;
    let mut socket = paired::link(&server)?;
    let mut neighbor = healthy.as_ref().map(paired::connect).transpose()?;
    let capture = File::create_new(dir.join("client.wire"))?;
    let mut inject = || -> Result<()> {
        let offset = fs::metadata(&server.log)?.len();
        server.signal("-USR2")?;
        server.wait_for("FAULT EIO", offset)?;
        server.observe("FAULT OLD")
    };
    let (result, original) = wire::writeback::exercise(
        &mut socket,
        neighbor.as_mut(),
        &capture,
        nonce,
        close,
        || inject().map_err(|e| e.to_string()),
    )?;
    server.observe("FAULT OLD")?;
    if bin.is_some() && close {
        drop(socket);
        drop(neighbor);
        let offset = fs::metadata(&server.log)?.len();
        server.signal("-URG")?;
        server.wait_for("FAULT REATTACHED", offset)?;
        let mut stream = paired::link(&server)?;
        let mut after = File::create_new(dir.join("reattached.wire"))?;
        original.reattached(&mut stream, &mut after)?;
        drop(stream);
        server.observe("FAULT OLD")?;
    }
    Ok(result)
}

#[test]
#[ignore = "requires disposable KVM guests, dmsetup, filefrag and CANDIDATE"]
fn live_delayed_writeback() -> Result<()> {
    let bin = fs::canonicalize(std::env::var_os("CANDIDATE").ok_or("missing CANDIDATE")?)?;
    check(Some(&bin))
}

#[test]
#[ignore = "checks the local Linux nfsd reference independently in a disposable KVM guest"]
fn linux_delayed_writeback() -> Result<()> {
    check(None)
}

fn check(server: Option<&Path>) -> Result<()> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/verification");
    fs::create_dir_all(&base)?;
    let dir = base.canonicalize()?.join(format!("{:016x}", random()?));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    eprintln!("Private artifacts: {}", dir.display());
    let mut log = File::create_new(dir.join("manifest"))?;
    let hash = server.map(digest).transpose()?;
    let nonce = random()?;
    let name = if let Some(hash) = &hash {
        writeln!(log, "candidate_sha256={hash}")?;
        "candidate"
    } else {
        "linux"
    };
    writeln!(log, "nonce={nonce}")?;
    let mut failed = false;
    for close in [false, true] {
        let label = format!("{name}-close-{close}");
        let observation = trial(&dir.join(&label), server, close, nonce ^ u64::from(close));
        writeln!(log, "{label} {observation:?}")?;
        eprintln!("{label} {observation:?}");
        match observation {
            Ok(ref outcomes) if server.is_some() => {
                failed |= *outcomes != [Commit::Error(5), Commit::Error(5)];
            }
            Ok(outcomes) => {
                // Report the reference as observed. It may change its
                // verifier on loss instead of refusing subsequent I/O.
                failed |= outcomes.contains(&Commit::SameVerifier);
            }
            Err(_) => failed = true,
        }
    }
    assert_eq!(server.map(digest).transpose()?, hash);
    if failed {
        return Err("delayed writeback proof failed, see manifest".into());
    }
    Ok(())
}

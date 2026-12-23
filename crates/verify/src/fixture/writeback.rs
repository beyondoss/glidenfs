//! Local KVM guest only, with a disposable ext4 volume.
use super::*;
use wire::writeback::Commit;

fn guest_command(addr: SocketAddr, trial: String) -> Result<Command> {
    let mut cmd = Command::new("bash");
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../verify/linux.sh")
        .canonicalize()?;
    cmd.arg(script)
        .arg(addr.port().to_string())
        .env_remove("SUITE_DIR")
        .env_remove("GLIDENFS_FAULT_NEIGHBOR_PORT")
        .env("GLIDENFS_FAULT", "1")
        .env("GLIDENFS_FAULT_TRIAL", trial);
    Ok(cmd)
}

fn trial(dir: &Path, bin: Option<&Path>, close: bool, nonce: u64) -> Result<[Commit; 2]> {
    fs::create_dir(dir)?;
    let primary = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = primary.local_addr()?;
    let mut cmd = guest_command(addr, format!("{nonce}-{close}"))?;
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

fn overlap_trial(dir: &Path, bin: Option<&Path>, same: bool, nonce: u64) -> Result<[Commit; 3]> {
    use wire::writeback::Overlap;
    fs::create_dir(dir)?;
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = socket.local_addr()?;
    let case = if same { "same" } else { "different" };
    let mut cmd = guest_command(addr, format!("{nonce}-{case}"))?;
    if let Some(path) = bin {
        cmd.arg(path);
    }
    drop(socket);
    let mut server = Service::start(dir, cmd, addr, "READY")?;
    let mut first = paired::link(&server)?;
    let mut second = paired::link(&server)?;
    let capture = File::create_new(dir.join("client.wire"))?;
    let mut advance = |step| -> Result<()> {
        let (signal, expected) = match step {
            Overlap::Hold => ("-USR2", "FAULT HELD"),
            Overlap::Entered => ("-USR1", "FAULT ENTERED"),
            Overlap::Written => ("-USR1", "FAULT WRITTEN"),
            Overlap::Released => ("-URG", "FAULT RELEASED"),
            Overlap::Inspect => ("-USR2", "FAULT EIO"),
        };
        let offset = fs::metadata(&server.log)?.len();
        server.signal(signal)?;
        server.wait_with_timeout(expected, offset, Duration::from_secs(5))
    };
    let outcomes =
        wire::writeback::overlap(&mut first, &mut second, &capture, nonce, same, |step| {
            advance(step).map_err(|e| e.to_string())
        })?;
    server.observe("FAULT CHECKED")?;
    Ok(outcomes)
}

#[test]
#[ignore = "requires paired disposable KVM guests and CANDIDATE"]
fn live_overlapping_writeback() -> Result<()> {
    let bin = fs::canonicalize(std::env::var_os("CANDIDATE").ok_or("missing CANDIDATE")?)?;
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/verification");
    fs::create_dir_all(&base)?;
    let dir = base.canonicalize()?.join(format!("{:016x}", random()?));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    eprintln!("Private artifacts: {}", dir.display());
    let mut log = File::create_new(dir.join("manifest"))?;
    let hash = digest(&bin)?;
    let nonce = random()?;
    writeln!(log, "candidate_sha256={hash}")?;
    writeln!(log, "nonce={nonce}")?;
    let mut failed = false;
    for same in [true, false] {
        let case = if same { "same" } else { "different" };
        for (peer, executable) in [("linux", None), ("candidate", Some(bin.as_path()))] {
            let label = format!("{peer}-{case}");
            let result =
                overlap_trial(&dir.join(&label), executable, same, nonce ^ u64::from(same));
            writeln!(log, "{label} {result:?}")?;
            eprintln!("{label} {result:?}");
            failed |= match result {
                Ok(outcomes) if executable.is_some() => {
                    outcomes.iter().any(|o| *o != Commit::Error(5))
                }
                Ok(outcomes) => {
                    outcomes != [Commit::Error(5), Commit::NewVerifier, Commit::NewVerifier]
                }
                Err(_) => true,
            };
        }
    }
    assert_eq!(digest(&bin)?, hash);
    if failed {
        return Err("overlapping writeback failed, see manifest".into());
    }
    Ok(())
}

fn cache_trial(
    dir: &Path,
    bin: Option<&Path>,
    glide: &Path,
    nonce: u64,
    log: &mut File,
) -> Result<()> {
    use super::recovery::instruct;
    use wire::writeback::CacheStep;
    fs::create_dir(dir)?;
    let model = dir.join("model");
    seed(&model)?;
    let (mut storage, store) = recovery::start(dir, glide, "nfs-writeback", false)?;
    writeln!(log, "store={} owner={nonce}", store.display())?;
    let socket = store.join("first/state/nbd");
    let mut guest = paired::launch(dir, "vm", bin, None, Some(&socket))?;
    witness(&mut guest, None, &model, log, None)?;
    let stderr = fs::read_to_string(dir.join("vm/stderr"))?;
    let mut offsets = stderr
        .lines()
        .filter_map(|s| s.strip_prefix("CACHE_TARGET "));
    let offset: u64 = offsets.next().ok_or("no NBD extent")?.parse()?;
    if offsets.next().is_some()
        || !offset.is_multiple_of(512)
        || !(512..=(1 << 26) - 4096).contains(&offset)
    {
        return Err("invalid NBD extent".into());
    }
    let mut stream = paired::link(&guest)?;
    let trace = dir.join("vm/nbd.trace");
    let mut capture = File::create_new(dir.join("client.wire"))?;
    let mut sync = None;
    let outcomes = wire::writeback::cache_writeback(&mut stream, &mut capture, nonce, |step| {
        let mut action = || -> Result<()> {
            match step {
                // Armed once the file is open: a server that keeps recovery
                // state flushes the volume while its client is set up.
                CacheStep::Arm => {
                    instruct(
                        &mut storage,
                        format!("arm\nwriteback {offset}\n").as_bytes(),
                    )?;
                    storage.wait_for("ARMED", 0)?;
                    writeln!(log, "offset={offset} start={}", fs::metadata(&trace)?.len())?;
                }
                CacheStep::Hold => {
                    instruct(&mut storage, b"hold\n")?;
                    storage.wait_for("HELD", 0)?;
                }
                CacheStep::Pending => {
                    let pos = fs::metadata(&guest.log)?.len();
                    guest.signal("-URG")?;
                    guest.wait_for("OBSERVED HELD", pos)?;
                }
                CacheStep::Resume => {
                    instruct(&mut storage, b"resume\n")?;
                    storage.wait_for("RESUMED", 0)?;
                }
                CacheStep::Restore => {
                    let pos = fs::metadata(&guest.log)?.len();
                    guest.signal("-USR2")?;
                    sync = Some(guest.wait_for("OBSERVED SYNC", pos));
                    instruct(&mut storage, b"restore\n")?;
                    storage.wait_for("RESTORED_MAPPING", 0)?;
                }
            }
            Ok(())
        };
        action().map_err(|e| e.to_string())
    })?;
    writeln!(log, "outcomes={outcomes:?}")?;
    fs::copy(&trace, dir.join("nbd.before-cut"))?;
    instruct(&mut storage, b"crash\n")?;
    storage.wait_for("DEAD", 0)?;
    if guest.child.try_wait()?.is_some() {
        return Err("NFS guest exited before storage cut".into());
    }
    drop(guest);
    drop(stream);
    instruct(&mut storage, b"recover\n")?;
    let recovered = recovery::wait_recovery(&mut storage, &store)?;
    let data = fs::read(store.join("data"))?;
    let mut pending = [b'M'; 4096];
    pending[..8].copy_from_slice(&nonce.to_be_bytes());
    let first = data.get(..4096).ok_or("short image")?;
    writeln!(
        log,
        "recovered={recovered} changed_bytes={} retained={}",
        first.iter().filter(|b| **b != 0).count(),
        first == pending
    )?;
    sync.ok_or("missing sync sample")??;
    if !recovered
        || data.len() != 1 << 20
        || !data.iter().all(|b| *b == 0)
        || fs::read(store.join("item"))? != MARKER
        || outcomes[0] != Commit::Error(5)
        || outcomes[1]
            != if bin.is_some() {
                Commit::Error(5)
            } else {
                Commit::NewVerifier
            }
        || !fs::read_to_string(&storage.log)?
            .lines()
            .any(|line| line == "JOURNAL_IO_ERROR")
    {
        return Err("unconfirmed COMMIT error or backing state".into());
    }
    Ok(())
}

#[test]
#[ignore = "requires disposable NFS and persistent GlideFS VMs"]
fn live_cache_writeback() -> Result<()> {
    for key in [
        "GLIDENFS_STORAGE_VM",
        "GLIDENFS_TRACE_COMMIT",
        "GLIDENFS_TRACE_WRITERS",
        "GLIDENFS_CACHE_WRITEBACK",
    ] {
        if std::env::var(key).as_deref() != Ok("1") {
            return Err(format!("requires {key}").into());
        }
    }
    let bin = fs::canonicalize(std::env::var_os("CANDIDATE").ok_or("missing CANDIDATE")?)?;
    let glide = fs::canonicalize(std::env::var_os("GLIDEFS").ok_or("missing GLIDEFS")?)?;
    let base = workspace().join("target/verification");
    fs::create_dir_all(&base)?;
    let dir = base.canonicalize()?.join(format!("{:016x}", random()?));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    eprintln!("Private artifacts: {}", dir.display());
    let mut log = File::create_new(dir.join("manifest"))?;
    writeln!(
        log,
        "candidate={} storage={}",
        digest(&bin)?,
        digest(&glide)?
    )?;
    let nonce = random()?;
    let mut failed = false;
    for (label, server) in [("candidate", Some(bin.as_path())), ("linux", None)] {
        let result = cache_trial(&dir.join(label), server, &glide, nonce, &mut log);
        writeln!(log, "{label} {result:?}")?;
        failed |= result.is_err();
    }
    if failed {
        return Err("cache writeback trial failed".into());
    }
    Ok(())
}

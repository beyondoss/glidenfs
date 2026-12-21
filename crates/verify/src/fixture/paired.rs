//! Same guest resources and forwarding path for both servers.
use super::*;

fn guest(dir: &Path, name: &str, bin: Option<&Path>, glide: Option<&Path>) -> Result<Service> {
    launch(dir, name, bin, glide, None)
}
pub(super) fn launch(
    dir: &Path,
    name: &str,
    bin: Option<&Path>,
    glide: Option<&Path>,
    socket: Option<&Path>,
) -> Result<Service> {
    launch_as(dir, name, bin, glide, socket, wire::Auth::Sys)
}

pub(super) fn launch_as(
    dir: &Path,
    name: &str,
    bin: Option<&Path>,
    glide: Option<&Path>,
    socket: Option<&Path>,
    auth: wire::Auth,
) -> Result<Service> {
    let instance = dir.join(name);
    fs::create_dir(&instance)?;
    let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
    let cmd = guest_command(addr, bin, glide, socket, auth)?;
    println!("Starting {name}");
    Service::start(&instance, cmd, addr, "READY")
}
fn guest_command(
    addr: SocketAddr,
    bin: Option<&Path>,
    glide: Option<&Path>,
    socket: Option<&Path>,
    auth: wire::Auth,
) -> Result<Command> {
    let mut cmd = Command::new("bash");
    cmd.arg(workspace().join("verify/linux.sh").canonicalize()?)
        .arg(addr.port().to_string())
        .env_remove("SUITE_DIR");
    match auth {
        wire::Auth::Sys => cmd.env_remove("GLIDENFS_GUEST_SIGNED_LOAD"),
        #[cfg(feature = "krb5i")]
        wire::Auth::Krb5i => cmd.env("GLIDENFS_GUEST_SIGNED_LOAD", "1"),
    };
    cmd.arg(bin.unwrap_or_else(|| Path::new("")));
    if let Some(glide) = glide {
        cmd.arg(glide);
    } else if let Some(socket) = socket {
        cmd.arg("").arg(socket);
    }
    Ok(cmd)
}
pub(super) fn link(s: &Service) -> Result<TcpStream> {
    connect(&s.addr)
}
pub(super) fn connect(addr: &SocketAddr) -> Result<TcpStream> {
    let t = Duration::from_secs(8);
    let stream = TcpStream::connect_timeout(addr, t)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(t))?;
    stream.set_write_timeout(Some(t))?;
    Ok(stream)
}
fn run_pair(dir: &Path, bin: &Path, glide: Option<&Path>) -> Result<()> {
    let model = dir.join("model");
    seed(&model)?;
    let mut log = File::create_new(dir.join("manifest"))?;
    writeln!(log, "candidate_sha256={}", digest(bin)?)?;
    if let Some(g) = glide {
        writeln!(log, "glidefs_sha256={}", digest(g)?)?;
    }
    let mut linux = guest(dir, "linux", None, glide)?;
    let mut other = guest(dir, "candidate", Some(bin), glide)?;
    for side in [&mut linux, &mut other] {
        witness(side, None, &model, &mut log, None)?;
    }
    let nonce = random()?;
    writeln!(log, "owner={nonce}")?;
    let mut timings = Vec::new();
    let data = wire::measurement(
        [&mut link(&linux)?, &mut link(&other)?],
        nonce,
        &mut timings,
    )?;
    fs::write(model.join("v000/d000/data"), data)?;
    for side in [&mut linux, &mut other] {
        witness(side, None, &model, &mut log, None)?;
    }
    if let Some(g) = glide {
        for name in ["linux", "candidate"] {
            let text = fs::read_to_string(dir.join(name).join("stderr"))?;
            if !text.contains("BACKING GlideFS NBD") || !text.contains(&digest(g)?) {
                return Err("unverified GlideFS fixture".into());
            }
        }
    }
    let text = String::from_utf8(timings)?;
    fs::write(dir.join("timings"), &text)?;
    print!("{text}");
    Ok(())
}
pub(crate) fn paired(
    bin: &str,
    glide: Option<&String>,
    shared: bool,
) -> std::result::Result<(), String> {
    let run = || -> Result<()> {
        let bin = fs::canonicalize(bin)?;
        let glide = glide.map(fs::canonicalize).transpose()?;
        let base = Path::new("target/verification");
        fs::create_dir_all(base)?;
        let dir = base.canonicalize()?.join(format!("{:016x}", random()?));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        println!("Private artifacts: {}", dir.display());
        let result = if shared {
            run_shared(&dir, &bin, glide.as_deref().ok_or("missing GlideFS")?)
        } else {
            run_pair(&dir, &bin, glide.as_deref())
        };
        let verdict = match &result {
            Ok(()) if shared => {
                "MATCH two Linux clients on GlideFS in both cache profiles".to_string()
            }
            Ok(()) => "MATCH paired single-session mixed workload only".to_string(),
            Err(e) => format!("FAIL {e}"),
        };
        fs::write(dir.join("verdict"), &verdict)?;
        result?;
        println!("{verdict}");
        Ok(())
    };
    run().map_err(|e| e.to_string())
}

fn run_shared(dir: &Path, bin: &Path, glide: &Path) -> Result<()> {
    let model = dir.join("model");
    seed(&model)?;
    let mut log = File::create_new(dir.join("manifest"))?;
    writeln!(log, "candidate_sha256={}", digest(bin)?)?;
    writeln!(log, "glidefs_sha256={}", digest(glide)?)?;
    for profile in ["revalidate", "normal"] {
        let run = |name: &str, exe: Option<&Path>, log: &mut File| -> Result<String> {
            let label = format!("{name}-{profile}");
            let mut server = guest(dir, &label, exe, Some(glide))?;
            let path = dir.join(&label);
            let text = fs::read_to_string(path.join("stderr"))?;
            if !text.contains("BACKING GlideFS NBD") || !text.contains(&digest(glide)?) {
                return Err("missing GlideFS evidence".into());
            }
            writeln!(log, "{label}")?;
            witness(&mut server, None, &model, log, None)?;
            let observation = mounted::session(&path, &server, log, profile)?;
            witness(&mut server, None, &model, log, None)?;
            Ok(observation)
        };
        let reference = run("linux", None, &mut log)?;
        let actual = run("candidate", Some(bin), &mut log)?;
        if reference != actual {
            return Err(format!("rename mismatch {reference} vs {actual}").into());
        }
    }
    Ok(())
}

/// `ext4_pair` with a second export on both peers: its own disk, fsid and port (GlideNFS: a second
/// listener; Linux: a second export of the one nfsd). `run` gets the address of export B.
#[cfg(test)]
fn ext4_pair_two_exports(
    run: impl Fn(&mut Service, SocketAddr, &Path, wire::Peer, u64, &mut File, &str) -> Result<()>,
) -> Result<()> {
    ext4_pair_on(
        true,
        wire::Auth::Sys,
        |server, second, dir, peer, nonce, log, expected| {
            run(
                server,
                second.ok_or("no second export")?,
                dir,
                peer,
                nonce,
                log,
                expected,
            )
        },
    )
}

#[cfg(test)]
fn ext4_pair(
    run: impl Fn(&mut Service, &Path, wire::Peer, u64, &mut File, &str) -> Result<()>,
) -> Result<()> {
    ext4_pair_on(
        false,
        wire::Auth::Sys,
        |server, _, dir, peer, nonce, log, expected| run(server, dir, peer, nonce, log, expected),
    )
}

/// `ext4_pair_two_exports` with both peers on RPCSEC_GSS krb5i: GlideNFS grants alice and bob on each
/// export, Linux nfsd authenticates them through gssproxy (which gives it each principal). Run under verify/kerberos.sh with
/// `KRB5CCNAME=$GLIDENFS_CCACHE_COLLECTION` (verify/EVIDENCE.md "Two principals").
#[cfg(all(test, feature = "krb5i"))]
fn ext4_pair_krb5(
    run: impl Fn(&mut Service, SocketAddr, &Path, wire::Peer, u64, &mut File, &str) -> Result<()>,
) -> Result<()> {
    ext4_pair_on(
        true,
        wire::Auth::Krb5i,
        |server, second, dir, peer, nonce, log, expected| {
            run(
                server,
                second.ok_or("no second export")?,
                dir,
                peer,
                nonce,
                log,
                expected,
            )
        },
    )
}

#[cfg(test)]
fn ext4_pair_on(
    two_exports: bool,
    auth: wire::Auth,
    run: impl Fn(
        &mut Service,
        Option<SocketAddr>,
        &Path,
        wire::Peer,
        u64,
        &mut File,
        &str,
    ) -> Result<()>,
) -> Result<()> {
    with_pair(|base, name, exe, peer, nonce, hash| {
        let dir = base.join(name);
        let (mut server, second) = if two_exports {
            fs::create_dir(&dir)?;
            let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
            let second = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
            let mut cmd = guest_command(addr, exe, None, None, auth)?;
            cmd.env("GLIDENFS_SECOND_EXPORT_PORT", second.port().to_string());
            println!("Starting {name} with two exports");
            (Service::start(&dir, cmd, addr, "READY")?, Some(second))
        } else {
            (guest(base, name, exe, None)?, None)
        };
        let model = dir.join("model");
        seed(&model)?;
        let expected = local_observation(&model, None)?;
        let mut log = File::create_new(dir.join("manifest"))?;
        writeln!(log, "owner={nonce} candidate_sha256={hash}")?;
        witness(&mut server, None, &model, &mut log, None)?;
        run(&mut server, second, &dir, peer, nonce, &mut log, &expected)?;
        witness(&mut server, None, &model, &mut log, None)
    })
}

#[cfg(test)]
fn with_pair(
    run: impl Fn(&Path, &str, Option<&Path>, wire::Peer, u64, &str) -> Result<()>,
) -> Result<()> {
    let source = fs::canonicalize(std::env::var_os("CANDIDATE").ok_or("missing CANDIDATE")?)?;
    let root = workspace().join("target/verification");
    fs::create_dir_all(&root)?;
    let base = root.canonicalize()?.join(format!("{:016x}", random()?));
    fs::DirBuilder::new().mode(0o700).create(&base)?;
    eprintln!("Private artifacts: {}", base.display());
    let bin = base.join("server");
    fs::copy(source, &bin)?;
    let hash = digest(&bin)?;
    let nonce = random()?;
    for (name, peer, exe) in [
        ("linux", wire::Peer::Linux, None),
        ("candidate", wire::Peer::GlideNfs, Some(bin.as_path())),
    ] {
        run(&base, name, exe, peer, nonce, &hash)?;
    }
    assert_eq!(digest(&bin)?, hash);
    Ok(())
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_commit_args() -> Result<()> {
    ext4_pair(|server, dir, peer, nonce, log, _| {
        wire::commit_args::check(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            log,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_commit_limits() -> Result<()> {
    ext4_pair(|server, dir, peer, nonce, log, _| {
        let data = wire::commit_limits::check(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            log,
        )?;
        fs::write(dir.join("model/v000/d000/data"), data)?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_commit_stale() -> Result<()> {
    ext4_pair(|server, dir, peer, nonce, log, _| {
        wire::commit_stale::check(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            log,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "paused after a reference guest fault"]
fn live_ext4_commit_tags() -> Result<()> {
    Err("reference guest unavailable for this comparison".into())
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_commit_uncached() -> Result<()> {
    ext4_pair(|server, dir, peer, nonce, log, _| {
        wire::commit_uncached::check(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            log,
            || link(server).map_err(|e| e.to_string()),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_commit_rows() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::commit_rows::check(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_sessions() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::sessions_rows::check(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_sessions_conn() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::sessions_rows::conn::check(
            "sessions_conn",
            [
                (link(server)?, File::create_new(dir.join("client.wire"))?),
                (link(server)?, File::create_new(dir.join("client-c.wire"))?),
            ],
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_sessions_sizes() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::sessions_rows::sizes::check(
            "sessions_sizes",
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_sessions_more() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::sessions_rows::more::check(
            "sessions_more",
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_sessions_renew() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::sessions_rows::renew::check(
            "sessions_renew",
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_sessions_exports() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair_two_exports(|server, second, dir, peer, nonce, _, _| {
        wire::sessions_rows::exports::check(
            "sessions_exports",
            [
                (link(server)?, File::create_new(dir.join("client.wire"))?),
                (
                    connect(&second)?,
                    File::create_new(dir.join("client-b.wire"))?,
                ),
            ],
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[cfg(feature = "krb5i")]
#[test]
#[ignore = "requires KVM, a trusted CANDIDATE and the realm of verify/kerberos.sh"]
fn live_ext4_sessions_principals() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair_krb5(|server, _, dir, peer, nonce, _, _| {
        wire::sessions_rows::principals::check(
            "sessions_principals",
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_io_recovery() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::io_recovery_rows::check(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_locking() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair_two_exports(|server, second, dir, peer, nonce, _, _| {
        wire::locking_rows::check(
            [
                (link(server)?, File::create_new(dir.join("client.wire"))?),
                (
                    connect(&second)?,
                    File::create_new(dir.join("client-b.wire"))?,
                ),
            ],
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[cfg(feature = "krb5i")]
#[test]
#[ignore = "requires KVM, a trusted CANDIDATE and the realm of verify/kerberos.sh"]
fn live_ext4_identity() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair_krb5(|server, second, dir, peer, nonce, _, _| {
        wire::identity_rows::check(
            [
                (link(server)?, File::create_new(dir.join("client.wire"))?),
                (
                    connect(&second)?,
                    File::create_new(dir.join("client-b.wire"))?,
                ),
            ],
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[cfg(feature = "krb5i")]
#[test]
#[ignore = "requires KVM, a trusted CANDIDATE and the realm of verify/kerberos.sh"]
fn live_ext4_machine() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair_krb5(|server, _, dir, peer, nonce, _, _| {
        wire::machine_rows::check(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

/// A guest whose server the case can stop and start (`linux/rows-restart`), with the same
/// witnesses as `ext4_pair`.
#[cfg(test)]
fn ext4_restart_pair(
    run: impl Fn(&mut Service, &Path, wire::Peer, u64) -> Result<()>,
) -> Result<()> {
    with_pair(|base, name, exe, peer, nonce, hash| {
        let dir = base.join(name);
        fs::create_dir(&dir)?;
        let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
        let mut cmd = guest_command(addr, exe, None, None, wire::Auth::Sys)?;
        cmd.env("GLIDENFS_ROWS_RESTART", "1");
        let mut server = Service::start(&dir, cmd, addr, "READY")?;
        let model = dir.join("model");
        seed(&model)?;
        let mut log = File::create_new(dir.join("manifest"))?;
        writeln!(log, "owner={nonce} candidate_sha256={hash}")?;
        witness(&mut server, None, &model, &mut log, None)?;
        run(&mut server, &dir, peer, nonce)?;
        witness(&mut server, None, &model, &mut log, None)
    })
}

/// Ask the guest to stop the server and start it again, wait until it answers, and connect.
#[cfg(test)]
fn stop_and_start(server: &mut Service, stop: wire::Stop) -> Result<TcpStream> {
    let (signal, word) = match stop {
        wire::Stop::Restart => ("-USR2", "restart"),
        wire::Stop::Crash => ("-URG", "crash"),
    };
    let offset = fs::metadata(&server.log)?.len();
    server.signal(signal)?;
    server.wait_for(&format!("OBSERVED RESTARTED {word}"), offset)?;
    link(server)
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_io_recovery_restart() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_restart_pair(|server, dir, peer, nonce| {
        let first = link(server)?;
        wire::restart_rows::io_recovery(
            "io_recovery_restart",
            (first, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
            &mut |stop| stop_and_start(server, stop).map_err(|e| e.to_string()),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_io_recovery_edges() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_restart_pair(|server, dir, peer, nonce| {
        let first = link(server)?;
        wire::restart_rows::io_recovery_edges(
            "io_recovery_edges",
            (first, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
            &mut |stop| stop_and_start(server, stop).map_err(|e| e.to_string()),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_io_recovery_conflict() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_restart_pair(|server, dir, peer, nonce| {
        let first = link(server)?;
        wire::restart_rows::io_recovery_conflict(
            "io_recovery_conflict",
            (first, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
            &mut |stop| stop_and_start(server, stop).map_err(|e| e.to_string()),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_namespace_restart() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_restart_pair(|server, dir, peer, nonce| {
        let first = link(server)?;
        wire::namespace_rows::check_restart(
            (first, File::create_new(dir.join("client.wire"))?),
            "namespace_restart",
            nonce,
            peer,
            &build,
            dir,
            &mut |stop| stop_and_start(server, stop).map_err(|e| e.to_string()),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_sessions_restart() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_restart_pair(|server, dir, peer, nonce| {
        let first = link(server)?;
        wire::restart_rows::sessions(
            "sessions_restart",
            (first, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
            &mut |stop| stop_and_start(server, stop).map_err(|e| e.to_string()),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_state_restart() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_restart_pair(|server, dir, peer, nonce| {
        let first = link(server)?;
        wire::restart_rows::state(
            "state_restart",
            (first, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
            &mut |stop| stop_and_start(server, stop).map_err(|e| e.to_string()),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_locking_restart() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_restart_pair(|server, dir, peer, nonce| {
        let first = link(server)?;
        wire::restart_rows::locking(
            "locking_restart",
            (first, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
            &mut |stop| stop_and_start(server, stop).map_err(|e| e.to_string()),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_locking_grace() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_restart_pair(|server, dir, peer, nonce| {
        let first = link(server)?;
        wire::restart_rows::locking_grace(
            "locking_grace",
            (first, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
            &mut |stop| stop_and_start(server, stop).map_err(|e| e.to_string()),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_sessions_lease() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::restart_rows::sessions_lease(
            "sessions_lease",
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_state_lease() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::restart_rows::state_lease_rows(
            "state_lease",
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_locking_lease() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::restart_rows::locking_lease(
            "locking_lease",
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_io_recovery_lease() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::restart_rows::io_recovery_lease(
            "io_recovery_lease",
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::remainder_rows::check(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_conn() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::remainder_rows::check_conn(
            "remainder_conn",
            [
                (link(server)?, File::create_new(dir.join("client.wire"))?),
                (link(server)?, File::create_new(dir.join("client-c.wire"))?),
            ],
            nonce,
            (peer, &build, dir),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_clients() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::remainder_rows::check_clients(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            "remainder_clients",
            nonce,
            (peer, &build, dir),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_namespace() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::namespace_rows::check(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_namespace_exports() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair_two_exports(|server, second, dir, peer, nonce, _, _| {
        wire::namespace_rows::check_exports(
            [
                (link(server)?, File::create_new(dir.join("client.wire"))?),
                (
                    connect(&second)?,
                    File::create_new(dir.join("client-b.wire"))?,
                ),
            ],
            "namespace_exports",
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_restart() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_restart_pair(|server, dir, peer, nonce| {
        let first = link(server)?;
        wire::restart_rows::remainder(
            "remainder_restart",
            (first, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
            &mut |stop| stop_and_start(server, stop).map_err(|e| e.to_string()),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_late_reclaim() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_restart_pair(|server, dir, peer, nonce| {
        let first = link(server)?;
        wire::remainder_rows::check_late_reclaim(
            (first, File::create_new(dir.join("client.wire"))?),
            "remainder_late_reclaim",
            nonce,
            (peer, &build, dir),
            (
                &mut |stop| stop_and_start(server, stop).map_err(|e| e.to_string()),
                &wire::remainder_rows::late_marks(),
            ),
        )?;
        Ok(())
    })
}

/// One of the pynfs reboot tests with many clients.
#[cfg(test)]
fn reboot_many(case: &'static str, which: wire::remainder_rows::Reboot) -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    let (kind, clients, marks) = which.plan();
    ext4_restart_pair(|server, dir, peer, nonce| {
        let first = link(server)?;
        wire::remainder_rows::check_reboot(
            (first, File::create_new(dir.join("client.wire"))?),
            (case, kind, clients),
            nonce,
            (peer, &build, dir),
            (
                &mut |stop| stop_and_start(server, stop).map_err(|e| e.to_string()),
                &marks,
            ),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_reboot_2a() -> Result<()> {
    reboot_many("remainder_reboot_2a", wire::remainder_rows::Reboot::Rebt2a)
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_reboot_2b() -> Result<()> {
    reboot_many("remainder_reboot_2b", wire::remainder_rows::Reboot::Rebt2b)
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_reboot_2c() -> Result<()> {
    reboot_many("remainder_reboot_2c", wire::remainder_rows::Reboot::Rebt2c)
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_reboot_3a() -> Result<()> {
    reboot_many("remainder_reboot_3a", wire::remainder_rows::Reboot::Rebt3a)
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_reboot_3b() -> Result<()> {
    reboot_many("remainder_reboot_3b", wire::remainder_rows::Reboot::Rebt3b)
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_reboot_3c() -> Result<()> {
    reboot_many("remainder_reboot_3c", wire::remainder_rows::Reboot::Rebt3c)
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_reboot_4a() -> Result<()> {
    reboot_many("remainder_reboot_4a", wire::remainder_rows::Reboot::Rebt4a)
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_reboot_4b() -> Result<()> {
    reboot_many("remainder_reboot_4b", wire::remainder_rows::Reboot::Rebt4b)
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_reboot_4c() -> Result<()> {
    reboot_many("remainder_reboot_4c", wire::remainder_rows::Reboot::Rebt4c)
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_deleg5() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::remainder_rows::check_callback_security(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            // The driver client only provokes the callback; its traffic is not evidence.
            (link(server)?, File::create_new(dir.join("driver.log"))?),
            (
                "remainder_deleg5",
                wire::remainder_rows::CallbackCase::AuthSys,
            ),
            nonce,
            (peer, &build, dir),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_deleg6() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::remainder_rows::check_callback_security(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            // The driver client only provokes the callback; its traffic is not evidence.
            (link(server)?, File::create_new(dir.join("driver.log"))?),
            (
                "remainder_deleg6",
                wire::remainder_rows::CallbackCase::AuthNone,
            ),
            nonce,
            (peer, &build, dir),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_deleg7() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::remainder_rows::check_callback_security(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            // The driver client only provokes the callback; its traffic is not evidence.
            (link(server)?, File::create_new(dir.join("driver.log"))?),
            (
                "remainder_deleg7",
                wire::remainder_rows::CallbackCase::Changed,
            ),
            nonce,
            (peer, &build, dir),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_dsess9002() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::remainder_rows::check_callback_security(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            // The driver client only provokes the callback; its traffic is not evidence.
            (link(server)?, File::create_new(dir.join("driver.log"))?),
            (
                "remainder_dsess9002",
                wire::remainder_rows::CallbackCase::Replaced,
            ),
            nonce,
            (peer, &build, dir),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_courtesy() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::remainder_rows::check_courtesy(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            "remainder_courtesy",
            nonce,
            (peer, &build, dir),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_cbparms() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::remainder_rows::check_callback_parameters(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            "remainder_cbparms",
            nonce,
            (peer, &build, dir),
        )?;
        Ok(())
    })
}

#[cfg(feature = "krb5i")]
#[test]
#[ignore = "requires KVM, a trusted CANDIDATE and the realm of verify/kerberos.sh"]
fn live_ext4_remainder_principals() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair_krb5(|server, _, dir, peer, nonce, _, _| {
        wire::remainder_rows::check_principals(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            "remainder_principals",
            nonce,
            (peer, &build, dir),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_programs() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::remainder_rows::check_programs(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            "remainder_programs",
            nonce,
            (peer, &build, dir),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_remainder_callbacks() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::remainder_rows::check_callbacks(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            // The driver client only provokes the callback; its traffic is not evidence, so it is not a `.wire` capture.
            (link(server)?, File::create_new(dir.join("driver.log"))?),
            "remainder_callbacks",
            nonce,
            (peer, &build, dir),
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_commit_budget() -> Result<()> {
    with_pair(|base, name, exe, peer, nonce, hash| {
        let dir = base.join(name);
        fs::create_dir(&dir)?;
        let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
        let mut cmd = guest_command(addr, exe, None, None, wire::Auth::Sys)?;
        cmd.env("GLIDENFS_TRACE_BUDGET", "1")
            .env("GLIDENFS_BUDGET_TRIAL", nonce.to_string());
        let mut server = Service::start(&dir, cmd, addr, "READY")?;
        let mut log = File::create_new(dir.join("manifest"))?;
        writeln!(log, "owner={nonce} candidate_sha256={hash}")?;
        wire::commit_budget::check(
            (link(&server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &mut log,
            |label| budget_syncs(&mut server).map_err(|e| format!("{name} {label}: {e}")),
        )?;
        server.observe("OBSERVED BUDGET END")
    })
}

#[cfg(test)]
fn budget_syncs(server: &mut Service) -> Result<u64> {
    const PREFIX: &str = "OBSERVED BUDGET ";
    let offset = fs::metadata(&server.log)?.len();
    server.signal("-USR2")?;
    let record = server.wait_line(PREFIX, offset, Duration::from_secs(8), |line| {
        line.starts_with(PREFIX)
    })?;
    Ok(record
        .strip_prefix(PREFIX)
        .ok_or("missing sync count")?
        .parse()?)
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_state() -> Result<()> {
    let build = digest(Path::new(&std::env::var("CANDIDATE")?))?;
    ext4_pair(|server, dir, peer, nonce, _, _| {
        wire::state_rows::check(
            (link(server)?, File::create_new(dir.join("client.wire"))?),
            nonce,
            peer,
            &build,
            dir,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_shares() -> Result<()> {
    ext4_pair(|server, dir, peer, nonce, log, _| {
        wire::shares::check(
            [
                (link(server)?, File::create_new(dir.join("holder.wire"))?),
                (link(server)?, File::create_new(dir.join("requester.wire"))?),
            ],
            nonce,
            peer,
            log,
        )?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_orders() -> Result<()> {
    let schedules = wire::orders::schedules();
    ext4_pair(|server, dir, peer, nonce, log, _| {
        wire::orders::check(
            &schedules,
            [
                (link(server)?, File::create_new(dir.join("creator.wire"))?),
                (link(server)?, File::create_new(dir.join("observer.wire"))?),
            ],
            nonce,
            peer,
            wire::Backing::Guest(&mut |expected| {
                server.observe(expected).map_err(|e| e.to_string())
            }),
            log,
        )?;
        Ok(())
    })
}

// Isolate metadata syncs on separate ext4 filesystems. The host-side
// conformance run additionally checks each intermediate inode directly.
#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_operations() -> Result<()> {
    ext4_pair(|server, dir, peer, nonce, log, _| {
        let finding = wire::conformance(
            [
                (
                    link(server)?,
                    File::create_new(dir.join("conformance.wire"))?,
                ),
                (
                    link(server)?,
                    File::create_new(dir.join("guard-observer.wire"))?,
                ),
            ],
            nonce,
            peer,
            wire::Backing::Guest(&mut |expected| {
                server.observe(expected).map_err(|e| e.to_string())
            }),
            log,
        )?;
        if let Some(issue) = finding {
            assert_eq!(peer, wire::Peer::Linux);
            eprintln!("{issue}");
        }
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_directory_changes() -> Result<()> {
    ext4_pair(|server, dir, peer, nonce, log, expected| {
        let marker = dir.join("content");
        fs::write(&marker, [0x5a; 4096])?;
        let hash = digest(&marker)?;
        let clients = [
            (link(server)?, File::create_new(dir.join("reader.wire"))?),
            (link(server)?, File::create_new(dir.join("writer.wire"))?),
        ];
        wire::pagination::mutation::check(clients, nonce, peer, log, |entry| {
            server
                .observe(&format!("{expected} {entry}={hash}"))
                .map_err(|e| e.to_string())
        })?;
        Ok(())
    })
}

#[test]
#[ignore = "requires KVM and a trusted CANDIDATE"]
fn live_ext4_directory_moves() -> Result<()> {
    ext4_pair(|server, dir, peer, nonce, log, _| {
        let clients = [
            (link(server)?, File::create_new(dir.join("reader.wire"))?),
            (link(server)?, File::create_new(dir.join("writer.wire"))?),
            (link(server)?, File::create_new(dir.join("churn.wire"))?),
        ];
        wire::moves::check(clients, nonce, log, None)?;
        if peer == wire::Peer::GlideNfs
            && std::env::var("GLIDENFS_TRACE_MOVES").as_deref() == Ok("1")
        {
            let offset = fs::metadata(&server.log)?.len();
            server.signal("-USR2")?;
            server.wait_for("OBSERVED MOVES 16", offset)?;
            writeln!(log, "16 delayed renames with leaf eviction and reopen")?;
        }
        Ok(())
    })
}

#[cfg(test)]
fn seeded_tree(
    profile: &str,
    description: &str,
    exercise: impl Fn(
        &mut Service,
        [(TcpStream, File); 2],
        u64,
        wire::Peer,
        &str,
        &mut File,
    ) -> Result<()>,
) -> Result<()> {
    with_pair(|base, name, exe, peer, nonce, hash| {
        let dir = base.join(name);
        fs::create_dir(&dir)?;
        let suite = format!("suite-{nonce:016x}");
        let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
        let mut cmd = Command::new("bash");
        cmd.arg(workspace().join("verify/linux.sh").canonicalize()?)
            .arg(addr.port().to_string())
            .arg(exe.unwrap_or_else(|| Path::new("")))
            .env("SUITE_DIR", &suite)
            .env("SUITE_TREE", profile)
            .env_remove("GLIDENFS_TRACE_MOVES");
        let seed = format!("OBSERVED SEED {suite} {description}");
        let mut server = Service::start(&dir, cmd, addr, &seed)?;
        assert_eq!(
            fs::read_to_string(&server.log)?.lines().next(),
            Some(seed.as_str())
        );
        server.wait_for("READY", u64::try_from(seed.len() + 1)?)?;
        let mut log = File::create_new(dir.join("manifest"))?;
        writeln!(log, "owner={nonce} candidate_sha256={hash}")?;
        let clients = [
            (link(&server)?, File::create_new(dir.join("reader.wire"))?),
            (link(&server)?, File::create_new(dir.join("writer.wire"))?),
        ];
        exercise(&mut server, clients, nonce, peer, &suite, &mut log)
    })
}

#[test]
#[ignore = "requires disposable ext4 guests, KVM and a trusted CANDIDATE"]
fn live_ext4_owners() -> Result<()> {
    seeded_tree("6", "owners", |server, clients, nonce, peer, suite, log| {
        wire::owners::check(clients, nonce, peer, suite, log, |expected| {
            server.observe(expected).map_err(|e| e.to_string())
        })?;
        Ok(())
    })
}

#[test]
#[ignore = "requires disposable ext4 guests, KVM and a trusted CANDIDATE"]
fn live_ext4_commit_access() -> Result<()> {
    seeded_tree("6", "owners", |server, clients, nonce, peer, _, log| {
        wire::commit_access::check(clients, nonce, peer, log, |expected| {
            let offset = fs::metadata(&server.log).map_err(|e| e.to_string())?.len();
            server.signal("-USR2").map_err(|e| e.to_string())?;
            server.wait_for(expected, offset).map_err(|e| e.to_string())
        })?;
        Ok(())
    })
}

#[test]
#[ignore = "requires disposable nodev ext4 guests, KVM and a trusted CANDIDATE"]
fn live_ext4_device_moves() -> Result<()> {
    seeded_tree(
        "3",
        "nodev block char fifo socket",
        |server, clients, nonce, peer, suite, log| {
            let clean = format!("OBSERVED CLEAN {suite} nodev block char fifo socket");
            server.observe(&clean)?;
            wire::devices::check(clients, nonce, peer, suite, log, |moved| {
                let mut observe = || -> Result<()> {
                    if let Some((kind, ino)) = moved {
                        let offset = fs::metadata(&server.log)?.len();
                        server.signal("-USR2")?;
                        server.wait_for(&format!("OBSERVED MOVED {kind} {ino}"), offset)
                    } else {
                        server.observe(&clean)
                    }
                };
                observe().map_err(|e| e.to_string())
            })?;
            Ok(())
        },
    )
}

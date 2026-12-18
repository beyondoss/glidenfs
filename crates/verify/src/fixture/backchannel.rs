//! Real bidirectional RPC on disposable loopback connections.
mod mounted;
use super::*;

#[test]
#[ignore = "requires a trusted local CANDIDATE"]
fn live_backchannel() -> Result<()> {
    run(wire::backchannel::check)
}

#[test]
#[ignore = "requires a trusted local CANDIDATE"]
fn live_slot_recall() -> Result<()> {
    run(wire::backchannel::recall::check)
}

fn run(
    check: impl FnOnce([(TcpStream, File); 6], u64) -> std::result::Result<(), String>,
) -> Result<()> {
    let bin = fs::canonicalize(std::env::var_os("CANDIDATE").ok_or("missing CANDIDATE")?)?;
    let hash = digest(&bin)?;
    let base = workspace().join("target/verification");
    fs::create_dir_all(&base)?;
    let dir = base.canonicalize()?.join(format!("{:016x}", random()?));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    eprintln!("Private artifacts: {}", dir.display());
    let mut log = File::create_new(dir.join("manifest"))?;
    let nonce = random()?;
    writeln!(log, "candidate_sha256={hash} nonce={nonce}")?;
    let root = dir.join("volume");
    seed(&root)?;
    let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
    let mut cmd = Command::new(&bin);
    cmd.arg("127.0.0.1")
        .arg(addr.port().to_string())
        .arg(&root)
        .arg("127.0.0.1");
    let mut server = Service::start(&dir, cmd, addr, "READY")?;
    let link = |name: &str| -> Result<_> {
        Ok((paired::link(&server)?, File::create_new(dir.join(name))?))
    };
    let result = check(
        [
            link("primary.wire")?,
            link("sibling.wire")?,
            link("unrelated.wire")?,
            link("back.wire")?,
            link("peer.wire")?,
            link("rebound.wire")?,
        ],
        nonce,
    );
    writeln!(log, "bidirectional_rpc={result:?}")?;
    result?;
    server.clean_stop("-INT", &mut log)?;
    if digest(&bin)? != hash {
        return Err("candidate changed during callback trial".into());
    }
    Ok(())
}

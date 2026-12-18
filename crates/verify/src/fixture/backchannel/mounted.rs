//! Observe the Linux client's NFS session during replay pressure.
use super::*;

#[test]
#[ignore = "requires a trusted local CANDIDATE, KVM and Linux NFS tracepoints"]
fn live_mounted_slot_recall() -> Result<()> {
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
    let mut guest =
        crate::fixture::mounted::client(&dir, addr, "client-a", Path::new("recall"), "normal")?;
    let file = root.join("v000/d000/recall");
    if fs::read(&file)? != b"before\n" {
        return Err("missing pre-recall write".into());
    }
    let mut stream = paired::link(&server)?;
    let mut capture = File::create_new(dir.join("pressure.wire"))?;
    let reserved = wire::backchannel::mounted::pressure(&mut stream, &mut capture, nonce, || {
        exercise(&mut guest, nonce, &file).map_err(|e| e.to_string())
    })?;
    writeln!(log, "reserved={reserved} refunded=8")?;
    writeln!(
        guest.child.stdin.as_mut().ok_or("missing guest stdin")?,
        "quit"
    )?;
    let start = Instant::now();
    loop {
        if let Some(status) = guest.child.try_wait()? {
            if !status.success() {
                return Err(format!("unmount failed {status}").into());
            }
            break;
        }
        if start.elapsed() > Duration::from_secs(12) {
            return Err("guest unmount timed out".into());
        }
        sleep(Duration::from_millis(25));
    }
    drop(stream);
    server.clean_stop("-INT", &mut log)?;
    if digest(&bin)? != hash {
        return Err("candidate changed during trial".into());
    }
    writeln!(log, "PASS Linux slot recall, write and clean unmount")?;
    Ok(())
}

fn exercise(guest: &mut Service, nonce: u64, file: &Path) -> Result<()> {
    let offset = fs::metadata(&guest.log)?.len();
    writeln!(
        guest.child.stdin.as_mut().ok_or("missing serial input")?,
        "recall {nonce}"
    )?;
    guest.wait_for("MOUNT OK recall", offset)?;
    check_trace(&fs::read_to_string(&guest.log)?)?;
    if fs::read_to_string(file)? != format!("{nonce}\n") {
        return Err("post-recall contents mismatched".into());
    }
    Ok(())
}

fn check_trace(text: &str) -> Result<()> {
    let mut session = None;
    let mut initial = false;
    let mut callback = false;
    let mut reduced = 0;
    for line in text.lines() {
        let cb = line.contains("nfs4_cb_sequence:");
        if !cb && !line.contains("nfs4_sequence_done:") {
            continue;
        }
        let field = |key: &str| {
            line.split_ascii_whitespace()
                .find_map(|s| s.strip_prefix(key))
                .ok_or("missing trace field")
        };
        let id = field("session=")?;
        if field("error=")? != "0" || *session.get_or_insert(id) != id {
            return Err("Linux trace error or session changed".into());
        }
        let high = field("highest_slotid=")?;
        if cb {
            if !initial
                || callback
                || high != "0"
                || field("seq_nr=")? != "1"
                || field("slot_nr=")? != "0"
            {
                return Err("unexpected Linux CB_SEQUENCE".into());
            }
            callback = true;
        } else {
            if field("status_flags=")? != "0x0" {
                return Err(format!("unexpected status flags: {line}").into());
            }
            match (high, field("target_highest_slotid=")?, callback) {
                ("15", "15", false) => initial = true,
                ("15", "7", true) if reduced == 0 => (),
                ("7", "7", true) => reduced += 1,
                _ => return Err(format!("unexpected Linux limits: {line}").into()),
            }
        }
    }
    if reduced < 2 {
        return Err("missing repeated reduced grant on Linux".into());
    }
    Ok(())
}

#[test]
fn recall_must_finish_on_the_same_linux_session() -> Result<()> {
    let limits = |high, target| {
        format!(
            "nfs4_sequence_done: error=0 session=0x12345678 highest_slotid={high} target_highest_slotid={target} status_flags=0x0\n"
        )
    };
    let start = limits(15, 15);
    let callback =
        "nfs4_cb_sequence: error=0 session=0x12345678 slot_nr=0 seq_nr=1 highest_slotid=0\n";
    let pending = limits(15, 7);
    let done = limits(7, 7);
    let valid = format!("{start}{callback}{pending}{done}{done}");
    check_trace(&valid)?;
    check_trace(&valid.replace(&pending, ""))?;
    for invalid in [
        valid.replace(callback, ""),
        valid.replacen("0x12345678", "0x11111111", 1),
        valid.replace("seq_nr=1", "seq_nr=2"),
        valid.replace("error=0", "error=-5"),
        valid.replacen(&done, "", 1),
        format!("{valid}{pending}"),
    ] {
        assert!(check_trace(&invalid).is_err());
    }
    Ok(())
}

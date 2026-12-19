//! SQLite rollback journals over two independent Linux NFS client kernels.
use super::*;

// Reconstruct the only acceptable database from successful COMMIT receipts.
// Each client's sequence is fixed, the ordering across clients is not.
fn expected(a: &str, b: &str) -> Result<String> {
    let mut records = Vec::new();
    for (log, writer, first) in [(a, "A", 0), (b, "B", 1)] {
        let mut lines = log.lines().filter(|s| s.starts_with("ACK "));
        let mut last = 0;
        for step in first..=16 {
            let prefix = format!("ACK {writer} {step} ");
            let value: u32 = lines
                .next()
                .and_then(|s| s.strip_prefix(&prefix))
                .ok_or("missing or reordered COMMIT receipt")?
                .parse()?;
            if value <= last || (step == 0 && value != 1) {
                return Err("out-of-order counter".into());
            }
            last = value;
            records.push((value, format!("{writer}:{step}:{value}")));
        }
        if lines.next().is_some() {
            return Err("extra COMMIT receipt".into());
        }
    }
    records.sort_unstable();
    if !records.iter().map(|r| r.0).eq(1..=33) {
        return Err("counter missing or duplicated".into());
    }
    let rows = records
        .into_iter()
        .map(|r| r.1)
        .collect::<Vec<_>>()
        .join(",");
    Ok(format!("ok|1|33|33|{rows}"))
}

#[test]
fn receipts_require_each_step_once_and_one_serial_history() -> Result<()> {
    let a = (0..=16)
        .map(|i| format!("ACK A {i} {}\n", 2 * i + 1))
        .collect::<String>();
    let b = (1..=16)
        .map(|i| format!("ACK B {i} {}\n", 2 * i))
        .collect::<String>();
    assert!(expected(&a, &b)?.ends_with("B:16:32,A:16:33"));
    for bad in [
        b.replace("B 1 2", "B 1 3"),
        b.replace("B 2 4", "B 1 4"),
        b.replace("ACK B 1 2\n", ""),
        b.repeat(2),
    ] {
        assert!(expected(&a, &bad).is_err());
    }
    Ok(())
}

fn clients(dir: &Path, addr: SocketAddr, profile: &str) -> Result<[Service; 2]> {
    let client = |name| mounted::client(dir, addr, name, Path::new("sqlite"), profile);
    Ok([client("client-a")?, client("client-b")?])
}

fn prepare(dir: &Path, addr: SocketAddr, profile: &str, log: &mut File) -> Result<[Service; 2]> {
    let mut pair = clients(dir, addr, profile)?;
    mounted::perform(
        &mut pair,
        log,
        &[
            ("A", "init"),
            ("A", "hold"),
            ("B", "busy"),
            ("A", "commit"),
            ("B", "visible"),
            ("A", "prepare"),
            ("B", "prepare"),
        ],
    )?;
    Ok(pair)
}

fn run_writers(pair: &mut [Service; 2]) -> Result<()> {
    // Release both writers before waiting for either one.
    let [a, b] = &*pair;
    let offsets = [fs::metadata(&a.log)?.len(), fs::metadata(&b.log)?.len()];
    for guest in pair.iter_mut() {
        writeln!(
            guest.child.stdin.as_mut().ok_or("missing serial input")?,
            "run"
        )?;
    }
    for (guest, offset) in pair.iter_mut().zip(offsets) {
        guest.wait_for("MOUNT OK run", offset)?;
    }
    Ok(())
}

fn local_server(dir: &Path, bin: Option<&Path>) -> Result<(Service, File)> {
    fs::create_dir(dir)?;
    let log = File::create_new(dir.join("manifest"))?;
    Ok((sqlite_server(dir, bin, None)?, log))
}

fn sqlite_server(dir: &Path, bin: Option<&Path>, nbd: Option<&Path>) -> Result<Service> {
    let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?;
    let mut cmd = Command::new("bash");
    cmd.arg(workspace().join("verify/linux.sh").canonicalize()?)
        .arg(addr.port().to_string())
        .arg(bin.unwrap_or(Path::new("")))
        .env("GLIDENFS_SQLITE", "1")
        .env_remove("SUITE_DIR");
    if let Some(socket) = nbd {
        cmd.arg("").arg(socket);
    }
    Service::start(dir, cmd, addr, "READY")
}

fn trial(dir: &Path, bin: Option<&Path>, profile: &str) -> Result<()> {
    let (mut server, mut log) = local_server(dir, bin)?;
    let mut pair = prepare(dir, server.addr, profile, &mut log)?;
    run_writers(&mut pair)?;
    mounted::perform(
        &mut pair,
        &mut log,
        &[
            ("A", "held"),
            ("B", "held"),
            ("A", "finish"),
            ("B", "finish"),
            ("A", "scan"),
            ("B", "scan"),
        ],
    )?;
    mounted::unmount(&mut pair)?;
    let [a, b] = pair;
    let a = fs::read_to_string(&a.log)?;
    let b = fs::read_to_string(&b.log)?;
    let model = expected(&a, &b)?;
    writeln!(log, "expected={model}")?;
    compare_scans([&a, &b], &model)?;
    server.observe(&format!("OBSERVED {model}"))?;
    writeln!(log, "PASS clients and offline server agree")?;
    Ok(())
}

fn compare_scans(clients: [&str; 2], model: &str) -> Result<()> {
    for text in clients {
        if text
            .lines()
            .filter_map(|s| s.strip_prefix("SCAN "))
            .ne([model])
        {
            return Err("client database disagreed with COMMIT receipts".into());
        }
    }
    Ok(())
}

fn require_live(pair: &mut [Service; 2], server: &mut Service) -> Result<()> {
    for guest in pair.iter_mut().chain(std::iter::once(server)) {
        if guest.child.try_wait()?.is_some() {
            return Err("guest exited before cut".into());
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum Cut {
    AfterCommits,
    AfterTakeoverScans,
    DuringSpill,
}

fn crash(dir: &Path, bin: Option<&Path>, glide: &Path, profile: &str, cut: Cut) -> Result<()> {
    use recovery::{instruct, start, wait_recovery};
    fs::create_dir(dir)?;
    let mut log = File::create_new(dir.join("manifest"))?;
    let model = dir.join("model");
    seed(&model)?;
    let (mut storage, store) = start(dir, glide, "nfs", true)?;
    writeln!(log, "store={}", store.display())?;
    let socket = store.join("first/state/nbd");
    let mut server = match cut {
        Cut::AfterCommits => paired::launch(dir, "vm", bin, None, Some(&socket))?,
        Cut::AfterTakeoverScans | Cut::DuringSpill => {
            let vm = dir.join("vm");
            fs::create_dir(&vm)?;
            sqlite_server(&vm, bin, Some(&socket))?
        }
    };
    witness(&mut server, None, &model, &mut log, None)?;
    let mut pair = match cut {
        Cut::AfterCommits => {
            let mut pair = prepare(dir, server.addr, profile, &mut log)?;
            instruct(&mut storage, b"arm\n")?;
            storage.wait_for("ARMED", 0)?;
            run_writers(&mut pair)?;
            pair
        }
        Cut::AfterTakeoverScans | Cut::DuringSpill => {
            let mut pair = clients(dir, server.addr, profile)?;
            spill(&mut pair, &mut server, &mut log, || {
                instruct(&mut storage, b"arm\n")?;
                storage.wait_for("ARMED", 0)
            })?;
            if matches!(cut, Cut::AfterTakeoverScans) {
                takeover(&mut pair, &mut server, &mut log)?;
            }
            pair
        }
    };
    require_live(&mut pair, &mut server)?;
    instruct(&mut storage, b"crash\n")?;
    storage.wait_for("DEAD", 0)?;
    require_live(&mut pair, &mut server)?;
    if matches!(cut, Cut::AfterCommits) {
        mounted::perform(&mut pair, &mut log, &[("A", "held"), ("B", "held")])?;
    } else if matches!(cut, Cut::DuringSpill) {
        mounted::perform(&mut pair, &mut log, &[("A", "held-spill")])?;
        for (guest, receipts) in pair.iter().zip([&["ACK A 0 1"][..], &[]]) {
            let text = fs::read_to_string(&guest.log)?;
            if text
                .lines()
                .filter(|s| s.starts_with("ACK "))
                .ne(receipts.iter().copied())
            {
                return Err("unexpected commit history at spill".into());
            }
        }
    }
    drop(pair);
    drop(server);
    instruct(
        &mut storage,
        if matches!(cut, Cut::DuringSpill) {
            b"recover-spill\n"
        } else {
            b"recover\n"
        },
    )?;
    let operations = wait_recovery(&mut storage, &store)?;
    let expected = match cut {
        Cut::AfterCommits => expected(
            &fs::read_to_string(dir.join("client-a/stdout"))?,
            &fs::read_to_string(dir.join("client-b/stdout"))?,
        )?,
        Cut::AfterTakeoverScans => TAKEOVER.to_owned(),
        Cut::DuringSpill => "ok|1|1|1|A:0:1".to_owned(),
    };
    writeln!(log, "expected={expected} operations={operations}")?;
    let journal = fs::read_to_string(store.join("journal.log"))?;
    if matches!(cut, Cut::DuringSpill) {
        verify_spill(&fs::read_to_string(dir.join("vm/stderr"))?, &journal)?;
    }
    if journal
        .lines()
        .filter_map(|line| line.strip_prefix("SQLITE "))
        .ne([expected.as_str()])
    {
        return Err("recovered database disagreed with receipts".into());
    }
    for name in ["data", "item"] {
        if fs::read(store.join(name))? != fs::read(model.join("v000/d000").join(name))? {
            return Err("seed file changed".into());
        }
    }
    writeln!(log, "PASS recovered database and seed files")?;
    if !operations {
        return Err("GlideFS failed recovery checks".into());
    }
    Ok(())
}

#[test]
#[ignore = "requires KVM, SQLite CLI, CANDIDATE and persistent GLIDEFS"]
fn live_sqlite_recovery() -> Result<()> {
    let glide = fs::canonicalize(std::env::var_os("GLIDEFS").ok_or("missing GLIDEFS")?)?;
    campaign(Scenario::StorageCrash(&glide, Cut::AfterCommits))
}

#[test]
#[ignore = "requires KVM, SQLite CLI, CANDIDATE and persistent GLIDEFS"]
fn live_sqlite_persistent_takeover() -> Result<()> {
    let glide = fs::canonicalize(std::env::var_os("GLIDEFS").ok_or("missing GLIDEFS")?)?;
    campaign(Scenario::StorageCrash(&glide, Cut::AfterTakeoverScans))
}

#[test]
#[ignore = "requires KVM, SQLite CLI and CANDIDATE"]
fn live_sqlite_writers() -> Result<()> {
    campaign(Scenario::Writers)
}

#[test]
#[ignore = "requires KVM, SQLite CLI, CANDIDATE and persistent GLIDEFS"]
fn live_sqlite_spill_cut() -> Result<()> {
    let glide = fs::canonicalize(std::env::var_os("GLIDEFS").ok_or("missing GLIDEFS")?)?;
    campaign(Scenario::StorageCrash(&glide, Cut::DuringSpill))
}

#[test]
#[ignore = "requires KVM, SQLite CLI and CANDIDATE"]
fn live_sqlite_hot_journal() -> Result<()> {
    campaign(Scenario::WriterCrash)
}

enum Scenario<'a> {
    Writers,
    StorageCrash(&'a Path, Cut),
    WriterCrash,
}

fn campaign(scenario: Scenario<'_>) -> Result<()> {
    let bin = fs::canonicalize(std::env::var_os("CANDIDATE").ok_or("missing candidate")?)?;
    let hash = digest(&bin)?;
    let dir = workspace()
        .join("target/verification")
        .join(format!("{:016x}", random()?));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let dir = dir.canonicalize()?;
    eprintln!("Private artifacts: {}", dir.display());
    let mut verdict = File::create_new(dir.join("verdict"))?;
    writeln!(verdict, "candidate_sha256={hash}")?;
    let mut failed = false;
    let profiles = match scenario {
        Scenario::Writers => &["normal", "lookup", "revalidate"][..],
        Scenario::StorageCrash(g, cut) => {
            writeln!(verdict, "glidefs_sha256={}", digest(g)?)?;
            writeln!(verdict, "cut={cut:?} {}", recovery::storage_setup()?)?;
            match cut {
                Cut::AfterCommits => &["normal"][..],
                Cut::AfterTakeoverScans | Cut::DuringSpill => &["lookup"][..],
            }
        }
        Scenario::WriterCrash => &["normal", "positive", "lookup", "revalidate"][..],
    };
    for profile in profiles {
        for (name, server) in [("linux", None), ("candidate", Some(bin.as_path()))] {
            let label = format!("{name}-{profile}");
            let path = dir.join(&label);
            let outcome = match scenario {
                Scenario::StorageCrash(g, cut) => crash(&path, server, g, profile, cut),
                Scenario::WriterCrash => hot_journal(&path, server, profile),
                Scenario::Writers => trial(&path, server, profile),
            };
            failed |= outcome.is_err();
            writeln!(verdict, "{label} {outcome:?}")?;
            eprintln!("{label} {outcome:?}");
        }
    }
    assert_eq!(digest(&bin)?, hash);
    if failed {
        return Err("sqlite writer checks failed".into());
    }
    Ok(())
}

fn hot_journal(dir: &Path, bin: Option<&Path>, profile: &str) -> Result<()> {
    let (mut server, mut log) = local_server(dir, bin)?;
    let mut pair = clients(dir, server.addr, profile)?;
    spill(&mut pair, &mut server, &mut log, || Ok(()))?;
    takeover(&mut pair, &mut server, &mut log)?;
    mounted::unmount(&mut pair)?;
    server.observe(&format!("OBSERVED {TAKEOVER}"))?;
    writeln!(log, "PASS clients and offline server agree")?;
    Ok(())
}

const TAKEOVER: &str = "ok|1|2|2|A:0:1,B:1:2";

#[test]
fn spill_witness_binds_the_dirty_image_and_the_rollback_to_the_server() -> Result<()> {
    let seed = "a".repeat(64);
    let dirty = "b".repeat(64);
    let journal = "c".repeat(64);
    let before =
        format!("SEED_DATABASE {seed}\nSPILL_DATABASE {dirty}\nJOURNAL_RECORDS {journal}\n");
    let after = format!("HOT_DATABASE {dirty}\nJOURNAL_RECORDS {journal}\nROLLED_BACK {seed}\n");
    verify_spill(&before, &after)?;
    for bad in [
        after.replace(&dirty, &seed),
        after.replace(&seed, &dirty),
        after.replace(&journal, &seed),
        after.repeat(2),
        String::new(),
    ] {
        assert!(verify_spill(&before, &bad).is_err());
    }
    assert!(verify_spill(&before.replace(&seed, "bad"), &after).is_err());
    Ok(())
}

fn verify_spill(before: &str, after: &str) -> Result<()> {
    fn digest_line<'a>(text: &'a str, label: &str) -> Result<&'a str> {
        let mut lines = text.lines().filter_map(|s| s.strip_prefix(label));
        let digest = lines.next().ok_or("missing SQLite digest")?;
        if lines.next().is_some()
            || digest.len() != 64
            || !digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid or repeated SQLite digest".into());
        }
        Ok(digest)
    }
    let seed = digest_line(before, "SEED_DATABASE ")?;
    let spill = digest_line(before, "SPILL_DATABASE ")?;
    if seed == spill
        || digest_line(after, "HOT_DATABASE ")? != spill
        || digest_line(after, "ROLLED_BACK ")? != seed
        || digest_line(before, "JOURNAL_RECORDS ")? != digest_line(after, "JOURNAL_RECORDS ")?
    {
        return Err("spill or rollback differs from server bytes".into());
    }
    Ok(())
}

fn spill(
    pair: &mut [Service; 2],
    server: &mut Service,
    log: &mut File,
    mut after_seed: impl FnMut() -> Result<()>,
) -> Result<()> {
    for (steps, raw) in [
        (
            &[
                ("A", "init"),
                ("A", "hold"),
                ("A", "commit"),
                ("B", "visible"),
            ][..],
            "SEED",
        ),
        (&[("A", "spill"), ("B", "exclusive")][..], "SPILL"),
    ] {
        stage(pair, server, log, steps, raw)?;
        if raw == "SEED" {
            after_seed()?;
        }
    }
    Ok(())
}

fn stage(
    pair: &mut [Service; 2],
    server: &mut Service,
    log: &mut File,
    steps: &[(&str, &str)],
    raw: &str,
) -> Result<()> {
    let client = mounted::perform(pair, log, steps);
    if client.is_err() && raw != "RESTORED" {
        return client;
    }
    let offset = fs::metadata(&server.log)?.len();
    server.signal("-USR2")?;
    let observation = server.wait_for(&format!("OBSERVED {raw}"), offset);
    writeln!(log, "raw {raw} {observation:?}")?;
    client?;
    observation
}

fn takeover(pair: &mut [Service; 2], server: &mut Service, log: &mut File) -> Result<()> {
    for (steps, raw) in [
        (&[("A", "kill-writer")][..], "KILLED"),
        (&[("B", "recover")][..], "RESTORED"),
        (&[("B", "takeover")][..], "TAKEOVER"),
    ] {
        stage(pair, server, log, steps, raw)?;
    }
    mounted::perform(pair, log, &[("A", "scan"), ("B", "scan")])?;
    let [a, b] = pair;
    let a = fs::read_to_string(&a.log)?;
    let b = fs::read_to_string(&b.log)?;
    for (text, expected) in [(&a, "ACK A 0 1"), (&b, "ACK B 1 2")] {
        if text
            .lines()
            .filter(|line| line.starts_with("ACK "))
            .ne([expected])
        {
            return Err("missing or unexpected transaction receipt".into());
        }
    }
    compare_scans([&a, &b], TAKEOVER)
}

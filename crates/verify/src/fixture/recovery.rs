//! Cut the backing daemon after an NFS success and independently read the
//! recovered ext4 image. Never ask the mounted guest to sync after the ACK.
use super::*;
use wire::Cut;

pub(super) fn instruct(store: &mut Service, command: &[u8]) -> Result<()> {
    store
        .child
        .stdin
        .as_mut()
        .ok_or("missing storage control pipe")?
        .write_all(command)?;
    Ok(())
}

fn check_entries(entries: &str, cut: Cut, log: &mut impl Write) -> Result<()> {
    let mut names = Vec::new();
    for line in entries.lines().filter(|s| !s.is_empty()) {
        let fields: Vec<_> = line.split('/').collect();
        match fields.as_slice() {
            ["", _, _, _, _, "." | "..", "", ""] => {}
            ["", _, "100600", "1000", "1000", "newcase", "0", ""] => names.push("newcase"),
            ["", _, "100644", "1000", "1000", "data", "1048576", ""] => names.push("data"),
            ["", _, "100644", "1000", "1000", "item", "31", ""] => names.push("item"),
            ["", _, "100644", "1000", "1000", "moved", "31", ""] => names.push("moved"),
            ["", _, "040755", "1000", "1000", "shared", "", ""] => names.push("shared"),
            _ => return Err(format!("unexpected ext4 entry {line:?}").into()),
        }
    }
    names.sort_unstable();
    let expected = match cut {
        Cut::AfterMount => vec!["data", "item", "shared"],
        Cut::Remove => vec!["data"],
        Cut::Rename => vec!["data", "moved"],
        Cut::Create => vec!["data", "item", "newcase"],
        Cut::FileSync | Cut::Commit | Cut::AfterLoad => vec!["data", "item"],
    };
    writeln!(log, "expected={expected:?} actual={names:?}")?;
    if names != expected {
        return Err(format!("expected {expected:?}, recovered {names:?}").into());
    }
    Ok(())
}

fn observe_disk(store: &Path, model: &Path, cut: Cut, log: &mut File) -> Result<()> {
    if cut == Cut::AfterMount {
        let journal = fs::read_to_string(store.join("journal.log"))?;
        let observed = journal.lines().filter(|line| line.starts_with("SHARED "));
        if observed.ne(["SHARED alias=moved nlink=2 symbolic=moved sha256=987503a3c1f016885dfd9700e425c243f1889ad4d0e5f4f4f681b4b646238088"]) {
            return Err("missing or inconsistent post-mount witness".into());
        }
    }
    let entries = check_entries(&fs::read_to_string(store.join("entries"))?, cut, log);
    for name in ["data", "item"] {
        if name == "item" && cut == Cut::Remove {
            continue;
        }
        let expected = model.join("v000/d000").join(name);
        let name = if name == "item" && cut == Cut::Rename {
            "moved"
        } else {
            name
        };
        let actual = store.join(name);
        writeln!(
            log,
            "{name} expected={} actual={}",
            digest(&expected)?,
            digest(&actual)?
        )?;
        if fs::read(expected)? != fs::read(actual)? {
            return Err(format!("recovered {name} differs").into());
        }
    }
    entries
}

#[test]
fn recovered_directory_must_match_the_acknowledged_operation() -> Result<()> {
    let seed = "/14/100644/1000/1000/item/31/\n/15/100644/1000/1000/data/1048576/\n";
    let shared = format!("{seed}/16/040755/1000/1000/shared//\n");
    check_entries(&shared, Cut::AfterMount, &mut std::io::sink())?;
    assert!(check_entries(&shared, Cut::AfterLoad, &mut std::io::sink()).is_err());
    assert!(check_entries(seed, Cut::AfterMount, &mut std::io::sink()).is_err());
    assert!(
        check_entries(
            &shared.replace("040755", "100755"),
            Cut::AfterMount,
            &mut std::io::sink()
        )
        .is_err()
    );
    let renamed = seed.replace("/item/", "/moved/");
    let removed = "/15/100644/1000/1000/data/1048576/\n";
    check_entries(&renamed, Cut::Rename, &mut std::io::sink())?;
    check_entries(removed, Cut::Remove, &mut std::io::sink())?;
    let both = format!("{seed}/16/100644/1000/1000/moved/31/\n");
    for invalid in [seed, both.as_str()] {
        for cut in [Cut::Rename, Cut::Remove] {
            assert!(check_entries(invalid, cut, &mut std::io::sink()).is_err());
        }
    }
    assert!(check_entries(&renamed, Cut::Remove, &mut std::io::sink()).is_err());
    let created = format!("{seed}/16/100600/1000/1000/newcase/0/\n");
    let mut sink = std::io::sink();
    check_entries(seed, Cut::FileSync, &mut sink)?;
    check_entries(&created, Cut::Create, &mut sink)?;
    assert!(check_entries(seed, Cut::Create, &mut sink).is_err());
    assert!(check_entries(&created, Cut::Commit, &mut sink).is_err());
    assert!(check_entries(&created.replace("100600", "100644"), Cut::Create, &mut sink).is_err());
    Ok(())
}

pub(super) fn start(
    dir: &Path,
    glide: &Path,
    profile: &str,
    sqlite: bool,
) -> Result<(Service, PathBuf)> {
    let mut command = Command::new("bash");
    command
        .arg(
            workspace()
                .join("verify/linux/persistent.sh")
                .canonicalize()?,
        )
        .args(["minio", profile])
        .env("GLIDEFS", glide);
    command.env("GLIDENFS_SQLITE_REPLAY", if sqlite { "1" } else { "0" });
    let storage = Service::start(dir, command, (Ipv4Addr::LOCALHOST, 0).into(), "READY")?;
    let stdout = fs::read_to_string(&storage.log)?;
    let store = Path::new(
        stdout
            .lines()
            .next()
            .and_then(|s| s.strip_prefix("Evidence "))
            .and_then(|s| s.strip_suffix(&format!(" (minio {profile})")))
            .ok_or("missing storage location")?,
    );
    if store.parent() != Some(workspace().join("target").canonicalize()?.as_path())
        || !stdout.contains(&digest(glide)?)
    {
        return Err("unverified storage fixture".into());
    }

    Ok((storage, store.to_owned()))
}

pub(super) fn wait_recovery(storage: &mut Service, store: &Path) -> Result<bool> {
    let deadline = Instant::now() + Duration::from_secs(120);
    let operations = loop {
        if let Some(status) = storage.child.try_wait()? {
            if status.code() == Some(43) {
                return Err("storage=FAIL (invalid primary ext4 magic)".into());
            }
            if !status.success() && status.code() != Some(42) {
                return Err(format!("recovery exited {status}, see {}", store.display()).into());
            }
            break status.success();
        }
        if Instant::now() > deadline {
            return Err("recovery timeout".into());
        }
        sleep(Duration::from_millis(50));
    };

    Ok(operations)
}

fn trial(
    dir: &Path,
    bin: Option<&Path>,
    glide: &Path,
    cut: Cut,
    nonce: u64,
    profile: &str,
) -> Result<()> {
    fs::create_dir(dir)?;
    let mut log = File::create_new(dir.join("manifest"))?;
    let model = dir.join("model");
    seed(&model)?;
    let (mut storage, store) = start(dir, glide, profile, false)?;
    writeln!(log, "store={} owner={nonce}", store.display())?;
    let socket = store.join("first/state/nbd");
    let mut guest = paired::launch(dir, "vm", bin, None, Some(&socket))?;
    witness(&mut guest, None, &model, &mut log, None)?;
    let mut clients = if cut == Cut::AfterMount {
        Some(mounted::clients(dir, &guest, &mut log, "revalidate")?)
    } else {
        None
    };
    let count = match cut {
        Cut::AfterLoad => 16,
        Cut::AfterMount => 0,
        _ => 1,
    };
    let check_live = |clients: &mut [Service; 2], guest: &mut Service| -> Result<()> {
        for process in clients.iter_mut().chain(std::iter::once(guest)) {
            if process.child.try_wait()?.is_some() {
                return Err("guest exited during mounted cut".into());
            }
        }
        Ok(())
    };
    let mut streams = (0..count)
        .map(|_| paired::link(&guest))
        .collect::<Result<Vec<_>>>()?;
    instruct(&mut storage, b"arm\n")?;
    storage.wait_for("ARMED", 0)?;
    let (data, details) = if let Some(pair) = &mut clients {
        mounted::through_rename(pair, &mut log)?;
        check_live(pair, &mut guest)?;
        (vec![0; 1 << 20], None)
    } else if cut == Cut::AfterLoad {
        let mut metrics = File::create_new(dir.join("measurements"))?;
        let image = wire::shared_image(std::mem::take(&mut streams), nonce, &mut metrics)?;
        if guest.child.try_wait()?.is_some() {
            return Err("guest exited before the storage cut".into());
        }
        (image, None)
    } else {
        let mut capture = File::create_new(dir.join("rpc.wire"))?;
        let stream = streams.first_mut().ok_or("missing RPC stream")?;
        let reply = wire::acknowledge(stream, &mut capture, nonce, cut)?;
        (reply.data, Some((reply.events, reply.differences)))
    };
    instruct(&mut storage, b"crash\n")?;
    storage.wait_for("DEAD", 0)?;
    if let Some(pair) = &mut clients {
        check_live(pair, &mut guest)?;
        writeln!(
            log,
            "Both mounted clients and server live through storage death"
        )?;
    }
    drop(clients);
    drop(guest);
    drop(streams);
    instruct(&mut storage, b"recover\n")?;
    if let Some((events, fields)) = details {
        fs::write(dir.join("events"), events.join("\n"))?;
        fs::write(dir.join("fields"), fields.join("\n"))?;
    }
    fs::write(model.join("v000/d000/data"), data)?;
    if cut == Cut::Create {
        File::create_new(model.join("v000/d000/newcase"))?;
    }
    let operations = wait_recovery(&mut storage, &store)?;
    let witness = observe_disk(&store, &model, cut, &mut log);
    let op_status = if operations {
        "PASS"
    } else {
        "FAIL (inspect stderr and daemon logs)"
    };
    match witness {
        Err(e) => Err(format!("storage=FAIL ({e}) operations={op_status}").into()),
        Ok(()) if !operations => Err(format!("storage=PASS operations={op_status}").into()),
        Ok(()) => Ok(()),
    }
}

pub(crate) fn recovery(
    bin: &str,
    glide: &str,
    mode: Option<&str>,
) -> std::result::Result<(), String> {
    let run = || -> Result<()> {
        let direct = &[
            Cut::Create,
            Cut::FileSync,
            Cut::Commit,
            Cut::Rename,
            Cut::Remove,
        ][..];
        let (profile, cuts) = match mode {
            None => ("nfs", direct),
            Some("pre-drained") => ("nfs-drained", direct),
            Some("after-mount") => ("nfs", &[Cut::AfterMount][..]),
            Some("after-load") => ("nfs", &[Cut::AfterLoad][..]),
            _ => return Err("unknown recovery mode".into()),
        };
        let bin = fs::canonicalize(bin)?;
        let glide = fs::canonicalize(glide)?;
        let base = Path::new("target/verification");
        fs::create_dir_all(base)?;
        let dir = base.canonicalize()?.join(format!("{:016x}", random()?));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        println!("Private artifacts: {}", dir.display());
        let mut verdict = File::create_new(dir.join("verdict"))?;
        writeln!(
            verdict,
            "candidate={} glidefs={} profile={profile}",
            digest(&bin)?,
            digest(&glide)?
        )?;
        let backend = match std::env::var_os("MINIO_TEST_ADAPTER").filter(|p| !p.is_empty()) {
            Some(path) => format!(
                "emulated-conditional-delete adapter={}",
                digest(Path::new(&path))?
            ),
            None => String::from("native"),
        };
        let holder_api = std::env::var("GLIDEFS_HOLDER_API").as_deref() == Ok("1");
        let setup = format!("minio={backend} holder_api={holder_api}");
        writeln!(verdict, "{setup}")?;
        println!("{setup}");
        let mut failed = false;
        for &cut in cuts {
            let nonce = random()?;
            for (label, exe) in [("linux", None), ("candidate", Some(bin.as_path()))] {
                let name = format!("{label}-{cut:?}");
                println!("Starting {name}");
                let result = match trial(&dir.join(&name), exe, &glide, cut, nonce, profile) {
                    Ok(()) => "PASS storage=PASS operations=PASS".to_owned(),
                    Err(e) => {
                        failed = true;
                        format!("FAIL {e}")
                    }
                };
                writeln!(verdict, "{name} {result}")?;
                println!("{name} {result}");
            }
        }
        if failed {
            return Err("recovery checks failed".into());
        }
        Ok(())
    };
    run().map_err(|e| e.to_string())
}

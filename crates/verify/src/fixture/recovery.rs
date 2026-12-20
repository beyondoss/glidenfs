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

fn snapshot_sync(guest: &mut Service, timeout: Duration) -> Result<()> {
    let offset = fs::metadata(&guest.log)?.len();
    guest.signal("-USR2")?;
    guest.wait_with_timeout("OBSERVED SYNC", offset, timeout)
}

fn sync_step(
    step: wire::SyncStep<'_>,
    timing: &mut Option<wire::RetryStats>,
    storage: &mut Service,
    guest: &mut Service,
    dir: &Path,
) -> Result<()> {
    let mut snapshot = || -> Result<()> {
        let offset = fs::metadata(&guest.log)?.len();
        guest.signal("-URG")?;
        guest.wait_for("OBSERVED HELD", offset)?;
        Ok(())
    };
    match step {
        wire::SyncStep::Linked => {
            // Exclude any LINK sync before the extension.
            guest.observe("OBSERVED LINKED")?;
        }
        wire::SyncStep::Polled(stats) => *timing = Some(stats),
        wire::SyncStep::Hold => {
            instruct(storage, b"hold\n")?;
            storage.wait_for("HELD", 0)?;
        }
        wire::SyncStep::Sent(call) => {
            File::create_new(dir.join("original.rpc"))?.write_all(call)?;
            snapshot()?;
        }
        wire::SyncStep::Reconnected(old, new) => {
            writeln!(
                File::create_new(dir.join("ports"))?,
                "{old} {new} held_peek=would_block"
            )?;
        }
        wire::SyncStep::Delayed => {
            snapshot()?;
            instruct(storage, b"resume\n")?;
            storage.wait_for("RESUMED", 0)?;
        }
    }
    Ok(())
}

fn check_entries(entries: &str, cut: Cut, log: &mut impl Write) -> Result<()> {
    let data_size = if cut.extension() {
        "1052709"
    } else {
        "1048576"
    };
    let mut names = Vec::new();
    let (mut data, mut alias) = (None, None);
    for line in entries.lines().filter(|s| !s.is_empty()) {
        let fields: Vec<_> = line.split('/').collect();
        match fields.as_slice() {
            ["", _, _, _, _, "." | "..", "", ""] => {}
            ["", _, "100600", "1000", "1000", "newcase", "0", ""] => names.push("newcase"),
            ["", _, "010666", "1000", "1000", "special", "0", ""] if cut == Cut::Fifo => {
                names.push("special")
            }
            ["", _, "140666", "1000", "1000", "special", "0", ""] if cut == Cut::Socket => {
                names.push("special")
            }
            ["", id, "100644", "1000", "1000", "alias", size, ""]
                if cut == Cut::LinkedCommit && *size == data_size =>
            {
                alias = Some(*id);
                names.push("alias")
            }
            ["", id, "100644", "1000", "1000", "data", size, ""] if *size == data_size => {
                data = Some(*id);
                names.push("data")
            }
            ["", _, "100644", "1000", "1000", "item", "31", ""] => names.push("item"),
            ["", _, "100644", "1000", "1000", "moved", "31", ""] => names.push("moved"),
            ["", _, "040755", "1000", "1000", "shared", "", ""] => names.push("shared"),
            _ => return Err(format!("unexpected ext4 entry {line:?}").into()),
        }
    }
    names.sort_unstable();
    let expected = match cut {
        Cut::LinkedCommit => {
            if data != alias
                || data
                    .and_then(|id| id.parse::<std::num::NonZeroU64>().ok())
                    .is_none()
            {
                return Err("recovered LINK identity mismatch".into());
            }
            vec!["alias", "data", "item"]
        }
        Cut::AfterMount => vec!["data", "item", "shared"],
        Cut::Remove => vec!["data"],
        Cut::Rename => vec!["data", "moved"],
        Cut::Create => vec!["data", "item", "newcase"],
        Cut::Fifo | Cut::Socket => vec!["data", "item", "special"],
        Cut::FileSync
        | Cut::Commit
        | Cut::RangeCommit
        | Cut::EofCommit
        | Cut::BlockedCommit
        | Cut::InteriorCommit
        | Cut::PrefixCommit
        | Cut::SuffixCommit
        | Cut::SharedCommit
        | Cut::SelectedCommit
        | Cut::AfterLoad
        | Cut::GroupCommit
        | Cut::FirstCommit => {
            vec!["data", "item"]
        }
    };
    writeln!(log, "expected={expected:?} actual={names:?}")?;
    if names != expected {
        return Err(format!("expected {expected:?}, recovered {names:?}").into());
    }
    Ok(())
}

struct PartialCommit {
    dirty: std::ops::Range<usize>,
    committed: std::ops::Range<usize>,
}

fn range_profile(profile: &str) -> Option<&'static [Cut]> {
    Some(match profile {
        "range-commit" => &[
            Cut::RangeCommit,
            Cut::EofCommit,
            Cut::BlockedCommit,
            Cut::InteriorCommit,
            Cut::PrefixCommit,
            Cut::SuffixCommit,
            Cut::SharedCommit,
            Cut::SelectedCommit,
            Cut::LinkedCommit,
        ],
        "extension-commit" => &[Cut::RangeCommit],
        "eof-commit" => &[Cut::EofCommit],
        "blocked-commit" => &[Cut::BlockedCommit],
        "interior-commit" => &[Cut::InteriorCommit],
        "prefix-commit" => &[Cut::PrefixCommit],
        "suffix-commit" => &[Cut::SuffixCommit],
        "shared-commit" => &[Cut::SharedCommit],
        "selected-commit" => &[Cut::SelectedCommit],
        "linked-commit" => &[Cut::LinkedCommit],
        _ => return None,
    })
}

#[test]
fn focused_pairs_cover_the_complete_range_profile() -> Result<()> {
    let names = [
        "extension",
        "eof",
        "blocked",
        "interior",
        "prefix",
        "suffix",
        "shared",
        "selected",
        "linked",
    ];
    let all = range_profile("range-commit").ok_or("missing combined range profile")?;
    assert_eq!(all.len(), names.len());
    for (name, &cut) in names.into_iter().zip(all) {
        assert!(range_cut(cut));
        assert_eq!(
            range_profile(&format!("{name}-commit")),
            Some([cut].as_slice())
        );
    }
    assert_eq!(
        range_profile("suffix-commit"),
        Some([Cut::SuffixCommit].as_slice())
    );
    assert_eq!(range_profile("unknown"), None);
    Ok(())
}

fn range_cut(cut: Cut) -> bool {
    cut.extension() || partial_commit(cut).is_some() || cut.observer_writers().is_some()
}

fn partial_commit(cut: Cut) -> Option<PartialCommit> {
    match cut {
        Cut::InteriorCommit => Some(PartialCommit {
            dirty: 524_288..532_480,
            committed: 524_325..528_421,
        }),
        Cut::PrefixCommit => Some(PartialCommit {
            dirty: 0..8192,
            committed: 0..4133,
        }),
        Cut::SuffixCommit => Some(PartialCommit {
            dirty: 1_040_384..1_048_576,
            committed: 1_040_421..1_048_576,
        }),
        _ => None,
    }
}

// The two WRITEs overwrite a zero seed. Outside the requested interval,
// any subset of the written bytes may have reached stable storage.
impl PartialCommit {
    fn matches(&self, written: &[u8], recovered: &[u8]) -> bool {
        written.len() == 1 << 20
            && recovered.len() == written.len()
            && written
                .iter()
                .zip(recovered)
                .enumerate()
                .all(|(pos, (&new, &actual))| {
                    if !self.dirty.contains(&pos) {
                        actual == 0
                    } else {
                        actual == new || (actual == 0 && !self.committed.contains(&pos))
                    }
                })
    }
}

#[test]
fn recovered_interior_commit_requires_only_the_requested_bytes() -> Result<()> {
    let interior = partial_commit(Cut::InteriorCommit).ok_or("missing interior cut")?;
    let mut written = vec![0; 1 << 20];
    written
        .get_mut(524_288..528_384)
        .ok_or("first WRITE")?
        .fill(0x41);
    written
        .get_mut(528_384..532_480)
        .ok_or("second WRITE")?
        .fill(0x42);
    assert!(interior.matches(&written, &written));

    // A range-only flush and a mixture of old and new bytes outside it are legal.
    let mut actual = written.clone();
    actual.get_mut(524_288..524_325).ok_or("prefix")?.fill(0);
    actual.get_mut(528_421..532_480).ok_or("suffix")?.fill(0);
    assert!(interior.matches(&written, &actual));
    *actual.get_mut(524_324).ok_or("prefix end")? = 0x41;
    *actual.get_mut(528_421).ok_or("suffix start")? = 0x42;
    assert!(interior.matches(&written, &actual));

    for pos in [524_325, 528_383, 528_384, 528_420] {
        let mut missing = actual.clone();
        *missing.get_mut(pos).ok_or("committed byte")? = 0;
        assert!(!interior.matches(&written, &missing), "lost byte {pos}");
    }
    for pos in [0, 524_287, 524_324, 528_421, 532_480, 1_048_575] {
        let mut corrupt = actual.clone();
        *corrupt.get_mut(pos).ok_or("outside byte")? = 0xff;
        assert!(!interior.matches(&written, &corrupt), "bad byte {pos}");
    }
    actual.push(0);
    assert!(!interior.matches(&written, &actual));
    actual.truncate((1 << 20) - 1);
    assert!(!interior.matches(&written, &actual));
    Ok(())
}

#[test]
fn recovered_prefix_commit_requires_the_first_4133_bytes() -> Result<()> {
    let prefix = partial_commit(Cut::PrefixCommit).ok_or("missing prefix cut")?;
    let mut written = vec![0; 1 << 20];
    written.get_mut(..4096).ok_or("first WRITE")?.fill(0x41);
    written
        .get_mut(4096..8192)
        .ok_or("second WRITE")?
        .fill(0x42);
    assert_eq!(prefix.committed, 0..4133);
    assert!(prefix.matches(&written, &written));

    let mut actual = written.clone();
    actual.get_mut(4133..8192).ok_or("suffix")?.fill(0);
    assert!(prefix.matches(&written, &actual));
    *actual.get_mut(4133).ok_or("first outside byte")? = 0x42;
    assert!(prefix.matches(&written, &actual));
    for pos in [0, 4095, 4096, 4132] {
        let mut missing = actual.clone();
        *missing.get_mut(pos).ok_or("committed byte")? = 0;
        assert!(!prefix.matches(&written, &missing), "lost byte {pos}");
    }
    for pos in [4133, 8191, 8192, 1_048_575] {
        let mut corrupt = actual.clone();
        *corrupt.get_mut(pos).ok_or("outside byte")? = 0xff;
        assert!(!prefix.matches(&written, &corrupt), "bad byte {pos}");
    }
    actual.truncate((1 << 20) - 1);
    assert!(!prefix.matches(&written, &actual));
    Ok(())
}

#[test]
fn recovered_suffix_commit_requires_the_last_8155_bytes() -> Result<()> {
    let suffix = partial_commit(Cut::SuffixCommit).ok_or("missing suffix cut")?;
    assert_eq!(suffix.committed, 1_040_421..1_048_576);
    let mut written = vec![0; 1 << 20];
    written
        .get_mut(1_040_384..1_044_480)
        .ok_or("first WRITE")?
        .fill(0x41);
    written
        .get_mut(1_044_480..)
        .ok_or("second WRITE")?
        .fill(0x42);
    assert!(suffix.matches(&written, &written));

    let mut actual = written.clone();
    actual
        .get_mut(1_040_384..1_040_421)
        .ok_or("fringe")?
        .fill(0);
    assert!(suffix.matches(&written, &actual));
    *actual.get_mut(1_040_420).ok_or("last outside byte")? = 0x41;
    assert!(suffix.matches(&written, &actual));
    for pos in [1_040_421, 1_044_479, 1_044_480, 1_048_575] {
        let mut missing = actual.clone();
        *missing.get_mut(pos).ok_or("committed byte")? = 0;
        assert!(!suffix.matches(&written, &missing), "lost byte {pos}");
    }
    for pos in [0, 1_040_383, 1_040_384, 1_040_420] {
        let mut corrupt = actual.clone();
        *corrupt.get_mut(pos).ok_or("outside byte")? = 0xff;
        assert!(!suffix.matches(&written, &corrupt), "bad byte {pos}");
    }
    actual.push(0);
    assert!(!suffix.matches(&written, &actual));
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
        if name == "data"
            && let Some(partial) = partial_commit(cut)
        {
            let written = fs::read(expected)?;
            let committed = model.join("committed");
            File::create_new(&committed)?.write_all(
                written
                    .get(partial.committed.clone())
                    .ok_or("missing COMMIT range")?,
            )?;
            writeln!(
                log,
                "data committed={} actual={}",
                digest(&committed)?,
                digest(&actual)?
            )?;
            if !partial.matches(&written, &fs::read(actual)?) {
                return Err(format!("invalid recovered {cut:?} data").into());
            }
            continue;
        }
        if name == "item" && cut == Cut::SelectedCommit {
            // Only data was committed. Any subset of the other UNSTABLE
            // WRITE may also have reached storage before the cut.
            writeln!(
                log,
                "item seed={} actual={}",
                digest(&expected)?,
                digest(&actual)?
            )?;
            let bytes = fs::read(actual)?;
            if bytes.len() != MARKER.len() || !bytes.iter().all(|&b| matches!(b, b'x' | b'Y')) {
                return Err("invalid recovered SelectedCommit item".into());
            }
            continue;
        }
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
fn selected_commit_requires_all_data_but_allows_partial_item_writeback() -> Result<()> {
    use std::os::unix::fs::FileExt;

    let store = std::env::temp_dir().join(format!("glidenfs-test-{:016x}", random()?));
    fs::DirBuilder::new().mode(0o700).create(&store)?;
    let model = store.join("model");
    seed(&model)?;
    fs::write(
        store.join("entries"),
        "/14/100644/1000/1000/item/31/\n/15/100644/1000/1000/data/1048576/\n",
    )?;
    let data = store.join("data");
    let item = store.join("item");
    let expected = model.join("v000/d000/data");
    File::options()
        .write(true)
        .open(&expected)?
        .write_all(&[1; 4096])?;
    fs::copy(expected, &data)?;
    let mut log = File::create_new(store.join("manifest"))?;
    let mut observe = |cut| observe_disk(&store, &model, cut, &mut log);
    for bytes in [MARKER, &[b'Y'; 31], b"xYxYxYxYxYxYxYxYxYxYxYxYxYxYxYx"] {
        fs::write(&item, bytes)?;
        observe(Cut::SelectedCommit)?;
    }
    assert!(observe(Cut::SharedCommit).is_err());
    for bytes in [&[b'Y'; 30][..], &[b'x'; 32], &[b'y'; 31]] {
        fs::write(&item, bytes)?;
        assert!(observe(Cut::SelectedCommit).is_err());
    }
    fs::write(&item, MARKER)?;
    let file = File::options().write(true).open(&data)?;
    for pos in [0, 4095, 4096, (1 << 20) - 1] {
        let original = u8::from(pos < 4096);
        file.write_all_at(&[original ^ 1], pos)?;
        assert!(observe(Cut::SelectedCommit).is_err());
        file.write_all_at(&[original], pos)?;
    }
    file.set_len((1 << 20) - 1)?;
    assert!(observe(Cut::SelectedCommit).is_err());
    fs::remove_dir_all(&store)?;
    Ok(())
}

#[test]
fn recovered_directory_must_match_the_acknowledged_operation() -> Result<()> {
    let seed = "/14/100644/1000/1000/item/31/\n/15/100644/1000/1000/data/1048576/\n";
    let extended = seed.replace("1048576", "1052709");
    for cut in [Cut::RangeCommit, Cut::EofCommit, Cut::BlockedCommit] {
        check_entries(&extended, cut, &mut std::io::sink())?;
        for wrong in [
            seed.to_owned(),
            extended.replace("1052709", "1052708"),
            extended.replace("100644", "100600"),
            extended.replace("1000", "1001"),
        ] {
            assert!(check_entries(&wrong, cut, &mut std::io::sink()).is_err());
        }
    }
    let linked = format!("{extended}/15/100644/1000/1000/alias/1052709/\n");
    check_entries(&linked, Cut::LinkedCommit, &mut std::io::sink())?;
    for wrong in [
        &extended,
        &linked.replace("/15/100644/1000/1000/alias", "/16/100644/1000/1000/alias"),
    ] {
        assert!(check_entries(wrong, Cut::LinkedCommit, &mut std::io::sink()).is_err());
    }
    check_entries(seed, Cut::InteriorCommit, &mut std::io::sink())?;
    assert!(check_entries(&extended, Cut::InteriorCommit, &mut std::io::sink()).is_err());
    check_entries(seed, Cut::PrefixCommit, &mut std::io::sink())?;
    assert!(check_entries(&extended, Cut::PrefixCommit, &mut std::io::sink()).is_err());
    check_entries(seed, Cut::SuffixCommit, &mut std::io::sink())?;
    assert!(check_entries(&extended, Cut::SuffixCommit, &mut std::io::sink()).is_err());
    check_entries(seed, Cut::SelectedCommit, &mut std::io::sink())?;
    for wrong in [&extended, &seed.replace("item/31", "item/30")] {
        assert!(check_entries(wrong, Cut::SelectedCommit, &mut std::io::sink()).is_err());
    }
    check_entries(seed, Cut::SharedCommit, &mut std::io::sink())?;
    assert!(check_entries(&extended, Cut::SharedCommit, &mut std::io::sink()).is_err());
    assert!(check_entries(&extended, Cut::Commit, &mut std::io::sink()).is_err());
    let shared = format!("{seed}/16/040755/1000/1000/shared//\n");
    for (cut, mode) in [(Cut::Fifo, "010666"), (Cut::Socket, "140666")] {
        let special = format!("{seed}/16/{mode}/1000/1000/special/0/\n");
        check_entries(&special, cut, &mut std::io::sink())?;
        for wrong in ["010600", "140600", "100666", "120666"] {
            assert!(
                check_entries(&special.replace(mode, wrong), cut, &mut std::io::sink()).is_err()
            );
        }
        assert!(check_entries(seed, cut, &mut std::io::sink()).is_err());
    }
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
    let mut storage = Service::spawn(dir, command, (Ipv4Addr::LOCALHOST, 0).into())?;
    // Provisioning includes the cache VM's own 120-second boot budget,
    // then the image transfer, comparison and seed drain. No NFS traffic yet.
    storage.wait_with_timeout("READY", 0, Duration::from_secs(180))?;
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

// Charge the entire server VM, including the virtual network and block
// device. Do not compare process RSS with kernel nfsd thread accounting.
fn server_vm(guest: &Service) -> Result<PathBuf> {
    let pid = guest.child.id();
    let children = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))?;
    let qemu = fs::canonicalize("/usr/bin/qemu-system-x86_64")?;
    let mut vms = children
        .split_whitespace()
        .map(|id| PathBuf::from(format!("/proc/{id}")))
        .filter(|path| fs::read_link(path.join("exe")).is_ok_and(|exe| exe == qemu));
    let vm = vms.next().ok_or("missing QEMU child")?;
    if vms.next().is_some() {
        return Err("ambiguous QEMU child".into());
    }
    Ok(vm)
}

fn save_writers(dir: &Path, writers: &[Vec<u8>]) -> Result<()> {
    for (i, capture) in writers.iter().enumerate() {
        File::create_new(dir.join(format!("writer-{i}.wire")))?.write_all(capture)?;
    }
    Ok(())
}

// The final bytes in each complete observer stream are the COMMIT
// compound reply. Timestamp the capture before parsing that reply.
#[derive(Default)]
struct TimedCapture {
    bytes: Vec<u8>,
    last: Option<Instant>,
}

impl Write for TimedCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        self.last = Some(Instant::now());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn trial(
    dir: &Path,
    bin: Option<&Path>,
    glide: &Path,
    cut: Cut,
    nonce: u64,
    profile: &str,
    signed: Option<(usize, wire::Traffic)>,
) -> Result<()> {
    fs::create_dir(dir)?;
    let mut log = File::create_new(dir.join("manifest"))?;
    let model = dir.join("model");
    seed(&model)?;
    let (mut storage, store) = start(dir, glide, profile, false)?;
    writeln!(log, "store={} owner={nonce}", store.display())?;
    let socket = store.join("first/state/nbd");
    let auth = signed.map_or(wire::Auth::Sys, |(_, traffic)| traffic.auth);
    let mut guest = paired::launch_as(dir, "vm", bin, None, Some(&socket), auth)?;
    witness(&mut guest, None, &model, &mut log, None)?;
    #[cfg(feature = "krb5i")]
    if signed.is_some() {
        let proof = wire::integrity::unsigned_denied(&mut paired::link(&guest)?, !nonce)?;
        writeln!(log, "auth=krb5i unsigned_denied={proof}")?;
    }
    let mut clients = if cut == Cut::AfterMount {
        Some(mounted::clients(dir, &guest, &mut log, "revalidate")?)
    } else {
        None
    };
    let observer_writers = cut.observer_writers();
    let count = match cut {
        Cut::AfterLoad => signed.map_or(16, |(sessions, _)| sessions),
        Cut::GroupCommit | Cut::FirstCommit => 16,
        Cut::AfterMount => 0,
        _ => 1 + observer_writers.unwrap_or(0),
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
    let mut writers = Vec::new();
    let mut trigger = None;
    let mut failures = Vec::new();
    let range = range_cut(cut);
    let mut range_capture = TimedCapture::default();
    let (data, details) = if let Some(pair) = &mut clients {
        mounted::through_rename(pair, &mut log)?;
        check_live(pair, &mut guest)?;
        (vec![0; 1 << 20], None)
    } else if matches!(cut, Cut::GroupCommit | Cut::FirstCommit) {
        // Avoid host capture I/O between the acknowledgments and the cut.
        writers.resize_with(streams.len(), Vec::new);
        let first = (cut == Cut::FirstCommit).then_some(|index| {
            instruct(&mut storage, b"crash\n").map_err(|e| e.to_string())?;
            trigger = Some((index, Instant::now()));
            Ok(())
        });
        let group = wire::group_commit(&mut streams, &mut writers, nonce, first)?;
        let mut times = Vec::new();
        for (i, result) in group.replies.into_iter().enumerate() {
            match result {
                Ok(ack) => times.push(ack),
                Err(e) => failures.push(format!("COMMIT writer={i} {e}")),
            }
        }
        if cut == Cut::GroupCommit && !failures.is_empty() {
            return Err(failures.join(", ").into());
        }
        if let Some((index, sent)) = trigger {
            let start = times.iter().min().ok_or("missing COMMIT acknowledgment")?;
            let observed = times.iter().filter(|t| **t <= sent).count();
            writeln!(
                log,
                "trigger_writer={index} first_ack_to_request_ns={} observed_by_request={observed}",
                sent.duration_since(*start).as_nanos()
            )?;
        }
        (group.image, None)
    } else if cut == Cut::AfterLoad {
        let mut metrics = File::create_new(dir.join("measurements"))?;
        let image = if let Some((_, traffic)) = signed {
            let vm = server_vm(&guest)?;
            let client = Path::new("/proc/self");
            let hz = Command::new("getconf").arg("CLK_TCK").output()?;
            if !hz.status.success() {
                return Err("missing clock rate".into());
            }
            writeln!(
                log,
                "ticks_per_second={}",
                std::str::from_utf8(&hz.stdout)?.trim()
            )?;
            let vm_before = load::observe_process(&vm, "vm_ready", &mut log)?;
            let before = load::observe_process(client, "client_ready", &mut log)?;
            let result =
                wire::shared_image(std::mem::take(&mut streams), nonce, traffic, &mut metrics);
            let vm_after = load::observe_process(&vm, "vm_after", &mut log)?;
            let after = load::observe_process(client, "client_after", &mut log)?;
            if server_vm(&guest)? != vm {
                return Err("server VM changed".into());
            }
            writeln!(
                log,
                "vm_cpu_ticks={} client_cpu_ticks={}",
                vm_after
                    .checked_sub(vm_before)
                    .ok_or("VM ticks decreased")?,
                after.checked_sub(before).ok_or("client ticks decreased")?
            )?;
            result?
        } else {
            let traffic = wire::Traffic {
                volumes: 1,
                rate: 64,
                cycles: 8,
                hot: 1,
                auth: wire::Auth::Sys,
            };
            wire::shared_image(std::mem::take(&mut streams), nonce, traffic, &mut metrics)?
        };
        if guest.child.try_wait()?.is_some() {
            return Err("guest exited before the storage cut".into());
        }
        (image, None)
    } else if range {
        let mut timing = None;
        let reply = if let Some(count) = observer_writers {
            writers.resize_with(count, Vec::new);
            wire::observer_commit(&mut streams, &mut range_capture, &mut writers, nonce, cut)
        } else {
            let stream = streams.first_mut().ok_or("missing RPC stream")?;
            wire::acknowledge(stream, &mut range_capture, nonce, cut, |step| {
                sync_step(step, &mut timing, &mut storage, &mut guest, dir)
                    .map_err(|e| e.to_string())
            })
        };
        // Send the cut request before touching the host filesystem.
        let acknowledged = std::time::Instant::now();
        let save_wire = || File::create_new(dir.join("rpc.wire"))?.write_all(&range_capture.bytes);
        let reply = match reply {
            Ok(reply) => reply,
            Err(error) => {
                // The trace can advance after the last reply. A late sync
                // helps diagnose the failure but cannot turn it into success.
                let started = Instant::now();
                let trace = snapshot_sync(&mut guest, Duration::from_secs(2));
                let snapshot_ns = started.elapsed().as_nanos();
                let cache = instruct(&mut storage, b"diagnose\n").and_then(|()| {
                    storage.wait_with_timeout("DIAGNOSED", 0, Duration::from_secs(2))
                });
                if let Some(stats) = timing {
                    let _ = writeln!(
                        log,
                        "retry_failed polls={} delays={} elapsed_ns={} snapshot_ns={snapshot_ns} trace={trace:?} cache={cache:?} error={error}",
                        stats.polls,
                        stats.delays,
                        stats.elapsed.as_nanos()
                    );
                } else {
                    let _ = writeln!(
                        log,
                        "range_failed snapshot_ns={snapshot_ns} trace={trace:?} cache={cache:?} error={error}"
                    );
                }
                let _ = save_wire();
                let _ = save_writers(dir, &writers);
                return Err(error.into());
            }
        };
        let command = instruct(&mut storage, b"crash\n");
        let elapsed = acknowledged.elapsed();
        // DEAD follows wait(2) and verification of the exit status. Include
        // controller polling latency in the upper bound. Save the capture
        // even if the command or wait failed.
        let death = command.and_then(|()| storage.wait_for("DEAD", 0));
        let observed = Instant::now();
        save_wire()?;
        death?;
        let captured = range_capture.last.ok_or("no COMMIT reply captured")?;
        writeln!(
            log,
            "captured_to_validated_ns={} validated_to_cut_request_ns={} captured_to_death_observed_ns={}",
            acknowledged
                .checked_duration_since(captured)
                .ok_or("late reply capture")?
                .as_nanos(),
            elapsed.as_nanos(),
            observed.duration_since(captured).as_nanos(),
        )?;
        if cut == Cut::BlockedCommit {
            let stats = timing.ok_or("missing COMMIT retry timing")?;
            writeln!(
                log,
                "post_resume_polls={} post_resume_delays={} resumed_to_validated_ns={}",
                stats.polls,
                stats.delays,
                stats.elapsed.as_nanos()
            )?;
        }
        (reply.data, Some((reply.events, reply.differences)))
    } else {
        let mut capture = File::create_new(dir.join("rpc.wire"))?;
        let stream = streams.first_mut().ok_or("missing RPC stream")?;
        let reply = wire::acknowledge(stream, &mut capture, nonce, cut, |_| {
            Err("unexpected storage hold".into())
        })?;
        (reply.data, Some((reply.events, reply.differences)))
    };
    if !range && cut != Cut::FirstCommit {
        instruct(&mut storage, b"crash\n")?;
    } else if cut == Cut::FirstCommit && trigger.is_none() {
        return Err("missing first COMMIT cut".into());
    }
    if !range {
        storage.wait_for("DEAD", 0)?;
    }
    if range
        && !fs::read_to_string(&storage.log)?
            .lines()
            .any(|line| line == "Storage QEMU exited 137 after SIGKILL")
    {
        return Err("missing storage VM death".into());
    }
    if (range || matches!(cut, Cut::AfterLoad | Cut::GroupCommit | Cut::FirstCommit))
        && guest.child.try_wait()?.is_some()
    {
        return Err("NFS guest exited before storage death".into());
    }
    if (range || matches!(cut, Cut::AfterLoad | Cut::GroupCommit | Cut::FirstCommit))
        && std::env::var("GLIDENFS_TRACE_COMMIT").as_deref() == Ok("1")
        && let Err(e) = snapshot_sync(&mut guest, Duration::from_secs(40))
    {
        failures.push(format!("trace {e}"));
    }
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
    // Reboot once more after the cache filesystem has recovered, before
    // GlideFS can open its WAL. The other ranges retain a single cut.
    if cut == Cut::PrefixCommit {
        instruct(&mut storage, b"recover-journal\n")?;
    } else {
        instruct(&mut storage, b"recover\n")?;
    }
    for failure in &failures {
        writeln!(log, "FAIL {failure}")?;
    }
    save_writers(dir, &writers)?;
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
        Ok(()) if !failures.is_empty() => Err(format!(
            "storage=PASS operations={op_status} {} additional failures (see manifest)",
            failures.len()
        )
        .into()),
        Ok(()) if !operations => Err(format!("storage=PASS operations={op_status}").into()),
        Ok(()) => Ok(()),
    }
}

pub(super) fn storage_setup() -> Result<String> {
    let backend = match std::env::var_os("MINIO_TEST_ADAPTER").filter(|p| !p.is_empty()) {
        Some(path) => format!(
            "emulated-conditional-delete adapter={}",
            digest(Path::new(&path))?
        ),
        None => String::from("native"),
    };
    let storage_vm = std::env::var("GLIDENFS_STORAGE_VM").as_deref() == Ok("1");
    let stale_pid = match std::env::var_os("GLIDENFS_STALE_WAL_PID").as_deref() {
        None => false,
        Some(flag) if flag == "0" => false,
        Some(flag) if flag == "1" && storage_vm => true,
        _ => {
            return Err(
                "stale WAL PID injection requires GLIDENFS_STORAGE_VM=1 and flag 0 or 1".into(),
            );
        }
    };
    let holder_api = storage_vm || std::env::var("GLIDEFS_HOLDER_API").as_deref() == Ok("1");
    Ok(format!(
        "minio={backend} holder_api={holder_api} storage_vm={storage_vm} stale_wal_pid={stale_pid}"
    ))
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
        #[cfg(not(feature = "krb5i"))]
        let signed: Option<(usize, wire::Traffic)> = None;
        #[cfg(feature = "krb5i")]
        let signed = match mode {
            Some("signed-single" | "signed-shared" | "signed-single-low") => {
                wire::integrity::check_realm()?;
                if std::env::var("GLIDENFS_STORAGE_VM").as_deref() != Ok("1") {
                    return Err("signed loads require GLIDENFS_STORAGE_VM=1".into());
                }
                let (sessions, rate, cycles) = match mode {
                    Some("signed-shared") => (16, 64, 60),
                    Some("signed-single-low") => (1, 8, 120),
                    _ => (1, 64, 960),
                };
                Some((
                    sessions,
                    wire::Traffic {
                        volumes: 1,
                        rate,
                        cycles,
                        hot: 1,
                        auth: wire::Auth::Krb5i,
                    },
                ))
            }
            _ => None,
        };
        let (profile, cuts) = match mode {
            _ if signed.is_some() => ("nfs-drained", &[Cut::AfterLoad][..]),
            None => ("nfs", direct),
            Some("pre-drained") => ("nfs-drained", direct),
            Some("special") => ("nfs", &[Cut::Fifo, Cut::Socket][..]),
            Some("after-mount") => ("nfs", &[Cut::AfterMount][..]),
            Some("after-load") => ("nfs", &[Cut::AfterLoad][..]),
            Some("group-commit") => ("nfs", &[Cut::GroupCommit][..]),
            Some("first-commit") => ("nfs", &[Cut::FirstCommit][..]),
            Some(profile) => {
                let cuts = range_profile(profile).ok_or("unknown recovery mode")?;
                for name in ["GLIDENFS_STORAGE_VM", "GLIDENFS_TRACE_COMMIT"] {
                    if std::env::var(name).as_deref() != Ok("1") {
                        return Err(format!("{profile} requires {name}=1").into());
                    }
                }
                ("nfs", cuts)
            }
        };
        let bin = fs::canonicalize(bin)?;
        let glide = fs::canonicalize(glide)?;
        let base = Path::new("target/verification");
        fs::create_dir_all(base)?;
        let dir = base.canonicalize()?.join(format!("{:016x}", random()?));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        println!("Private artifacts: {}", dir.display());
        let mut verdict = File::create_new(dir.join("verdict"))?;
        let bin = if cuts.iter().copied().any(range_cut) {
            let snapshot = dir.join("glidenfs");
            fs::copy(&bin, &snapshot)?;
            writeln!(verdict, "verifier={}", digest(Path::new("/proc/self/exe"))?)?;
            snapshot
        } else if let Some((sessions, traffic)) = signed {
            // A rebuild during the Linux half must not change the candidate.
            let snapshot = dir.join("glidenfs");
            fs::copy(&bin, &snapshot)?;
            writeln!(
                verdict,
                "verifier={} auth=krb5i sessions={sessions} volumes=1 rate={} cycles_per_session={}",
                digest(Path::new("/proc/self/exe"))?,
                traffic.rate,
                traffic.cycles
            )?;
            snapshot
        } else {
            bin
        };
        writeln!(
            verdict,
            "candidate={} glidefs={} profile={profile}",
            digest(&bin)?,
            digest(&glide)?
        )?;
        let setup = storage_setup()?;
        writeln!(verdict, "{setup}")?;
        println!("{setup}");
        let mut failed = false;
        for &cut in cuts {
            let nonce = random()?;
            for (label, exe) in [("linux", None), ("candidate", Some(bin.as_path()))] {
                let name = format!("{label}-{cut:?}");
                println!("Starting {name}");
                let result = match trial(&dir.join(&name), exe, &glide, cut, nonce, profile, signed)
                {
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

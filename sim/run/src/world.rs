//! One story in a world, which is a process of its own: hand it a plan, read what it says, and judge how it ended.

use sim_story::Story;
use sim_story::check::Violation;
use sim_story::plan::Plan;
use std::hash::{Hash as _, Hasher as _};
use std::io::{Read as _, Write as _};
use std::marker::PhantomData;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub struct World<S> {
    program: PathBuf,
    /// The server, and for stories of programs the client.
    libraries: Vec<PathBuf>,
    of: PhantomData<fn() -> S>,
    /// Where each story's directory is made: on the ext4 the server will take.
    dirs: PathBuf,
}

pub struct Told<E> {
    pub violation: Option<Violation>,
    pub history: Vec<E>,
    pub fingerprint: Option<u64>,
    pub stderr: String,
    /// The files of the served folder as the story left them.
    pub disk: u64,
}

/// Names, kinds, modes, link counts and bytes under `at`: not times and not inode numbers, which two plays never share. The server's own
/// files (`.glidenfs-*`) are left out.
fn hash_files(at: &Path, into: &mut std::hash::DefaultHasher) {
    let Ok(entries) = std::fs::read_dir(at) else { return };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let name = path.file_name().unwrap_or_default();
        if name.as_encoded_bytes().starts_with(b".glidenfs") {
            continue;
        }
        let Ok(meta) = path.symlink_metadata() else { continue };
        (name, meta.mode(), meta.nlink()).hash(into);
        if meta.is_dir() {
            hash_files(&path, into);
            "end".hash(into);
        } else if meta.is_symlink() {
            std::fs::read_link(&path).ok().hash(into);
        } else if meta.is_file() {
            // Never a special file: a FIFO's open waits for a writer.
            std::fs::read(&path).ok().hash(into);
        }
    }
}

fn broke(rule: &str, kind: &str, text: String) -> Violation {
    Violation { rule: rule.into(), kind: kind.into(), text }
}

impl<S: Story> World<S> {
    pub fn beside_this_program(with_client: bool) -> Self {
        let here = std::env::current_exe().expect("this program has a path");
        let dirs = std::env::var_os("SIM_DIR").map_or_else(|| PathBuf::from("/var/tmp"), PathBuf::from);
        // Another version's library, to play a story against the server as it was.
        let library = std::env::var_os("SIM_SERVER").map_or_else(|| here.with_file_name("libsim_server_node.so"), PathBuf::from);
        let client = with_client.then(|| here.with_file_name("libsim_client_node.so"));
        Self { program: here.with_file_name("sim-world"), libraries: std::iter::once(library).chain(client).collect(), of: PhantomData, dirs }
    }

    pub fn play(&self, plan: &Plan<S::What>) -> Told<S::Event> {
        static PLAYS: AtomicU64 = AtomicU64::new(0);
        let dir = self.dirs.join(format!("sim-{}-{}", std::process::id(), PLAYS.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&dir).expect("a directory for the story");
        // Files, not pipes: nothing has to read while the world runs.
        let (out, errors) = (dir.join("out"), dir.join("err"));
        // Its own directory and an environment of its own: whatever differs between two plays can reach the schedule.
        let mut child = Command::new(&self.program)
            .args(&self.libraries)
            .current_dir(&dir)
            .env_clear()
            .env("TMPDIR", ".")
            .env("RUST_BACKTRACE", "0")
            // Programs' own ids, as in service: the fixture's one identity for all is a policy under which no folder is lent.
            .envs((self.libraries.len() > 1).then_some(("GLIDENFS_FIXTURE_AS_CLAIMED", "1")))
            // A volume with few user and group ids, so that stories meet the ends of them.
            .envs((self.libraries.len() > 1).then(|| ("GLIDENFS_FIXTURE_IDS", sim_story::mount::IDS.to_string())))
            .envs(std::env::var_os("SIM_TRACE").map(|t| ("SIM_TRACE", t)))
            .envs(std::env::var_os("SIM_COVER").map(|t| ("SIM_COVER", t)))
            .stdin(Stdio::piped())
            .stdout(std::fs::File::create(&out).expect("a file"))
            .stderr(std::fs::File::create(&errors).expect("a file"))
            .spawn()
            .expect("start the world");
        let json = serde_json::to_vec(plan).expect("a plan is data");
        // A world that is gone says why below.
        drop(child.stdin.take().expect("piped").write_all(&json));
        let deadline = Instant::now() + Duration::from_secs(90);
        let status = loop {
            if let Some(status) = child.try_wait().expect("a child") {
                break Some(status);
            }
            if Instant::now() > deadline {
                child.kill().expect("our own child");
                child.wait().expect("a child");
                break None;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let read = |path: &PathBuf, most: u64| {
            let mut text = Vec::new();
            std::fs::File::open(path).and_then(|f| f.take(most).read_to_end(&mut text)).expect("what the world said");
            String::from_utf8_lossy(&text).into_owned()
        };
        let (out, stderr) = (read(&out, 8 << 20), read(&errors, 1 << 20));
        let mut disk = std::hash::DefaultHasher::new();
        hash_files(&dir.join("volume/v000"), &mut disk);
        std::fs::remove_dir_all(&dir).expect("our own directory");
        let (mut history, mut fingerprint) = (Vec::new(), None);
        for line in out.lines() {
            if let Ok(event) = serde_json::from_str::<S::Event>(line) {
                history.push(event);
            } else if let Some(n) = line.strip_prefix("{\"fingerprint\":") {
                fingerprint = n.trim_end_matches('}').parse().ok();
            }
        }
        let said = |what: &str| stderr.lines().find(|l| l.contains(what)).map(str::to_string);
        // A lending step the model cannot take breaks a promise too.
        let replayed = || {
            let (rule, what) = stderr.lines().find_map(|l| l.strip_prefix("replay: "))?.split_once(": ")?;
            Some(broke("lending", rule, what.chars().take(2000).collect()))
        };
        let violation = match status {
            None => Some(broke("answered", "timeout", "no end after 90 s of real time".into())),
            Some(s) if s.success() && fingerprint.is_some() => S::judge(&history).err().or_else(replayed),
            Some(s) => Some(if let Some(line) = said("panicked at ") {
                let place = line.split("panicked at ").nth(1).unwrap_or_default().rsplit('/').next().unwrap_or_default();
                broke("crash", place.rsplit_once(':').map_or(place, |p| p.0), line.clone())
            } else if let Some(line) = said("every thread is asleep").or_else(|| said("virtual time passed")).or_else(|| said("no thread gave up")) {
                broke("answered", "hang", line)
            } else if let Some(line) = said("simos: ").or_else(|| said("sim: ")) {
                broke("simulator", line.split(", at ").next().unwrap_or_default(), line.clone())
            } else {
                broke("crash", &format!("{s}"), stderr.lines().last().unwrap_or_default().into())
            }),
        };
        Told { violation, history, fingerprint, stderr, disk: disk.finish() }
    }
}

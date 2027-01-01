//! Programs that are not ours: SQLite with several writers, one database on
//! different mounts, and a tree that `git` and `make` work in.
use crate::{
    common::{BUSY, Program, Trouble, at, check, close, fail, now_ms, sleep_ms},
    helper::Helper,
};
use rustix::process::{Pid, Signal, kill_process};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
};

pub(crate) const SQLITE_KINDS: &[&str] = &[
    "sqlite_commit",
    "sqlite_check",
    "sqlite_integrity",
    "~sqlite_busy",
    // A large transaction that committed.
    "sqlite_big_commit",
    // A writer killed in one; the journal it left was hot; it had also written
    // to the database before its commit.
    "sqlite_writer_killed",
    "sqlite_hot_journal",
    "sqlite_spilled_before_commit",
    // The hot journal was gone before the killed writer's mount looked again.
    "~sqlite_rolled_back_by_another",
];

/// Rows of a large transaction.
const BIG: u64 = 200;

/// What a journal starts with once SQLite has synced it, which it does before
/// it writes the first page to the database.
const JOURNAL: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

/// Whether the journal beside `db` is one a reader must roll back, if its
/// writer is gone.
pub(crate) fn hot_journal(db: &Path) -> bool {
    let mut path = db.as_os_str().to_owned();
    path.push("-journal");
    let mut first = [0; 8];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut first))
        .is_ok()
        && first == JOURNAL
}

/// A file's size and time of change, as a `holds` file writes them.
fn written(path: &Path) -> Option<String> {
    let of = fs::metadata(path).ok()?;
    let ns = i128::from(of.mtime()) * 1_000_000_000 + i128::from(of.mtime_nsec());
    Some(format!("{} {ns}", of.len()))
}

struct Sqlite {
    program: Program,
    mount: usize,
    helper: Helper,
    open: bool,
    /// The last row whose commit was confirmed.
    top: u64,
    /// The first row and the rows of a transaction whose outcome is not known.
    unsure: Option<(u64, u64)>,
    /// How long the last large transaction held the write lock, in ms.
    big_ms: u64,
    /// A writer was killed: look at everything next.
    killed: bool,
}

impl Sqlite {
    /// One request. `None`: it failed as a fault allows, or the database was
    /// busy, and the connection is closed.
    fn ask(&mut self, line: &str) -> io::Result<Option<String>> {
        let from = now_ms();
        let helper = &mut self.helper;
        let what = format!("m{} sqlite {line}", self.mount);
        let done = self.program.step(&what, || helper.ask(line));
        match done {
            Ok(said) => Ok(Some(said)),
            Err(e) => {
                self.failed(&what, from, &e)?;
                Ok(None)
            }
        }
    }

    /// A request failed: as a fault allows, or busy, and the connection is
    /// closed.
    fn failed(&mut self, what: &str, from: u64, e: &io::Error) -> io::Result<()> {
        let said = e.to_string();
        self.program.log.line(&format!("{what}: {said}"))?;
        let windows = &self.program.windows;
        let busy = said.starts_with("OperationalError")
            && (said.contains("locked") || said.contains("busy"));
        let server = said.starts_with("OperationalError")
            && (said.contains("disk I/O") || said.contains("unable to open"))
            && windows.during(Trouble::ServerDeath, from);
        let full = said.starts_with("OperationalError")
            && (said.contains("full") || said.contains("disk I/O"))
            && windows.during(Trouble::Full, from);
        check(busy || server || full, || {
            format!("ERROR a program may not see: {what}: {said}")
        })?;
        self.program.count(if busy {
            "~sqlite_busy"
        } else {
            "errors_a_fault_allows"
        })?;
        self.open = false;
        self.helper.ask("close").map(drop).or_else(|_| {
            // A connection that cannot be closed goes with its process.
            self.helper = Helper::new(&self.program.run, self.program.id)?;
            Ok::<_, io::Error>(())
        })?;
        sleep_ms(500);
        Ok(())
    }

    fn check(&mut self) -> io::Result<bool> {
        let id = self.program.id;
        let Some(said) = self.ask(&format!("check {id}"))? else {
            return Ok(false);
        };
        let seen: u64 = said.parse().map_err(io::Error::other)?;
        // A transaction of unknown outcome is there whole or not at all.
        let applied = self.unsure.map(|(first, rows)| first + rows - 1);
        check(seen == self.top || Some(seen) == applied, || {
            format!(
                "LOST or half a transaction: writer {id} has rows to {seen}, confirmed to {}, unsure {applied:?}",
                self.top
            )
        })?;
        self.top = seen;
        self.unsure = None;
        self.program.count("sqlite_check")?;
        Ok(true)
    }

    fn database(&self) -> PathBuf {
        self.program.run.mount(self.mount).join("shared/db/s.db")
    }

    /// A large transaction; two in three are killed at some moment of it.
    fn big(&mut self) -> io::Result<()> {
        let (id, first) = (self.program.id, self.top + 1);
        let holds = self.program.run.ctl(&format!("holds.{id}"));
        let path = self.database();
        let line = format!(
            "big {id} {first} {BIG} {} {}",
            path.display(),
            holds.display()
        );
        self.unsure = Some((first, BIG));
        if self.program.rng.one_in(3) {
            if let Some(said) = self.ask(&line)? {
                self.big_ms = said.parse().map_err(io::Error::other)?;
                self.committed(first, BIG, "sqlite_big_commit")?;
            }
        } else {
            self.killed_in(&line, &path, &holds)?;
        }
        match fs::remove_file(&holds) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn committed(&mut self, first: u64, rows: u64, kind: &'static str) -> io::Result<()> {
        self.top = first + rows - 1;
        self.unsure = None;
        self.program.count(kind)
    }

    /// Send `line`, SIGKILL the writer some time after it has the write lock,
    /// and say what it left. Stopped first, so that what is looked at is what
    /// it died with.
    fn killed_in(&mut self, line: &str, path: &Path, holds: &Path) -> io::Result<()> {
        let from = now_ms();
        // Any moment from the lock on; or, one time in two, one after pages
        // have reached the database, which is the smaller part of the time.
        let late = self.program.rng.one_in(2);
        let after = self
            .program
            .rng
            .below(self.big_ms / if late { 2 } else { 1 } + 2);
        let of = if late { "its hot journal" } else { "its lock" };
        let what = format!("m{} sqlite kill {after} ms after {of}: {line}", self.mount);
        let helper = &mut self.helper;
        let (hot, spilled, said) = self.program.step(&what, || {
            helper.send(line)?;
            while !holds.exists() && now_ms() < from + 5000 {
                sleep_ms(1);
            }
            while late && holds.exists() && !hot_journal(path) && now_ms() < from + 10_000 {
                sleep_ms(1);
            }
            sleep_ms(after);
            let pid = helper.pid();
            let raw = i32::try_from(pid).map_err(io::Error::other)?;
            let raw = Pid::from_raw(raw).ok_or_else(|| fail("no writer to stop"))?;
            kill_process(raw, Signal::STOP)?;
            // A call it is in returns first.
            while !matches!(
                fs::read_to_string(format!("/proc/{pid}/stat"))?
                    .rsplit_once(") ")
                    .and_then(|(_, rest)| rest.chars().next()),
                Some('T' | 'Z')
            ) {
                sleep_ms(1);
            }
            let began = fs::read_to_string(holds).ok();
            let hot = began.is_some() && hot_journal(path);
            let spilled = hot && written(path).is_some_and(|now| Some(now) != began);
            helper.kill()?;
            Ok((hot, spilled, helper.reply()?))
        })?;
        self.program.log.line(&format!(
            "{what}: hot journal {hot}, spilled {spilled}, answered {}",
            said.is_some()
        ))?;
        self.helper = Helper::new(&self.program.run, self.program.id)?;
        self.open = false;
        self.killed = true;
        let (first, rows) = self.unsure.ok_or_else(|| fail("nothing unsure"))?;
        match said {
            // It answered before it was stopped: the commit is confirmed.
            Some(Ok(_)) => self.committed(first, rows, "sqlite_big_commit")?,
            Some(Err(e)) => self.failed(&what, from, &e)?,
            None => {}
        }
        self.program.count("sqlite_writer_killed")?;
        if hot {
            self.program.count("sqlite_hot_journal")?;
        }
        if spilled {
            self.program.count("sqlite_spilled_before_commit")?;
        }
        // The others find what it left.
        sleep_ms(200 + self.program.rng.below(1800));
        let served = self.program.run.served().join("shared/db/s.db");
        if hot && !hot_journal(&served) {
            self.program.count("~sqlite_rolled_back_by_another")?;
        }
        Ok(())
    }

    fn once(&mut self) -> io::Result<()> {
        if !self.open {
            let path = self.database();
            if self.ask(&format!("open {}", path.display()))?.is_none() {
                return Ok(());
            }
            self.open = true;
        }
        if (self.unsure.is_some() || self.program.rng.one_in(10)) && !self.check()? {
            return Ok(());
        }
        if (self.killed || self.program.rng.one_in(100)) && self.ask("integrity")?.is_some() {
            self.killed = false;
            self.program.count("sqlite_integrity")?;
        }
        if !self.open {
            return Ok(());
        }
        if self.program.rng.one_in(8) {
            return self.big();
        }
        let (id, first) = (self.program.id, self.top + 1);
        self.unsure = Some((first, 3));
        // Busy or failed: the next step looks whether it is there.
        if self.ask(&format!("txn {id} {first}"))?.is_some() {
            self.committed(first, 3, "sqlite_commit")?;
        }
        Ok(())
    }

    fn close(&mut self) -> io::Result<()> {
        if self.open {
            self.ask("close")?;
            self.open = false;
        }
        Ok(())
    }
}

pub(crate) fn sqlite(program: Program, mount: usize) -> io::Result<()> {
    let helper = Helper::new(&program.run, program.id)?;
    let mut db = Sqlite {
        program,
        mount,
        helper,
        open: false,
        top: 0,
        unsure: None,
        big_ms: 100,
        killed: false,
    };
    loop {
        if db.program.flag("pause").is_some() {
            while !db.open || !db.check()? {
                db.once()?;
            }
            if db.ask("integrity")?.is_some() {
                db.program.count("sqlite_integrity")?;
            }
            db.close()?;
            if db.program.flag("stop").is_some() {
                return db.program.finish();
            }
            db.program.held("pause", "paused")?;
        }
        if db.program.flag("idle").is_some() {
            // The connection stays open across it.
            db.program.held("idle", "idling")?;
        }
        db.once()?;
        db.program.pace(2);
    }
}

pub(crate) const TREE_KINDS: &[&str] = &[
    "git_commit",
    "git_fsck",
    "git_checkout",
    "git_gc",
    "make_build",
    "~tree_started_again",
];

const SOURCES: usize = 12;

struct Tree {
    program: Program,
    mount: usize,
    /// The number each source defines.
    now: Vec<u64>,
    before: Vec<u64>,
    commits: u64,
    repo: u32,
}

impl Tree {
    fn root(&self) -> PathBuf {
        self.program
            .run
            .mount(self.mount)
            .join(format!("p{}", self.program.id))
            .join(format!("repo{}", self.repo))
    }

    /// Run a command in the repository; its standard output.
    fn command(&mut self, program: &str, args: &[&str]) -> io::Result<String> {
        let root = self.root();
        let home = self.program.run.ctl("");
        let what = format!("m{} {program} {}", self.mount, args.join(" "));
        let mut command = Command::new(program);
        if program == "git" {
            command.args([
                "-c",
                "core.fsync=all",
                "-c",
                "gc.auto=0",
                "-c",
                "user.name=soak",
                "-c",
                "user.email=soak@localhost",
                "-c",
                "init.defaultBranch=main",
                "-c",
                "advice.detachedHead=false",
            ]);
        }
        command
            .args(args)
            .current_dir(&root)
            .env("HOME", home)
            .env("GIT_CONFIG_NOSYSTEM", "1");
        let out = self.program.step(&what, || command.output())?;
        check(out.status.success(), || {
            format!(
                "{what}: {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )
        })?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn sources(&mut self, numbers: &[u64]) -> io::Result<()> {
        for (i, n) in numbers.iter().enumerate() {
            let path = self.root().join(format!("v{i}.h"));
            let seen = self
                .program
                .step("read a source", || fs::read(&path).map_err(at(&path)))?;
            let want = format!("#define V{i} {n}ULL\n");
            crate::common::same(&format!("v{i}.h"), &seen, want.as_bytes())?;
        }
        Ok(())
    }

    /// The sources as another mount shows them.
    fn looked_at(&mut self, numbers: &[u64]) -> io::Result<()> {
        let m = if self.mount == 0 { 2 } else { 0 };
        let own = std::mem::replace(&mut self.mount, m);
        let seen = self.sources(numbers);
        self.mount = own;
        seen
    }

    fn write(&mut self, name: &str, text: &str) -> io::Result<()> {
        let path = self.root().join(name);
        self.program.step(&format!("write {name}"), || {
            let mut file = File::create(&path)?;
            file.write_all(text.as_bytes())?;
            close(file)
        })
    }

    fn start(&mut self) -> io::Result<()> {
        let root = self.root();
        self.program
            .step("make a repository", || fs::create_dir_all(&root))?;
        let includes: String = (0..SOURCES)
            .map(|i| format!("#include \"v{i}.h\"\n"))
            .collect();
        let sum = (0..SOURCES)
            .map(|i| format!("V{i}"))
            .collect::<Vec<_>>()
            .join(" + ");
        self.write(
            "main.c",
            &format!("#include <stdio.h>\n{includes}int main(void) {{ printf(\"%llu\\n\", {sum}); return 0; }}\n"),
        )?;
        self.write("Makefile", "prog: main.c\n\tgcc -O0 -o prog main.c\n")?;
        self.write(".gitignore", "prog\n")?;
        self.now = vec![0; SOURCES];
        for i in 0..SOURCES {
            self.write(&format!("v{i}.h"), &format!("#define V{i} 0ULL\n"))?;
        }
        self.command("git", &["init", "-q"])?;
        self.command("git", &["add", "-A"])?;
        self.command("git", &["commit", "-qm", "0"])?;
        self.before = self.now.clone();
        self.commits = 0;
        Ok(())
    }

    fn generation(&mut self) -> io::Result<()> {
        self.before = self.now.clone();
        for _ in 0..1 + self.program.rng.below(4) {
            let i = self.program.rng.index(SOURCES);
            let n = self.program.rng.below(1_000_000_000);
            if let Some(of) = self.now.get_mut(i) {
                *of = n;
            }
            self.write(&format!("v{i}.h"), &format!("#define V{i} {n}ULL\n"))?;
        }
        self.command("make", &["-s", "-B"])?;
        let prog = self.root().join("prog");
        let prog = prog.display().to_string();
        let said = self.command(&prog, &[])?;
        let sum: u64 = self.now.iter().sum();
        check(said.trim() == sum.to_string(), || {
            format!("WRONG BUILD: prog said {said:?}, its sources sum to {sum}")
        })?;
        self.program.count("make_build")?;
        self.command("git", &["add", "-A"])?;
        self.command("git", &["commit", "-qm", "next", "--allow-empty"])?;
        self.commits += 1;
        self.program.count("git_commit")?;
        let status = self.command("git", &["status", "--porcelain"])?;
        check(status.is_empty(), || {
            format!("WRONG TREE: clean after a commit, git says {status:?}")
        })?;
        let now = self.now.clone();
        self.sources(&now)?;
        // Now and then from a mount that lives the whole run: it takes the
        // folder back from whoever is lent it.
        if self.commits.is_multiple_of(7) {
            self.looked_at(&now)?;
        }
        if self.commits.is_multiple_of(3) {
            self.command("git", &["checkout", "-q", "HEAD~1"])?;
            let before = self.before.clone();
            self.sources(&before)?;
            self.command("git", &["checkout", "-q", "main"])?;
            self.sources(&now)?;
            self.program.count("git_checkout")?;
        }
        if self.commits.is_multiple_of(5) {
            self.command("git", &["fsck", "--strict", "--no-dangling"])?;
            self.program.count("git_fsck")?;
        }
        if self.commits.is_multiple_of(8) {
            self.command("git", &["gc", "-q"])?;
            self.program.count("git_gc")?;
        }
        Ok(())
    }

    /// Remove the repository and make another.
    fn again(&mut self) -> io::Result<()> {
        let root = self.root();
        let began = now_ms();
        self.repo += 1;
        loop {
            let done =
                self.program
                    .step("remove a repository", || match fs::remove_dir_all(&root) {
                        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                        _ => Ok(()),
                    });
            match done {
                Ok(()) => break,
                Err(e) if self.faulted(began) && now_ms() < began + 120_000 => {
                    self.program.log.line(&format!("remove again: {e}"))?;
                    sleep_ms(1000);
                }
                Err(e) => return Err(fail(format!("removing a repository: {e}"))),
            }
        }
        self.start()
    }

    /// Whether a fault since `from` excuses a command that failed: `git`
    /// creates, renames and appends.
    fn faulted(&self, from: u64) -> bool {
        let windows = &self.program.windows;
        [
            Trouble::ServerDeath,
            Trouble::ClientDeath(self.mount),
            Trouble::Full,
        ]
        .into_iter()
        .any(|t| windows.during(t, from))
    }

    fn once(&mut self) -> io::Result<()> {
        let from = now_ms();
        let done = if self.commits >= 40 {
            self.again()
        } else {
            self.generation()
        };
        let Err(e) = done else {
            return Ok(());
        };
        if !self.faulted(from) {
            return Err(e);
        }
        self.program.log.line(&format!("{e}"))?;
        self.program.count("errors_a_fault_allows")?;
        self.program.count("~tree_started_again")?;
        let again = now_ms();
        match self.again() {
            Err(e) if self.faulted(again) => {
                self.program.log.line(&format!("{e}"))?;
                // The next step finds a broken repository and does this again.
                self.commits = 40;
                Ok(())
            }
            done => done,
        }
    }
}

pub(crate) fn tree(program: Program, mount: usize) -> io::Result<()> {
    let mut tree = Tree {
        program,
        mount,
        now: Vec::new(),
        before: Vec::new(),
        commits: 0,
        repo: 0,
    };
    tree.start()?;
    loop {
        if tree.program.flag("pause").is_some() {
            if tree.program.flag("stop").is_some() {
                return tree.program.finish();
            }
            tree.program.held("pause", "paused")?;
        }
        if tree.program.flag("idle").is_some() {
            tree.program.held("idle", "idling")?;
        }
        tree.once()?;
        // Alone on a lent mount: its work is cheap there and is what is soaked.
        tree.program.pace(if tree.mount < BUSY { 20 } else { 5 });
    }
}

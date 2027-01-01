//! What a test without `unsafe` asks Python for: a mapped file and SQLite.
//! One process, told a line at a time.
use crate::common::{Run, fail};
use std::{
    fs,
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

const SCRIPT: &str = r#"
import hashlib, mmap, os, sqlite3, sys, time
db = None
def payload(w, seq):
    return hashlib.sha256(b"%d:%d" % (w, seq)).hexdigest() * 8
def rows(w):
    top, seen = 0, {}
    for writer, seq, body in db.execute("select w, seq, body from t order by w, seq"):
        assert body == payload(writer, seq), "WRONG row %d of writer %d" % (seq, writer)
        if writer in seen:
            assert seq == seen[writer] + 1, "LOST rows of writer %d: %d follows %d" % (writer, seq, seen[writer])
        seen[writer] = seq
    return seen.get(w, 0)
def run(cmd, a):
    global db
    if cmd == "mapw":
        with open(a[0], "r+b") as f, mmap.mmap(f.fileno(), 0) as m:
            data = open(a[2], "rb").read()
            m[int(a[1]):int(a[1]) + len(data)] = data
            m.flush()
    elif cmd == "mapr":
        with open(a[0], "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            open(a[1], "wb").write(m[:])
    elif cmd == "open":
        db = sqlite3.connect(a[0], timeout=60, isolation_level=None)
        db.execute("pragma journal_mode=delete")
        db.execute("pragma synchronous=full")
        db.execute("create table if not exists t (w integer, seq integer, body text, primary key (w, seq))")
    elif cmd == "txn":
        w, seq = int(a[0]), int(a[1])
        db.execute("begin immediate")
        for n in range(seq, seq + 3):
            db.execute("insert into t values (?, ?, ?)", (w, n, payload(w, n)))
        db.execute("delete from t where w = ? and seq <= ?", (w, seq - 300))
        db.execute("commit")
    elif cmd == "big":
        # Many rows through a cache of a few pages: pages reach the database
        # long before the commit. `holds` says this connection has the write
        # lock, and how the database was when it took it.
        w, seq, n, path, holds = int(a[0]), int(a[1]), int(a[2]), a[3], a[4]
        db.execute("pragma cache_size=4")
        db.execute("begin immediate")
        began, st = time.monotonic(), os.stat(path)
        with open(holds + ".new", "w") as f:
            f.write("%d %d" % (st.st_size, st.st_mtime_ns))
        os.rename(holds + ".new", holds)
        for k in range(seq, seq + n):
            db.execute("insert into t values (?, ?, ?)", (w, k, payload(w, k)))
        db.execute("delete from t where w = ? and seq <= ?", (w, seq - 300))
        db.execute("commit")
        os.remove(holds)
        db.execute("pragma cache_size=-2000")
        return str(int((time.monotonic() - began) * 1000))
    elif cmd == "check":
        db.execute("begin")
        top = rows(int(a[0]))
        db.execute("commit")
        return str(top)
    elif cmd == "integrity":
        said = db.execute("pragma integrity_check").fetchall()
        assert said == [("ok",)], "CORRUPT database: %r" % said
    elif cmd == "close":
        if db is not None:
            db.close()
            db = None
    return ""
for line in sys.stdin:
    cmd, *a = line.split()
    try:
        print("ok", run(cmd, a), flush=True)
    except OSError as e:
        print("os", e.errno or 0, str(e).replace("\n", " "), flush=True)
    except BaseException as e:
        print("err", type(e).__name__, str(e).replace("\n", " "), flush=True)
"#;

pub(crate) struct Helper {
    child: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
    scratch: PathBuf,
}

impl Helper {
    pub(crate) fn new(run: &Run, id: u32) -> io::Result<Self> {
        let mut child = Command::new("python3")
            .args(["-u", "-c", SCRIPT])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let to = child.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let from = BufReader::new(child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?);
        Ok(Self {
            child,
            to,
            from,
            scratch: run.ctl(&format!("scratch.{id}")),
        })
    }

    /// The answer, or the error: with its number when the system gave one.
    pub(crate) fn ask(&mut self, line: &str) -> io::Result<String> {
        self.send(line)?;
        match self.reply()? {
            Some(said) => said,
            None => {
                let ended = self.child.wait()?;
                Err(fail(format!("python ended at {line:?}: {ended}")))
            }
        }
    }

    pub(crate) fn send(&mut self, line: &str) -> io::Result<()> {
        writeln!(self.to, "{line}")
    }

    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// SIGKILL, and wait until it is gone.
    pub(crate) fn kill(&mut self) -> io::Result<()> {
        self.child.kill()?;
        self.child.wait().map(drop)
    }

    /// The next line it said: `None`, it ended without saying one.
    pub(crate) fn reply(&mut self) -> io::Result<Option<io::Result<String>>> {
        let mut said = String::new();
        // A line cut short by a kill says nothing.
        if self.from.read_line(&mut said)? == 0 || !said.ends_with('\n') {
            return Ok(None);
        }
        let said = said.trim_end();
        let (how, rest) = said.split_once(' ').unwrap_or((said, ""));
        Ok(Some(match how {
            "ok" => Ok(rest.to_owned()),
            "os" => {
                let errno = rest.split(' ').next().and_then(|n| n.parse().ok());
                Err(errno.map_or_else(|| fail(rest), io::Error::from_raw_os_error))
            }
            _ => Err(fail(rest)),
        }))
    }

    pub(crate) fn map_write(&mut self, path: &Path, offset: usize, bytes: &[u8]) -> io::Result<()> {
        fs::write(&self.scratch, bytes)?;
        let line = format!(
            "mapw {} {offset} {}",
            path.display(),
            self.scratch.display()
        );
        self.ask(&line).map(drop)
    }

    pub(crate) fn map_read(&mut self, path: &Path) -> io::Result<Vec<u8>> {
        let line = format!("mapr {} {}", path.display(), self.scratch.display());
        self.ask(&line)?;
        fs::read(&self.scratch)
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

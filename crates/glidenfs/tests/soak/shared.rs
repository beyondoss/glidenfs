//! Programs that share folders between mounts: a queue one publishes to by
//! rename and another claims by rename, and logs all append to. What each was
//! told is done, the harness reconciles with what the server has.
use crate::common::{
    Class, MOUNTS, Program, Stamp, at, check, close, fail, pattern, put, same, sleep_ms,
};
use crate::pace::Load;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

pub(crate) const KINDS: &[&str] = &[
    "queue_publish",
    "queue_consume",
    "~queue_race_lost",
    "shared_append",
    "shared_append_fsync",
    "shared_log_read",
    // Not planned: see `--tolerate`.
    "~stale_append_reads",
    "shared_list",
];

/// The object of the queue's messages, in their bytes.
pub(crate) const MESSAGE: u32 = 0x51;
pub(crate) const LOGS: u32 = 2;
/// Bytes of one record of a shared log.
pub(crate) const RECORD: usize = 64;
pub(crate) fn message_length(producer: u32, seq: u32, long: u64) -> usize {
    let most = if seq.is_multiple_of(50) { long } else { 40_000 };
    let mixed = crate::common::Rng::new(u64::from(producer), u64::from(seq)).below(most);
    usize::try_from(mixed).unwrap_or(0) + 1
}

fn record(writer: u32, seq: u32) -> Vec<u8> {
    let mut line = format!("A {writer:04} {seq:012} ").into_bytes();
    line.resize(RECORD - 1, b'.');
    line.push(b'\n');
    line
}

/// The records of a shared log as `(writer, seq)`; zeros and a part of one at
/// the end are refused.
pub(crate) fn records(data: &[u8]) -> io::Result<Vec<(u32, u32)>> {
    check(data.len().is_multiple_of(RECORD), || {
        format!("WRONG LENGTH of a log of whole records: {}", data.len())
    })?;
    data.chunks(RECORD)
        .map(|line| {
            let text = std::str::from_utf8(line).unwrap_or_default();
            let mut words = text.split(' ');
            let parsed = (|| {
                (words.next()? == "A").then_some(())?;
                let writer: u32 = words.next()?.parse().ok()?;
                let seq: u32 = words.next()?.parse().ok()?;
                (line == record(writer, seq).as_slice()).then_some((writer, seq))
            })();
            parsed.ok_or_else(|| fail(format!("WRONG BYTES in a shared log: {line:?}")))
        })
        .collect()
}

struct Shared {
    program: Program,
    load: Load,
    seq: u32,
    appended: u32,
    /// Since the last checkpoint: published, consumed and appended.
    published: Vec<u32>,
    consumed: Vec<(u32, u32)>,
    lines: Vec<(u32, u32, bool)>,
}

impl Shared {
    fn mount(&mut self) -> usize {
        self.program.rng.index(MOUNTS)
    }

    fn folder(&self, m: usize) -> PathBuf {
        self.program.run.mount(m).join("shared")
    }

    fn queue(&mut self, m: usize) -> io::Result<Vec<String>> {
        let path = self.folder(m).join("q");
        let list = || {
            fs::read_dir(&path)?
                .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
                .collect::<io::Result<Vec<_>>>()
        };
        let listed = self.program.call(Class::Repeats, m, "list q", list)?;
        self.program.count("shared_list")?;
        Ok(listed.unwrap_or_default())
    }

    /// Whether `path` is there, once a fault let a call that changes it fail.
    fn there(&mut self, m: usize, path: &Path) -> io::Result<bool> {
        self.program
            .step(&format!("m{m} look"), || match fs::symlink_metadata(path) {
                Ok(_) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            })
    }

    fn publish(&mut self) -> io::Result<()> {
        let m = self.mount();
        if self.queue(m)?.len() >= self.load.waiting {
            return Ok(());
        }
        self.seq += 1;
        let (id, seq) = (self.program.id, self.seq);
        let temporary = self.folder(m).join(format!("q/.t-{id}-{seq}"));
        let name = self.folder(m).join(format!("q/m-{id}-{seq}"));
        let stamp = Stamp {
            program: id,
            object: MESSAGE,
            version: seq,
        };
        let bytes = pattern(stamp, 0, message_length(id, seq, self.load.long));
        let made = self.program.call(Class::Once, m, "create a message", || {
            File::create_new(&temporary)
        })?;
        let mut whole = false;
        if let Some(mut file) = made {
            whole = self
                .program
                .call(Class::Repeats, m, "write a message", || {
                    file.write_all(&bytes)
                })?
                .is_some();
            whole &= self
                .program
                .call(Class::Repeats, m, "fsync a message", || file.sync_all())?
                .is_some();
            whole &= self
                .program
                .call(Class::Once, m, "close a message", || close(file))?
                .is_some();
        }
        if whole {
            let renamed = self
                .program
                .call(Class::Once, m, "publish", || fs::rename(&temporary, &name))?;
            // A claim may have taken `name` at once: not renamed is the
            // temporary still there.
            if renamed.is_some() || !self.there(m, &temporary)? {
                self.published.push(seq);
                return self.program.count("queue_publish");
            }
        }
        // Not published: nothing of it stays.
        while self.there(m, &temporary)? {
            self.program.call(Class::Once, m, "drop a message", || {
                fs::remove_file(&temporary)
            })?;
        }
        Ok(())
    }

    fn consume(&mut self) -> io::Result<()> {
        let m = self.mount();
        let listed = self.queue(m)?;
        let messages: Vec<(u32, u32)> = listed
            .iter()
            .filter_map(|n| {
                let (producer, seq) = n.strip_prefix("m-")?.split_once('-')?;
                Some((producer.parse().ok()?, seq.parse().ok()?))
            })
            .collect();
        let Some((producer, seq)) = self.program.rng.pick(&messages).copied() else {
            return Ok(());
        };
        let from = self.folder(m).join(format!("q/m-{producer}-{seq}"));
        let taken = self
            .folder(m)
            .join(format!("q/t-{}-{producer}-{seq}", self.program.id));
        let claim = || match fs::rename(&from, &taken) {
            Ok(()) => Ok(true),
            // Another claimed it between the listing and here.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        };
        let mine = match self.program.call(Class::Once, m, "claim", claim)? {
            Some(mine) => mine,
            None => self.there(m, &taken)?,
        };
        if !mine {
            return self.program.count("~queue_race_lost");
        }
        // Read through any mount: what was published by rename is whole.
        let reader = self.mount();
        let path = self
            .folder(reader)
            .join(format!("q/t-{}-{producer}-{seq}", self.program.id));
        let what = format!("read message {producer}-{seq}");
        if let Some(seen) = self
            .program
            .call(Class::Repeats, reader, &what, || fs::read(&path))?
        {
            let stamp = Stamp {
                program: producer,
                object: MESSAGE,
                version: seq,
            };
            same(
                &format!("message {producer}-{seq}"),
                &seen,
                &pattern(stamp, 0, message_length(producer, seq, self.load.long)),
            )?;
        }
        loop {
            let done = self
                .program
                .call(Class::Once, m, "unlink a claim", || fs::remove_file(&taken))?;
            if done.is_some() || !self.there(m, &taken)? {
                break;
            }
            sleep_ms(100);
        }
        self.consumed.push((producer, seq));
        self.program.count("queue_consume")
    }

    fn append(&mut self) -> io::Result<()> {
        let m = self.mount();
        let k = u32::try_from(self.program.rng.below(u64::from(LOGS))).unwrap_or(0);
        let path = self.folder(m).join(format!("log{k}"));
        let open = || OpenOptions::new().append(true).create(true).open(&path);
        let Some(mut file) = self.program.call(Class::Once, m, "open a log", open)? else {
            return Ok(());
        };
        for _ in 0..1 + self.program.rng.below(8) {
            self.appended += 1;
            let line = record(self.program.id, self.appended);
            let sure = self
                .program
                .call(
                    Class::Append,
                    m,
                    &format!("append {} to log{k}", self.appended),
                    || file.write_all(&line),
                )?
                .is_some();
            self.lines.push((k, self.appended, sure));
            self.program.count("shared_append")?;
        }
        if self.program.rng.one_in(3) {
            self.program
                .call(Class::Repeats, m, "fsync a log", || file.sync_all())?;
            self.program.count("shared_append_fsync")?;
        }
        self.program
            .call(Class::Once, m, "close a log", || close(file))?;
        // Closed: every mount sees it now.
        let reader = self.mount();
        let path = self.folder(reader).join(format!("log{k}"));
        if let Some(data) = self
            .program
            .call(Class::Repeats, reader, "read a log", || fs::read(&path))?
        {
            if let Err(e) = self.own_records(k, &data) {
                // Old, or gone: what a second look and the server's disk have.
                let again = fs::read(&path);
                let served = self.program.run.served().join(format!("shared/log{k}"));
                let disk = fs::read(served);
                let has = |data: io::Result<Vec<u8>>| {
                    data.map_or_else(
                        |e| e.to_string(),
                        |d| match self.own_records(k, &d) {
                            Ok(()) => format!("has it, {} bytes", d.len()),
                            Err(_) => format!("lacks it, {} bytes", d.len()),
                        },
                    )
                };
                let on_disk = fs::read(self.program.run.served().join(format!("shared/log{k}")))
                    .is_ok_and(|d| self.own_records(k, &d).is_ok());
                // `--tolerate stale-append`: the known fault of an old read,
                // counted. The server has the record; a loss still stops.
                if on_disk && self.program.flag("tolerate-stale-append").is_some() {
                    return self.program.count("~stale_append_reads");
                }
                return Err(fail(format!(
                    "{e} (log{k} through mount {reader}, {} bytes read; read again: {}; the server's disk: {})",
                    data.len(),
                    has(again),
                    has(disk)
                )));
            }
            self.program.count("shared_log_read")?;
        }
        Ok(())
    }

    /// Every record of mine that was confirmed is in `data`, once, in order.
    fn own_records(&self, k: u32, data: &[u8]) -> io::Result<()> {
        let mut found = BTreeMap::new();
        let mut last = 0;
        // Others may be appending: their part of the file is judged at the
        // checkpoint.
        for line in data.chunks_exact(RECORD) {
            let Ok(of) = records(line) else { continue };
            for (writer, seq) in of {
                if writer == self.program.id {
                    check(seq > last, || {
                        format!("APPEND twice or out of order: {seq} after {last}")
                    })?;
                    last = seq;
                    found.insert(seq, ());
                }
            }
        }
        let lost = self
            .lines
            .iter()
            .find(|(log, seq, sure)| *log == k && *sure && !found.contains_key(seq));
        check(lost.is_none(), || {
            format!("LOST APPEND {lost:?} of program {}", self.program.id)
        })
    }

    /// What the harness reconciles, written while nothing is under way.
    fn report(&mut self) -> io::Result<()> {
        let id = self.program.id;
        let mut said = String::new();
        for seq in self.published.drain(..) {
            said += &format!("P {id} {seq}\n");
        }
        for (producer, seq) in self.consumed.drain(..) {
            said += &format!("C {producer} {seq}\n");
        }
        for (k, seq, sure) in self.lines.drain(..) {
            said += &format!("A {id} {seq} {k} {}\n", u8::from(sure));
        }
        put(
            &self.program.run.ctl(&format!("shared.{id}")),
            said.as_bytes(),
        )
        .map_err(at(&self.program.run.0))
    }
}

pub(crate) fn run(program: Program, load: Load) -> io::Result<()> {
    let mut shared = Shared {
        program,
        load,
        seq: 0,
        appended: 0,
        published: Vec::new(),
        consumed: Vec::new(),
        lines: Vec::new(),
    };
    loop {
        if shared.program.flag("pause").is_some() {
            shared.report()?;
            if shared.program.flag("stop").is_some() {
                return shared.program.finish();
            }
            shared.program.held("pause", "paused")?;
        }
        if shared.program.flag("idle").is_some() {
            shared.program.held("idle", "idling")?;
        }
        match shared.program.rng.below(8) {
            0..3 => shared.publish()?,
            3..6 => shared.consume()?,
            _ => shared.append()?,
        }
        shared.program.pace(1);
    }
}

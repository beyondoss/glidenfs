//! A program in a folder of its own, which it alone changes: so what every
//! call must answer, through any mount and on the server's disk, is known.
use crate::{
    common::{
        BUSY, Class, Program, Stamp, at, check, close, fail, now_ms, pattern, same, sleep_ms,
    },
    helper::Helper,
    pace::Load,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{FileExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

pub(crate) const KINDS: &[&str] = &[
    // Not planned: see `past_stale`.
    "~estale_retried",
    "create",
    "mkdir",
    "rmdir",
    "rename_file",
    "rename_over",
    "rename_across",
    "rename_folder",
    "hard_link",
    "unlink",
    "overwrite",
    "append",
    "truncate",
    "chmod",
    "read",
    "stat",
    "readdir",
    "fsync",
    "mmap_write",
    "mmap_read",
    "open_unlinked",
    "unlinked_write",
    "unlinked_read",
    "big_write",
    "many_create",
    "many_list",
    "many_remove",
    "seen_by_another_mount",
    "full_compare",
];

/// The longest the server's disk may lag what the mounts show: a lent
/// folder's changes are on their way.
const LAG_MS: u64 = 90_000;
/// Folders that stay where they are: work is always made in them.
const FIXED: [&str; 3] = ["a", "b", "many"];
/// The server's own names, which it keeps deleted and unfinished files under.
pub(crate) const STAGED: &str = ".glidenfs-new-";

#[derive(Clone)]
struct Object {
    data: Arc<Vec<u8>>,
    mode: u32,
}

/// What the folder holds. A name of no object is a folder.
#[derive(Clone, Default)]
struct Model {
    names: BTreeMap<String, Option<u32>>,
    objects: BTreeMap<u32, Object>,
}

#[derive(PartialEq)]
enum Seen {
    Gone,
    Folder,
    File(Vec<u8>, u32, u64),
}

impl Seen {
    fn brief(&self) -> String {
        match self {
            Self::Gone => "nothing".into(),
            Self::Folder => "a folder".into(),
            Self::File(data, mode, links) => {
                format!(
                    "a file of {} bytes, mode {mode:o}, {links} links",
                    data.len()
                )
            }
        }
    }
}

impl Model {
    fn links(&self, object: u32) -> u64 {
        let named = self.names.values().filter(|o| **o == Some(object)).count();
        u64::try_from(named).unwrap_or(0)
    }

    fn expect(&self, name: &str) -> Seen {
        match self.names.get(name) {
            None => Seen::Gone,
            Some(None) => Seen::Folder,
            Some(Some(o)) => match self.objects.get(o) {
                Some(of) => Seen::File(of.data.to_vec(), of.mode, self.links(*o)),
                None => Seen::Gone,
            },
        }
    }

    fn forget_unnamed(&mut self) {
        let named: BTreeSet<u32> = self.names.values().flatten().copied().collect();
        self.objects.retain(|o, _| named.contains(o));
    }

    fn bytes(&self) -> usize {
        self.objects.values().map(|o| o.data.len()).sum()
    }

    /// The names directly in `folder`, `""` being the program's own.
    fn listing(&self, folder: &str) -> BTreeSet<String> {
        self.names
            .keys()
            .filter_map(|name| {
                let (parent, last) = name.rsplit_once('/').unwrap_or(("", name));
                (parent == folder).then(|| last.to_owned())
            })
            .collect()
    }

    fn folders(&self) -> Vec<String> {
        let folders = self.names.iter().filter(|(_, o)| o.is_none());
        let mut all: Vec<String> = folders.map(|(n, _)| n.clone()).collect();
        all.push(String::new());
        all
    }

    fn files(&self, under_many: bool) -> Vec<String> {
        self.names
            .iter()
            .filter(|(n, o)| o.is_some() && n.starts_with("many/") == under_many)
            .map(|(n, _)| n.clone())
            .collect()
    }
}

fn observe(path: &Path) -> io::Result<Seen> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Seen::Gone),
        Err(e) => return Err(at(path)(e)),
    };
    if meta.is_dir() {
        return Ok(Seen::Folder);
    }
    let data = fs::read(path).map_err(at(path))?;
    check(u64::try_from(data.len()).ok() == Some(meta.len()), || {
        format!(
            "WRONG SIZE {}: stat says {}, {} read",
            path.display(),
            meta.len(),
            data.len()
        )
    })?;
    Ok(Seen::File(data, meta.mode() & 0o7777, meta.nlink()))
}

fn expect_seen(what: &str, seen: &Seen, want: &Seen) -> io::Result<()> {
    if let (Seen::File(seen_data, m, l), Seen::File(data, mode, links)) = (seen, want) {
        same(what, seen_data, data)?;
        return check(m == mode && l == links, || {
            format!("WRONG ATTRIBUTES {what}: mode {m:o} links {l}, expected {mode:o} {links}")
        });
    }
    check(seen == want, || {
        format!(
            "WRONG NAME {what}: {}, expected {}",
            seen.brief(),
            want.brief()
        )
    })
}

/// A file open with no name left.
struct Unlinked {
    file: File,
    data: Vec<u8>,
    since: u64,
    object: u32,
}

struct Files {
    program: Program,
    /// Names outside `many`, files of `many` and bytes of all files, at most.
    load: Load,
    home: usize,
    model: Model,
    unlinked: Vec<Unlinked>,
    helper: Helper,
    next: u32,
    version: u32,
}

impl Files {
    fn root(&self, m: usize) -> PathBuf {
        self.program
            .run
            .mount(m)
            .join(format!("p{}", self.program.id))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root(self.home).join(name)
    }

    fn number(&mut self) -> u32 {
        self.next += 1;
        self.next
    }

    fn stamp(&mut self, object: u32) -> Stamp {
        self.version += 1;
        Stamp {
            program: self.program.id,
            object,
            version: self.version,
        }
    }

    fn name_in(&mut self, folder: &str) -> String {
        let n = self.number();
        if folder.is_empty() {
            format!("n{n}")
        } else {
            format!("{folder}/n{n}")
        }
    }

    fn folder(&mut self) -> String {
        let mut folders = self.model.folders();
        folders.retain(|f| f != "many");
        self.program.rng.pick(&folders).cloned().unwrap_or_default()
    }

    fn file(&mut self) -> Option<(String, u32)> {
        let files = self.model.files(false);
        let name = self.program.rng.pick(&files)?.clone();
        let object = (*self.model.names.get(&name)?)?;
        Some((name, object))
    }

    /// The mount of another program's machine.
    fn other(&mut self) -> usize {
        (self.home + 1 + self.program.rng.index(BUSY - 1)) % BUSY
    }

    /// After a call a fault let fail: `names` are all as before it or all as
    /// after it, and the model takes which.
    fn settle(&mut self, names: &[&str], after: Model) -> io::Result<()> {
        let mut seen = Vec::new();
        for name in names {
            let path = self.path(name);
            seen.push(self.program.step("settle", || observe(&path))?);
        }
        let is = |model: &Model| names.iter().zip(&seen).all(|(n, s)| model.expect(n) == *s);
        if is(&self.model) {
            return Ok(());
        }
        check(is(&after), || {
            let said: Vec<String> = names
                .iter()
                .zip(&seen)
                .map(|(n, s)| format!("{n}: {}", s.brief()))
                .collect();
            format!("HALF DONE: neither as before the failed call nor as after it: {said:?}")
        })?;
        self.model = after;
        Ok(())
    }

    /// A change to names, made once or not at all.
    fn change(
        &mut self,
        what: &str,
        names: &[&str],
        mut after: Model,
        work: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        after.forget_unnamed();
        let what = format!("{what} {names:?}");
        match self.program.call(Class::Once, self.home, &what, work)? {
            Some(()) => {
                self.model = after;
                Ok(())
            }
            None => self.settle(names, after),
        }
    }

    /// After a write a fault let fail: every byte is as before or as asked.
    ///
    /// The kernel keeps the pages of a write back that failed, as asked, until
    /// it has a reason to drop them, on any Linux file system. They are dropped
    /// here, so that the model takes what the server has.
    fn settle_data(&mut self, name: &str, object: u32, want: &[u8]) -> io::Result<()> {
        let path = self.path(name);
        let seen = self.program.step("settle data", || {
            let mut file = File::open(&path).map_err(at(&path))?;
            rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed)?;
            let mut seen = Vec::new();
            file.read_to_end(&mut seen).map_err(at(&path))?;
            Ok(seen)
        })?;
        let Some(of) = self.model.objects.get_mut(&object) else {
            return Ok(());
        };
        let before = &of.data;
        let (low, high) = (before.len().min(want.len()), before.len().max(want.len()));
        let mixed = seen.len() >= low
            && seen.len() <= high
            && seen.iter().enumerate().all(|(i, b)| {
                before.get(i) == Some(b) || want.get(i) == Some(b) || (*b == 0 && i >= before.len())
            });
        check(mixed, || {
            format!(
                "WRONG BYTES {name} after a failed write: {} bytes, neither {} nor {}",
                seen.len(),
                before.len(),
                want.len()
            )
        })?;
        of.data = Arc::new(seen);
        Ok(())
    }

    /// Open `name`, write, maybe `fsync`, close; then maybe look from another
    /// mount.
    fn write(
        &mut self,
        name: &str,
        object: u32,
        offset: usize,
        bytes: &[u8],
        append: bool,
        fsync: bool,
    ) -> io::Result<bool> {
        let Some(of) = self.model.objects.get(&object) else {
            return Ok(false);
        };
        let mut want = of.data.to_vec();
        let at_offset = if append { want.len() } else { offset };
        let end = at_offset + bytes.len();
        if want.len() < end {
            want.resize(end, 0);
        }
        for (to, from) in want.iter_mut().skip(at_offset).zip(bytes) {
            *to = *from;
        }
        let path = self.path(name);
        let m = self.home;
        let open = || OpenOptions::new().write(true).append(append).open(&path);
        let Some(mut file) = self
            .program
            .call(Class::Once, m, &format!("open {name}"), open)?
        else {
            return Ok(false);
        };
        let what = format!("write {name} {at_offset}+{}", bytes.len());
        let done = if append {
            self.program
                .call(Class::Append, m, &what, || file.write_all(bytes))?
        } else {
            let offset = u64::try_from(at_offset).map_err(io::Error::other)?;
            self.program.call(Class::Repeats, m, &what, || {
                file.write_all_at(bytes, offset)
            })?
        };
        let mut whole = done.is_some();
        if fsync && whole {
            whole = self
                .program
                .call(Class::Repeats, m, &format!("fsync {name}"), || {
                    file.sync_all()
                })?
                .is_some();
            self.program.count("fsync")?;
        }
        whole &= self
            .program
            .call(Class::Once, m, &format!("close {name}"), || close(file))?
            .is_some();
        if whole {
            if let Some(of) = self.model.objects.get_mut(&object) {
                of.data = Arc::new(want);
            }
        } else {
            self.settle_data(name, object, &want)?;
        }
        Ok(whole)
    }

    fn create(&mut self, folder: &str, len: usize) -> io::Result<Option<(String, u32)>> {
        let name = self.name_in(folder);
        let object = self.number();
        let mut after = self.model.clone();
        after.names.insert(name.clone(), Some(object));
        after.objects.insert(
            object,
            Object {
                data: Arc::default(),
                mode: 0o644,
            },
        );
        let path = self.path(&name);
        self.change("create", &[&name], after, move || {
            close(File::create_new(&path)?)
        })?;
        if !self.model.names.contains_key(&name) {
            return Ok(None);
        }
        if len > 0 {
            let bytes = pattern(self.stamp(object), 0, len);
            let fsync = self.program.rng.one_in(4);
            self.write(&name, object, 0, &bytes, false, fsync)?;
        }
        Ok(Some((name, object)))
    }

    /// A length of a small file, now and then of a few hundred KB.
    fn length(&mut self) -> usize {
        let most = *self.program.rng.pick(&[200, 5000, 70_000]).unwrap_or(&200);
        1 + self.program.rng.index(most)
    }

    /// What `name` is, from another mount: after an `fsync`, at once.
    fn elsewhere(&mut self, name: &str) -> io::Result<()> {
        let m = self.other();
        let path = self.root(m).join(name);
        let want = self.model.expect(name);
        let stop = self.program.flag("estale-stop").is_some();
        let mut stale = 0;
        let seen = self.program.step(&format!("m{m} look {name}"), || {
            past_stale(stop, &mut stale, || observe(&path))
        })?;
        self.stale(stale)?;
        expect_seen(&format!("{name} from mount {m}"), &seen, &want)?;
        self.program.count("seen_by_another_mount")
    }

    fn stale(&mut self, retried: u64) -> io::Result<()> {
        for _ in 0..retried {
            self.program.count("~estale_retried")?;
        }
        Ok(())
    }

    fn namespace(&mut self, cross: bool) -> io::Result<()> {
        let full = self.model.names.len() - self.model.files(true).len() >= self.load.names;
        let choice = self.program.rng.below(10);
        let touched = match choice {
            0 | 1 if !full => {
                let folder = self.folder();
                let len = self.length();
                let made = self.create(&folder, len)?;
                self.program.count("create")?;
                made.map(|(n, _)| n)
            }
            2 if !full => {
                let folder = self.folder();
                if folder.matches('/').count() > 2 {
                    return Ok(());
                }
                let name = self.name_in(&folder);
                let mut after = self.model.clone();
                after.names.insert(name.clone(), None);
                let path = self.path(&name);
                self.change("mkdir", &[&name], after, || fs::create_dir(&path))?;
                self.program.count("mkdir")?;
                Some(name)
            }
            3 => {
                let mut empty = self.model.folders();
                empty.retain(|f| {
                    !f.is_empty()
                        && !FIXED.contains(&f.as_str())
                        && self.model.listing(f).is_empty()
                });
                let Some(name) = self.program.rng.pick(&empty).cloned() else {
                    return Ok(());
                };
                let mut after = self.model.clone();
                after.names.remove(&name);
                let path = self.path(&name);
                self.change("rmdir", &[&name], after, || fs::remove_dir(&path))?;
                self.program.count("rmdir")?;
                Some(name)
            }
            4 | 5 => {
                let Some((from, object)) = self.file() else {
                    return Ok(());
                };
                let over = self.program.rng.one_in(2);
                let to = match self.file() {
                    Some((to, o)) if over && o != object => to,
                    _ => {
                        let folder = self.folder();
                        self.name_in(&folder)
                    }
                };
                let existed = self.model.names.contains_key(&to);
                let across = from.rsplit_once('/').map(|p| p.0) != to.rsplit_once('/').map(|p| p.0);
                let mut after = self.model.clone();
                after.names.remove(&from);
                after.names.insert(to.clone(), Some(object));
                let (a, b) = (self.path(&from), self.path(&to));
                self.change("rename", &[&from, &to], after, || fs::rename(&a, &b))?;
                self.program.count(if existed {
                    "rename_over"
                } else {
                    "rename_file"
                })?;
                if across {
                    self.program.count("rename_across")?;
                }
                if cross {
                    self.elsewhere(&from)?;
                }
                Some(to)
            }
            6 => {
                let mut folders = self.model.folders();
                folders.retain(|f| !f.is_empty() && !FIXED.contains(&f.as_str()));
                let Some(from) = self.program.rng.pick(&folders).cloned() else {
                    return Ok(());
                };
                let parent = self.folder();
                let under = format!("{from}/");
                if parent == from || parent.starts_with(&under) || parent.matches('/').count() > 2 {
                    return Ok(());
                }
                let to = self.name_in(&parent);
                let mut after = self.model.clone();
                let moved: Vec<String> = self
                    .model
                    .names
                    .keys()
                    .filter(|n| **n == from || n.starts_with(&under))
                    .cloned()
                    .collect();
                for name in &moved {
                    if let Some(of) = after.names.remove(name) {
                        let rest = name.strip_prefix(&from).unwrap_or_default();
                        after.names.insert(format!("{to}{rest}"), of);
                    }
                }
                let (a, b) = (self.path(&from), self.path(&to));
                self.change("rename folder", &[&from, &to], after, || fs::rename(&a, &b))?;
                self.program.count("rename_folder")?;
                Some(to)
            }
            7 if !full => {
                let Some((from, object)) = self.file() else {
                    return Ok(());
                };
                let folder = self.folder();
                let to = self.name_in(&folder);
                let mut after = self.model.clone();
                after.names.insert(to.clone(), Some(object));
                let (a, b) = (self.path(&from), self.path(&to));
                self.change("link", &[&from, &to], after, || fs::hard_link(&a, &b))?;
                self.program.count("hard_link")?;
                Some(to)
            }
            _ => {
                let Some((name, _)) = self.file() else {
                    return Ok(());
                };
                let mut after = self.model.clone();
                after.names.remove(&name);
                let path = self.path(&name);
                self.change("unlink", &[&name], after, || fs::remove_file(&path))?;
                self.program.count("unlink")?;
                Some(name)
            }
        };
        match touched {
            Some(name) if cross && self.program.rng.one_in(3) => self.elsewhere(&name),
            _ => Ok(()),
        }
    }

    fn data(&mut self, cross: bool) -> io::Result<()> {
        let Some((name, object)) = self.file() else {
            let len = self.length();
            self.create("a", len)?;
            return self.program.count("create");
        };
        let size = self.model.objects.get(&object).map_or(0, |o| o.data.len());
        let fsync = self.program.rng.one_in(3);
        let choice = self.program.rng.below(9);
        match choice {
            0 | 1 => {
                let offset = self.program.rng.index(size + 5000);
                let len = self.length();
                if self.model.bytes() + len > self.load.bytes {
                    return self.shrink(&name, object, fsync);
                }
                let at = u64::try_from(offset).map_err(io::Error::other)?;
                let bytes = pattern(self.stamp(object), at, len);
                self.write(&name, object, offset, &bytes, false, fsync)?;
                self.program.count("overwrite")?;
            }
            2 => {
                let len = self.length();
                if self.model.bytes() + len > self.load.bytes {
                    return self.shrink(&name, object, fsync);
                }
                let at = u64::try_from(size).map_err(io::Error::other)?;
                let bytes = pattern(self.stamp(object), at, len);
                self.write(&name, object, 0, &bytes, true, fsync)?;
                self.program.count("append")?;
            }
            3 => return self.shrink(&name, object, fsync),
            4 => {
                let mode = *self
                    .program
                    .rng
                    .pick(&[0o600, 0o644, 0o755, 0o640])
                    .unwrap_or(&0o644);
                let mut after = self.model.clone();
                if let Some(of) = after.objects.get_mut(&object) {
                    of.mode = mode;
                }
                let path = self.path(&name);
                self.change("chmod", &[&name], after, || {
                    fs::set_permissions(&path, Permissions::from_mode(mode))
                })?;
                self.program.count("chmod")?;
            }
            5 => self.mapped_write(&name, object)?,
            6 => self.mapped_read(&name, object)?,
            7 => {
                let want = self.model.expect(&name);
                let path = self.path(&name);
                let Seen::File(data, mode, links) = &want else {
                    return Ok(());
                };
                let what = format!("stat {name}");
                let m = self.home;
                if let Some(meta) = self
                    .program
                    .call(Class::Repeats, m, &what, || fs::symlink_metadata(&path))?
                {
                    let seen = (meta.len(), meta.mode() & 0o7777, meta.nlink());
                    let want = (u64::try_from(data.len()).unwrap_or(0), *mode, *links);
                    check(seen == want, || {
                        format!("WRONG ATTRIBUTES {name}: {seen:?} expected {want:?}")
                    })?;
                }
                self.program.count("stat")?;
            }
            _ => {
                let want = self.model.expect(&name);
                let path = self.path(&name);
                let seen = self
                    .program
                    .step(&format!("read {name}"), || observe(&path))?;
                expect_seen(&name, &seen, &want)?;
                self.program.count("read")?;
            }
        }
        if cross && fsync {
            self.elsewhere(&name)?;
        }
        Ok(())
    }

    fn shrink(&mut self, name: &str, object: u32, fsync: bool) -> io::Result<()> {
        let Some(of) = self.model.objects.get(&object) else {
            return Ok(());
        };
        let len = self.program.rng.index(of.data.len().min(100_000) + 1);
        let mut after = self.model.clone();
        if let Some(of) = after.objects.get_mut(&object) {
            let mut data = of.data.to_vec();
            data.resize(len, 0);
            of.data = Arc::new(data);
        }
        let path = self.path(name);
        let len = u64::try_from(len).map_err(io::Error::other)?;
        self.change("truncate", &[name], after, || {
            let file = OpenOptions::new().write(true).open(&path)?;
            file.set_len(len)?;
            if fsync {
                file.sync_all()?;
            }
            close(file)
        })?;
        self.program.count("truncate")
    }

    fn mapped_write(&mut self, name: &str, object: u32) -> io::Result<()> {
        let size = self.model.objects.get(&object).map_or(0, |o| o.data.len());
        if size == 0 {
            return Ok(());
        }
        let offset = self.program.rng.index(size);
        let len = 1 + self.program.rng.index((size - offset).min(65_536));
        let at_offset = u64::try_from(offset).map_err(io::Error::other)?;
        let bytes = pattern(self.stamp(object), at_offset, len);
        let mut want = self
            .model
            .objects
            .get(&object)
            .map_or_else(Vec::new, |o| o.data.to_vec());
        for (to, from) in want.iter_mut().skip(offset).zip(&bytes) {
            *to = *from;
        }
        let path = self.path(name);
        let m = self.home;
        let helper = &mut self.helper;
        let done = self
            .program
            .call(Class::Once, m, &format!("mmap write {name}"), || {
                helper.map_write(&path, offset, &bytes)
            })?;
        if done.is_some() {
            if let Some(of) = self.model.objects.get_mut(&object) {
                of.data = Arc::new(want);
            }
        } else {
            self.settle_data(name, object, &want)?;
        }
        self.program.count("mmap_write")
    }

    fn mapped_read(&mut self, name: &str, object: u32) -> io::Result<()> {
        let Some(of) = self.model.objects.get(&object) else {
            return Ok(());
        };
        let data = of.data.clone();
        if data.is_empty() {
            return Ok(());
        }
        let path = self.path(name);
        let m = self.home;
        let helper = &mut self.helper;
        if let Some(seen) =
            self.program
                .call(Class::Once, m, &format!("mmap read {name}"), || {
                    helper.map_read(&path)
                })?
        {
            same(&format!("{name} mapped"), &seen, &data)?;
        }
        self.program.count("mmap_read")
    }

    fn unlinked(&mut self) -> io::Result<()> {
        let m = self.home;
        if self.unlinked.len() < 3 && (self.unlinked.is_empty() || self.program.rng.one_in(5)) {
            let len = self.length();
            let Some((name, object)) = self.create("b", len)? else {
                return Ok(());
            };
            let data = self.model.objects.get(&object).map(|o| o.data.to_vec());
            let data = data.unwrap_or_default();
            let path = self.path(&name);
            let open = || OpenOptions::new().read(true).write(true).open(&path);
            let Some(file) = self
                .program
                .call(Class::Once, m, &format!("open {name}"), open)?
            else {
                return Ok(());
            };
            let since = now_ms();
            let mut after = self.model.clone();
            after.names.remove(&name);
            self.change("unlink open", &[&name], after, || fs::remove_file(&path))?;
            if !self.model.names.contains_key(&name) {
                self.unlinked.push(Unlinked {
                    file,
                    data,
                    since,
                    object,
                });
                self.program.count("open_unlinked")?;
            }
            return Ok(());
        }
        let i = self.program.rng.index(self.unlinked.len());
        if i >= self.unlinked.len() {
            return Ok(());
        }
        let mut held = self.unlinked.swap_remove(i);
        let since = Some(held.since);
        let kept = match self.program.rng.below(4) {
            0 => {
                let offset = self.program.rng.index(held.data.len() + 100);
                let len = self.length();
                let at_offset = u64::try_from(offset).map_err(io::Error::other)?;
                let bytes = pattern(self.stamp(held.object), at_offset, len);
                if held.data.len() < offset + len {
                    held.data.resize(offset + len, 0);
                }
                for (to, from) in held.data.iter_mut().skip(offset).zip(&bytes) {
                    *to = *from;
                }
                let done = self.program.call_unnamed(
                    Class::Repeats,
                    m,
                    since,
                    "write of an unlinked file",
                    || held.file.write_all_at(&bytes, at_offset),
                )?;
                self.program.count("unlinked_write")?;
                done.is_some()
            }
            1 | 2 => {
                let mut seen = vec![0; held.data.len()];
                let done = self.program.call_unnamed(
                    Class::Repeats,
                    m,
                    since,
                    "read of an unlinked file",
                    || held.file.read_exact_at(&mut seen, 0),
                )?;
                if done.is_some() {
                    same("an unlinked file", &seen, &held.data)?;
                }
                self.program.count("unlinked_read")?;
                done.is_some()
            }
            _ => {
                let file = held.file;
                self.program.call_unnamed(
                    Class::Once,
                    m,
                    since,
                    "close of an unlinked file",
                    || close(file),
                )?;
                return Ok(());
            }
        };
        if kept {
            self.unlinked.push(held);
        }
        Ok(())
    }

    fn big(&mut self, cross: bool) -> io::Result<()> {
        let name = "a/big";
        let object = match self.model.names.get(name) {
            Some(Some(object)) => *object,
            _ => {
                let object = self.number();
                let mut after = self.model.clone();
                after.names.insert(name.into(), Some(object));
                after.objects.insert(
                    object,
                    Object {
                        data: Arc::default(),
                        mode: 0o644,
                    },
                );
                let path = self.path(name);
                self.change("create", &[name], after, || close(File::create(&path)?))?;
                return Ok(());
            }
        };
        let size = self.model.objects.get(&object).map_or(0, |o| o.data.len());
        if self.program.rng.one_in(8) || self.model.bytes() > self.load.bytes {
            return self.shrink(name, object, true);
        }
        let big = self.load.big;
        let len = (1 << 16) + self.program.rng.index(big / 4);
        let offset = self.program.rng.index(size.min(big - len) + 1);
        let at_offset = u64::try_from(offset).map_err(io::Error::other)?;
        let bytes = pattern(self.stamp(object), at_offset, len);
        let fsync = self.program.rng.one_in(2);
        self.write(name, object, offset, &bytes, false, fsync)?;
        self.program.count("big_write")?;
        if cross && fsync {
            self.elsewhere(name)?;
        }
        Ok(())
    }

    fn many(&mut self, cross: bool) -> io::Result<()> {
        let there = self.model.files(true);
        match self.program.rng.below(5) {
            0 | 1 if there.len() < self.load.many => {
                for _ in 0..40 {
                    let len = 1 + self.program.rng.index(300);
                    self.create("many", len)?;
                    self.program.count("many_create")?;
                }
            }
            2 => {
                for name in there.iter().take(30) {
                    let mut after = self.model.clone();
                    after.names.remove(name);
                    let path = self.path(name);
                    self.change("unlink", &[name], after, || fs::remove_file(&path))?;
                    self.program.count("many_remove")?;
                }
            }
            _ => {
                let m = if cross { self.other() } else { self.home };
                let path = self.root(m).join("many");
                let seen = self.program.step(&format!("m{m} list many"), || {
                    let names = fs::read_dir(&path)?
                        .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
                        .collect::<io::Result<Vec<_>>>()?;
                    Ok(names)
                })?;
                listed("many", &seen, &self.model.listing("many"))?;
                self.program.count("many_list")?;
                self.program.count("readdir")?;
            }
        }
        Ok(())
    }

    fn readdir(&mut self) -> io::Result<()> {
        let folder = self.folder();
        let path = self.path(&folder);
        let m = self.home;
        let list = || {
            fs::read_dir(&path)?
                .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
                .collect::<io::Result<Vec<_>>>()
        };
        if let Some(seen) = self
            .program
            .call(Class::Repeats, m, &format!("list {folder}"), list)?
        {
            listed(&folder, &seen, &self.model.listing(&folder))?;
        }
        self.program.count("readdir")
    }

    /// The whole folder, through its own mount, through another and on the
    /// server's disk.
    fn compare(&mut self) -> io::Result<()> {
        let other = self.other();
        let stop = self.program.flag("estale-stop").is_some();
        for m in [self.home, other] {
            let root = self.root(m);
            let model = &self.model;
            let mut stale = 0;
            self.program
                .step(&format!("m{m} compare all"), || {
                    past_stale(stop || m == self.home, &mut stale, || {
                        tree_is(&root, model, false)
                    })
                })
                .map_err(|e| fail(format!("{e} (through mount {m})")))?;
            self.stale(stale)?;
        }
        let root = self
            .program
            .run
            .served()
            .join(format!("p{}", self.program.id));
        let began = now_ms();
        loop {
            let model = &self.model;
            let done = self
                .program
                .step("compare server", || tree_is(&root, model, true));
            match done {
                Ok(()) => return self.program.count("full_compare"),
                Err(e) if now_ms() > began + LAG_MS => {
                    return Err(fail(format!("{e} (the server's disk, {LAG_MS} ms on)")));
                }
                Err(_) => sleep_ms(500),
            }
        }
    }
}

/// A look through a mount at what another one changes, made again when it says
/// ESTALE, unless `stop`. Linux says so when it must move a folder in its cache
/// and a rename between folders on the same mount holds the lock it only tries
/// for: `verify/soak/repro.py`. Nothing else is made again, and nothing else
/// may say it.
fn past_stale<T>(
    stop: bool,
    retried: &mut u64,
    mut look: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    let mut tries = 0;
    loop {
        match look() {
            Err(e) if !stop && e.kind() == io::ErrorKind::StaleNetworkFileHandle && tries < 100 => {
                tries += 1;
                *retried += 1;
                sleep_ms(20);
            }
            done => return done,
        }
    }
}

fn listed(folder: &str, seen: &[String], want: &BTreeSet<String>) -> io::Result<()> {
    let set: BTreeSet<String> = seen.iter().cloned().collect();
    let missing: Vec<&String> = want.difference(&set).take(5).collect();
    let extra: Vec<&String> = set.difference(want).take(5).collect();
    check(set == *want && set.len() == seen.len(), || {
        format!(
            "WRONG LISTING {folder:?}: {} names, {} listed, expected {}; missing {missing:?}, extra {extra:?}",
            set.len(),
            seen.len(),
            want.len()
        )
    })
}

fn tree_is(root: &Path, model: &Model, served: bool) -> io::Result<()> {
    for folder in model.folders() {
        let path = root.join(&folder);
        let mut seen = Vec::new();
        for entry in fs::read_dir(&path).map_err(at(&path))? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if !(served && name.starts_with(STAGED)) {
                seen.push(name);
            }
        }
        listed(&folder, &seen, &model.listing(&folder))?;
    }
    for name in model.names.keys() {
        expect_seen(name, &observe(&root.join(name))?, &model.expect(name))?;
    }
    Ok(())
}

/// Run until told to stop.
pub(crate) fn run(program: Program, home: usize, load: Load) -> io::Result<()> {
    let helper = Helper::new(&program.run, program.id)?;
    let mut files = Files {
        program,
        load,
        home,
        model: Model::default(),
        unlinked: Vec::new(),
        helper,
        next: 0,
        version: 0,
    };
    let root = files.root(home);
    fs::create_dir(&root).map_err(at(&root))?;
    for folder in FIXED {
        fs::create_dir(root.join(folder))?;
        files.model.names.insert(folder.into(), None);
    }
    let mut phase = 0;
    let mut until = 0;
    loop {
        if files.program.flag("pause").is_some() {
            for held in std::mem::take(&mut files.unlinked) {
                let since = Some(held.since);
                let file = held.file;
                files.program.call_unnamed(
                    Class::Once,
                    home,
                    since,
                    "close of an unlinked file",
                    || close(file),
                )?;
            }
            files.compare()?;
            if files.program.flag("stop").is_some() {
                return files.program.finish();
            }
            files.program.held("pause", "paused")?;
        }
        if files.program.flag("idle").is_some() {
            // Unlinked files stay open across it.
            files.program.held("idle", "idling")?;
        }
        if now_ms() > until {
            // The mix changes. In the last kind nobody else looks, so that the
            // folders stay lent long enough to be worked in.
            phase = files.program.rng.below(6);
            until = now_ms() + 5_000 + files.program.rng.below(25_000);
        }
        // Alone on a lent mount: everything it does stays in one folder at a
        // time, and another mount seldom looks, so that the folder stays lent
        // and is worked in.
        let alone = home >= BUSY;
        let cross = phase != 5 && files.program.rng.one_in(if alone { 40 } else { 4 });
        let choice = files.program.rng.below(20);
        if alone {
            match choice {
                0 => files.readdir()?,
                1..=5 => files.data(cross)?,
                _ => files.many(cross)?,
            }
            files.program.pace(1);
            continue;
        }
        match (phase, choice) {
            (_, 0) => files.readdir()?,
            (_, 1) => files.unlinked()?,
            (1, _) | (_, 2..=5) => files.data(cross)?,
            (2, 6..=9) => files.big(cross)?,
            (3, 6..=15) => files.many(cross)?,
            (4, 6..=15) => files.unlinked()?,
            (_, 6) => files.big(cross)?,
            (_, 7) => files.many(cross)?,
            _ => files.namespace(cross)?,
        }
        files.program.pace(1);
    }
}

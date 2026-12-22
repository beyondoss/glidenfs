//! READDIR (RFC 8881 §18.23): the listing is read under a shared claim on the
//! directory.
//! Wire cookies are ordinals; where the last page stopped is kept so that the
//! next one need not scan from the start.
use super::*;
use crate::nfs::Budget;
use crate::status::{BAD_COOKIE, DELAY, NOENT, NOT_SAME, SERVERFAULT, STALE, TOOSMALL};
use attrs::{RDATTR_ERROR, bitmap};
use execute::Pinned;
use stat::Stat;
use std::os::unix::ffi::OsStrExt;

/// The attributes READDIR treats on its own (RFC 8881 Table 4).
const CHANGE: u128 = Attribute::Change.bit();
const FILEHANDLE: u128 = Attribute::Filehandle.bit();

/// The directory being listed.
struct Listed<'a> {
    pin: &'a File,
    mount: u64,
}

/// A listing about to be made: `dir` is `None` for the pseudo-root.
struct Listing {
    dir: Option<(ObjectId, Arc<data::Descriptor>)>,
    change: u64,
    saved: Option<Box<Checkpoint>>,
    anchor: Option<Vec<u8>>,
}

/// Directories whose stopping place is kept.
const LISTINGS: usize = 1024;

/// Where each directory's last page stopped.
#[derive(Default)]
pub(super) struct Listings(HashMap<ObjectId, Box<Checkpoint>>);

impl Listings {
    fn take(&mut self, dir: ObjectId) -> Option<Box<Checkpoint>> {
        self.0.remove(&dir)
    }

    fn keep(&mut self, dir: ObjectId, point: Option<Box<Checkpoint>>) {
        let Some(point) = point else { return };
        // A listing that lost its place restarts from a stale verifier with
        // NOT_SAME, or rescans.
        if self.0.len() >= LISTINGS
            && !self.0.contains_key(&dir)
            && let Some(other) = self.0.keys().next().copied()
        {
            self.0.remove(&other);
        }
        self.0.insert(dir, point);
    }
}

// Wire cookies stay ordinal. Never use a client value as a kernel offset.
// Only a matching continuation on an unchanged directory may skip a scan.
struct Checkpoint {
    change: u64,
    cookie: u64,
    position: u64,
    // The first omitted name, and the last returned one (entry cookie - 1).
    next: Box<[u8]>,
    last: Box<[u8]>,
}

impl Checkpoint {
    fn resume(&self, who: &ForCaller<'_>, dir: &File) -> Option<(fs::Dir, fs::DirEntry)> {
        let file = disk::caller::list(who, dir).ok()?;
        fs::seek(&file, fs::SeekFrom::Start(self.position)).ok()?;
        let mut dir = fs::Dir::new(file).ok()?;
        let entry = dir.next()?.ok()?;
        // Hash collisions can make an offset ambiguous. Validate the
        // first omitted name before trusting this position.
        (entry.file_name().to_bytes() == self.next.as_ref()).then_some((dir, entry))
    }
}

// RFC 8881 §18.23.3 "SHOULD NOT" invalidate a cookie when the directory is
// modified. A continuation whose verifier is stale is still exact when it is
// the cookie this server last issued: that cookie ends at `last`, so
// re-finding `last` in the current listing and renumbering after it returns
// every entry that follows it once. A vanished `last` is NFS4ERR_NOT_SAME.
fn rebase(saved: &Option<Box<Checkpoint>>, cookie: u64) -> Option<&[u8]> {
    saved
        .as_deref()
        .filter(|point| point.cookie == cookie)
        .map(|point| point.last.as_ref())
}

// A stale verifier is not fatal when this cookie is the one this server last
// issued for the directory (see `rebase`): the bytes to resume after, or
// `NOT_SAME` when they are gone. A current verifier resumes by cookie alone.
fn resume_anchor(
    saved: Option<&Option<Box<Checkpoint>>>,
    cookie: u64,
    stale: bool,
) -> Result<Option<Vec<u8>>> {
    if cookie == 0 || !stale {
        return Ok(None);
    }
    let anchor = saved
        .and_then(|saved| rebase(saved, cookie))
        .ok_or(NOT_SAME)?;
    Ok(Some(anchor.to_vec()))
}

/// Where the kernel resumes after `entry`, when it says so.
fn entry_position(entry: &fs::DirEntry) -> Option<u64> {
    #[cfg(test)]
    if zero_offsets::armed() {
        return Some(0);
    }
    u64::try_from(entry.offset()).ok()
}

/// Test seam: every entry's offset reads as 0, as a hashed directory may issue.
#[cfg(test)]
pub(crate) mod zero_offsets {
    use std::cell::Cell;
    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
    }
    pub(super) fn armed() -> bool {
        ARMED.with(Cell::get)
    }
    /// Disarms the calling thread's seam when dropped.
    #[must_use]
    pub(crate) struct Armed;
    impl Drop for Armed {
        fn drop(&mut self) {
            ARMED.with(|a| a.set(false));
        }
    }
    pub(crate) fn arm() -> Armed {
        ARMED.with(|a| a.set(true));
        Armed
    }
}

fn enumerate(
    who: &ForCaller<'_>,
    parent: &File,
    saved: &mut Option<Box<Checkpoint>>,
    change: u64,
    mut cookie: u64,
    anchor: Option<&[u8]>,
    mut visit: impl FnMut(u64, &[u8]) -> Result<bool>,
) -> Result<bool> {
    let resumed;
    let (entries, pending, mut ordinal, mut position, mut prev) = if let Some(point) = saved.take()
        && point.change == change
        && point.cookie == cookie
        && let Some((dir, next)) = point.resume(who, parent)
    {
        resumed = true;
        (
            dir,
            Some(Ok(next)),
            cookie,
            Some(point.position),
            point.last.to_vec(),
        )
    } else {
        resumed = false;
        (
            fs::Dir::new(disk::caller::list(who, parent)?)?,
            None,
            2,
            None,
            Vec::new(),
        )
    };
    // Anchored: skip every entry up to and including the last returned name.
    let mut found = resumed || anchor.is_none();
    for entry in pending.into_iter().chain(entries) {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if !matches!(name, b"." | b"..") && !private(name) {
            let at_anchor = !found && anchor == Some(name);
            if at_anchor {
                found = true;
                cookie = ordinal + 1;
            }
            if found && !at_anchor && ordinal >= cookie && !visit(ordinal + 1, name)? {
                // Zero is an offset like any other (a hashed directory can
                // issue it); only an offset never read or unrepresentable
                // keeps no checkpoint. `resume` checks the name either way.
                if let Some(position) = position {
                    *saved = Some(Box::new(Checkpoint {
                        change,
                        cookie: ordinal,
                        position,
                        next: name.into(),
                        last: prev.into(),
                    }));
                }
                return Ok(false);
            }
            ordinal += 1;
            prev.clear();
            prev.extend_from_slice(name);
        }
        position = entry_position(&entry);
    }
    if !found {
        return Err(NOT_SAME);
    }
    if cookie > ordinal {
        return Err(BAD_COOKIE);
    }
    Ok(true)
}

impl Files<'_> {
    // One READDIR entry's attributes, read by name. An entry whose handle is
    // asked for is pinned instead, so that the handle and the attributes are
    // of one object, and comes back with the span to patch once it fits.
    fn entry_attrs(
        &self,
        dir: Option<&Listed<'_>>,
        name: &[u8],
        attrs: u128,
        out: &mut Output,
    ) -> Result<Option<(Pinned, std::ops::Range<usize>)>> {
        if attrs == 0 {
            out.words(&[0, 0]);
            return Ok(None);
        }
        let Some(dir) = dir else {
            self.encode(Handle::Real(self.volume.root.id), attrs, out)?;
            return Ok(None);
        };
        // Leave unknown children unpinned until their entry fits.
        let entry = durable::fault::hit(durable::fault::Point::ReaddirEntry)
            .map_err(|e| Volume::not_across_mounts(Status::from(e)))
            .and_then(|()| {
                if attrs & FILEHANDLE == 0 {
                    Ok((None, self.named_snapshot(dir, name, attrs & CHANGE != 0)?))
                } else {
                    let looked = disk::caller::lookup(&self.caller(), dir.pin, name, None)?;
                    let pinned = self.volume.identify(looked)?;
                    let snapshot = self.pinned_snapshot(&pinned, attrs & CHANGE != 0)?;
                    Ok((Some(pinned), snapshot))
                }
            });
        match entry {
            Ok((pinned, snapshot)) => Ok(self
                .encode_metadata(snapshot, false, None, attrs, out)?
                .and_then(|range| pinned.map(|pinned| (pinned, range)))),
            // The entry was removed after the directory was listed: it is
            // no longer in the directory, so the caller leaves it out.
            Err(NOENT) => Err(NOENT),
            // RFC 8881 §18.23.3: a per-entry failure is reported in
            // rdattr_error when the client asked for it; otherwise the
            // whole READDIR fails.
            Err(Status(code)) if attrs & RDATTR_ERROR != 0 => {
                bitmap(out, RDATTR_ERROR)?;
                out.word(4);
                out.word(code);
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// A status by name, with the change value that speaks for it. An object
    /// this instance never changed reports the seed, and the status read
    /// before asking is its own; any other is read again under its value.
    fn named_snapshot(&self, dir: &Listed<'_>, name: &[u8], change: bool) -> Result<(Stat, u64)> {
        let seed = self.volume.change_seed;
        let who = self.caller();
        let first = stat::named(&who, dir.pin, dir.mount, name)?;
        if !change {
            return Ok((first.stat, seed));
        }
        let path = Path::new(std::ffi::OsStr::from_bytes(name));
        let id =
            recovery::object_id_at(&self.volume.identity_key, dir.pin, path, 0, first.created)?;
        let id = ObjectId::new(&id).ok_or(SERVERFAULT)?;
        let mut first = Some(first.stat);
        let (value, stat) = self.core.settled_from(id, seed, || match first.take() {
            Some(stat) => Ok(stat),
            None => Ok(stat::named(&who, dir.pin, dir.mount, name)?.stat),
        })?;
        Ok((stat, value))
    }

    fn pinned_snapshot(&self, pinned: &Pinned, change: bool) -> Result<(Stat, u64)> {
        let seed = self.volume.change_seed;
        let mut first = Some(Stat::from(&pinned.metadata));
        if !change {
            return Ok((Stat::from(&pinned.metadata), seed));
        }
        let (value, stat) = self
            .core
            .settled_from(pinned.id, seed, || match first.take() {
                Some(stat) => Ok(stat),
                None => Ok(Stat::from(&Volume::metadata(&pinned.file)?)),
            })?;
        Ok((stat, value))
    }

    // Write the handle of an entry that fit into its span.
    fn pin_entry(
        &self,
        pinned: Pinned,
        range: std::ops::Range<usize>,
        dir: ObjectId,
        name: &[u8],
        out: &mut Output,
    ) -> Result<()> {
        let id = pinned.id;
        let view = self.view(dir)?;
        match self.admit(dir, &view, name, pinned) {
            // A name went away under the listing: the handle still resolves
            // by its route if the entry is there.
            Ok(()) | Err(DELAY) => {}
            Err(e) => return Err(e),
        }
        let bytes = out.0.get_mut(range).ok_or(BAD_XDR)?;
        if id.len() != bytes.len() {
            return Err(BAD_XDR);
        }
        bytes.copy_from_slice(&id);
        Ok(())
    }

    /// The directory to list, its change value, and where a listing from
    /// `cookie` picks up.
    fn resume(&self, cookie: u64, verifier: u64) -> Result<Listing> {
        let dir = match *self.handle()? {
            Handle::Pseudo => None,
            Handle::Real(id) => {
                let view = self.view(id)?;
                if view.kind != ObjectKind::Directory {
                    return Err(crate::status::NOTDIR);
                }
                Some((id, view.pin))
            }
        };
        let change = dir.as_ref().map_or(0, |(id, _)| self.core.change_of(*id));
        if matches!(cookie, 1 | 2) {
            return Err(BAD_COOKIE);
        }
        let mut saved = match &dir {
            Some((id, _)) => lock(&self.volume.listings)?.take(*id),
            None => None,
        };
        let anchor = resume_anchor(Some(&saved), cookie, verifier != change);
        if anchor.is_err()
            && let Some((id, _)) = &dir
        {
            lock(&self.volume.listings)?.keep(*id, saved.take());
        }
        Ok(Listing {
            dir,
            change,
            saved,
            anchor: anchor?,
        })
    }

    /// The listing of a real directory runs under State's shared claim on
    /// it, so the verifier and the entries are of one state of the directory.
    pub(super) fn list(
        &self,
        args: &args::ReaddirArgs<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let dir = match *self.handle()? {
            Handle::Pseudo => return self.list_held(args, out, budget),
            Handle::Real(id) => id,
        };
        self.view(dir)?;
        self.run(Op::List { dir }, |_| {
            self.list_held(args, out, budget)?;
            Ok(Done::Ok)
        })?;
        Ok(())
    }

    fn list_held(
        &self,
        args: &args::ReaddirArgs<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let (cookie, verifier) = (args.cookie, args.verifier);
        let max = args.max as usize;
        let attrs = args.attrs.readable()?;
        let start = out.0.len();
        let channel = budget.available();
        // READDIR4resok always includes a cookie verifier, terminator and EOF.
        if max < 16 {
            return Err(TOOSMALL);
        }
        let Listing {
            dir,
            change,
            mut saved,
            anchor,
        } = self.resume(cookie, verifier)?;
        let mount = match &dir {
            Some((_, pin)) => stat::mount_of(pin)?,
            None => 0,
        };
        out.quad(change);
        let mut used = 0;
        let mut visit = |index, name: &[u8]| -> Result<bool> {
            let offset = out.0.len();
            out.word(1);
            out.quad(index);
            out.opaque(name)?;
            let listed = dir.as_ref().map(|(_, pin)| Listed { pin, mount });
            let issue = match self.entry_attrs(listed.as_ref(), name, attrs, out) {
                Ok(issue) => issue,
                // RFC 8881 §18.23.3: the reply lists the directory's entries;
                // one removed since the listing is not an entry of it.
                Err(NOENT) => {
                    out.0.truncate(offset);
                    return Ok(true);
                }
                Err(e) => return Err(e),
            };
            let size = out.0.len() + 8 - start;
            if size > max || size > channel {
                out.0.truncate(offset);
                if used == 0 {
                    if size > max {
                        return Err(TOOSMALL);
                    }
                    budget.check(size)?;
                }
                return Ok(false);
            }
            if let Some((pinned, range)) = issue {
                let (id, _) = dir.as_ref().ok_or(STALE)?;
                self.pin_entry(pinned, range, *id, name, out)?;
            }
            used += 1;
            Ok(true)
        };
        let eof = match &dir {
            Some((id, pin)) => {
                let listed = enumerate(
                    &self.caller(),
                    pin,
                    &mut saved,
                    change,
                    cookie,
                    anchor.as_deref(),
                    visit,
                );
                lock(&self.volume.listings)?.keep(*id, saved);
                listed?
            }
            None if cookie == 0 => visit(3, b"v000")?,
            None if cookie == 3 => true,
            None => return Err(BAD_COOKIE),
        };
        out.words(&[0, u32::from(eof)]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ids::ClientId, volume::tests::Served};
    use attrs::mask;
    #[test]
    fn metadata_scans_keep_only_handles_the_client_requested() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("glidenfs-scan-{:x}", u64::from_be_bytes(random()?)));
        std::fs::create_dir(&root)?;
        let run = || -> Result<()> {
            for n in 0..128 {
                std::fs::write(root.join(n.to_string()), b"x")?;
            }
            std::os::unix::fs::symlink("0", root.join("link"))?;
            let volume = Served::new(&root)?;
            let mut ops = volume.compound(ClientId(1));
            for bits in [(1 << 1) | (1 << 4), 1 << 19] {
                ops.set(Handle::Real(volume.root_id()));
                let mut req = Output::default();
                req.words(&[0, 0, 0, 0, 65536, 65536, 1, bits]);
                let mut out = Output::default();
                ops.operation(26, &mut Input(&req.0), &mut out, Budget::UNLIMITED)?;
                let mut x = Input(&out.0);
                x.quad()?;
                let mut entries = 0;
                while x.boolean()? {
                    x.quad()?;
                    let name = x.opaque(255)?;
                    assert_eq!(mask(&mut x)?, u128::from(bits));
                    let payload = x.opaque(1024)?;
                    let mut attr = Input(payload);
                    if bits == 1 << 19 {
                        let fh = attr.opaque(128)?;
                        assert!(volume.compound(ClientId(1)).open_handle(fh).is_ok());
                    } else {
                        assert_eq!(attr.word()?, if name == b"link" { 5 } else { 1 });
                        assert_eq!(attr.quad()?, 1);
                    }
                    attr.end()?;
                    entries += 1;
                }
                assert_eq!(entries, 129);
                assert!(x.boolean()?);
                x.end()?;
                assert_eq!(
                    volume
                        .export
                        .core
                        .state_for_test(|state| state.resident_for_test()),
                    if bits == 1 << 19 { 130 } else { 1 }
                );
            }
            Ok(())
        };
        let result = run();
        std::fs::remove_dir_all(root)?;
        result
    }

    fn paginated_listing(volume: &Served, count: usize, max: u32) -> Result<usize> {
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root_id()));
        let mut cookie = 0;
        let mut verifier = 0;
        let mut seen = std::collections::HashSet::with_capacity(count);
        let mut cookies = std::collections::HashSet::with_capacity(count);
        for page in 1..=count + 1 {
            let mut request = Output::default();
            request.quad(cookie);
            request.quad(verifier);
            request.words(&[max, max, 0]);
            let mut out = Output::default();
            ops.operation(26, &mut Input(&request.0), &mut out, Budget::UNLIMITED)?;
            assert!(out.0.len() <= max as usize);
            let mut x = Input(&out.0);
            let change = x.quad()?;
            if cookie != 0 {
                assert_eq!(change, verifier);
            }
            verifier = change;
            let before = seen.len();
            while x.boolean()? {
                cookie = x.quad()?;
                assert!(cookie >= 3 && cookies.insert(cookie));
                let name = x.opaque(255)?;
                assert!(seen.insert(name.to_vec()));
                assert_eq!(mask(&mut x)?, 0);
                assert!(x.opaque(0)?.is_empty());
            }
            let eof = x.boolean()?;
            x.end()?;
            if eof {
                assert_eq!(seen.len(), count);
                for n in 0..count {
                    assert!(seen.contains(format!("{n:08}").as_bytes()));
                }
                return Ok(page);
            }
            assert!(seen.len() > before);
        }
        Err(BAD_XDR)
    }

    fn listing_trial(count: usize, max: u32, repeats: usize) -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "glidenfs-pages-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&root)?;
        let run = || -> Result<()> {
            for n in 0..count {
                File::create_new(root.join(format!("{n:08}")))?;
            }
            let volume = Served::new(&root)?;
            for _ in 0..repeats {
                let start = std::time::Instant::now();
                let pages = paginated_listing(&volume, count, max)?;
                eprintln!(
                    "entries={count} max={max} pages={pages} us={}",
                    start.elapsed().as_micros()
                );
            }
            assert_eq!(
                volume
                    .export
                    .core
                    .state_for_test(|state| state.resident_for_test()),
                1
            );
            Ok(())
        };
        let result = run();
        std::fs::remove_dir_all(root)?;
        result
    }

    #[test]
    fn readdir_returns_every_name_once_across_tiny_pages() -> Result<()> {
        listing_trial(97, 48, 1)
    }

    #[test]
    #[ignore = "local release paginated READDIR timing"]
    fn readdir_page_cost() -> Result<()> {
        for count in [1024, 4096, 16384] {
            listing_trial(count, 4096, 5)?;
        }
        Ok(())
    }

    #[test]
    fn readdir_distinguishes_stale_verifiers_and_invalid_cookies() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "glidenfs-cookie-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&root)?;
        let run = || -> Result<()> {
            let volume = Served::new(&root)?;
            let mut ops = volume.compound(ClientId(1));
            ops.set(Handle::Real(volume.root_id()));
            let current = volume.change(volume.root_id());
            let mut list = |cookie, verifier| {
                let mut req = Output::default();
                req.quad(cookie);
                req.quad(verifier);
                req.words(&[4096, 4096, 0]);
                ops.operation(
                    26,
                    &mut Input(&req.0),
                    &mut Output::default(),
                    Budget::UNLIMITED,
                )
            };
            // RFC 8881 §18.23.3: cookieverf "should be" 0 when cookie is 0, and
            // BAD_COOKIE is for an invalid cookie; cookie 0 is always valid, so a
            // nonzero verifier with it starts a fresh listing and is not an error.
            list(0, 0)?;
            for verifier in [1, current, current.wrapping_add(1), u64::MAX] {
                list(0, verifier)?;
            }
            for bad in [1, 2, u64::MAX] {
                assert_eq!(list(bad, current), Err(BAD_COOKIE));
            }
            assert_eq!(list(3, current.wrapping_add(1)), Err(NOT_SAME));
            Ok(())
        };
        let result = run();
        std::fs::remove_dir_all(root)?;
        result
    }

    #[test]
    fn readdir_checks_the_name_at_a_saved_offset_before_using_it() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("glidenfs-hint-{:x}", u64::from_be_bytes(random()?)));
        std::fs::create_dir(&root)?;
        let run = || -> Result<()> {
            for name in ["x", "y", "z"] {
                File::create_new(root.join(name))?;
            }
            let volume = Served::new(&root)?;
            let change = volume.change(volume.root_id());
            let root = &volume.export.volume.root.file;
            let mut point = None;
            let mut names = Vec::new();
            let who = ForCaller::new(volume.own());
            assert!(enumerate(
                &who,
                root,
                &mut point,
                change,
                0,
                None,
                |cookie, name| {
                    names.push((cookie, name.to_vec()));
                    Ok(true)
                }
            )?);
            assert_eq!(names.len(), 3);
            // A directory position can resolve to an earlier name after seek.
            let [(cookie, _), (_, second), ..] = names.as_slice() else {
                return Err(BAD_XDR);
            };
            for position in [0, u64::MAX] {
                point = Some(Box::new(Checkpoint {
                    change,
                    cookie: *cookie,
                    position,
                    next: second.clone().into(),
                    last: Box::default(),
                }));
                let mut actual = Vec::new();
                assert!(enumerate(
                    &who,
                    root,
                    &mut point,
                    change,
                    *cookie,
                    None,
                    |cookie, name| {
                        actual.push((cookie, name.to_vec()));
                        Ok(true)
                    }
                )?);
                assert_eq!(actual, names.get(1..).ok_or(BAD_XDR)?);
            }
            Ok(())
        };
        let result = run();
        std::fs::remove_dir_all(root)?;
        result
    }

    #[test]
    fn readdir_only_pins_returned_handles() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "glidenfs-filehandle-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&root)?;
        let run = || -> Result<()> {
            for name in ["x", "y", "z"] {
                File::create_new(root.join(name))?;
            }
            let volume = Served::new(&root)?;
            let mut ops = volume.compound(ClientId(1));
            ops.set(Handle::Real(volume.root_id()));
            let mut list = |max| {
                let mut req = Output::default();
                req.words(&[0, 0, 0, 0, max, max, 1, 1 << 19]);
                let mut out = Output::default();
                ops.operation(26, &mut Input(&req.0), &mut out, Budget::UNLIMITED)?;
                Ok::<_, Status>(out.0)
            };
            // 16 bytes of framing plus 52 bytes per entry.
            assert_eq!(list(67), Err(TOOSMALL));
            assert_eq!(
                volume
                    .export
                    .core
                    .state_for_test(|state| state.resident_for_test()),
                1
            );
            let page = list(68)?;
            assert_eq!(
                volume
                    .export
                    .core
                    .state_for_test(|state| state.resident_for_test()),
                2
            );
            assert_eq!(list(68)?, page);
            let mut x = Input(&page);
            x.quad()?;
            assert!(x.boolean()?);
            assert_eq!(x.quad()?, 3);
            let name = x.opaque(255)?;
            assert_eq!(mask(&mut x)?, 1 << 19);
            let mut body = Input(x.opaque(20)?);
            let child = volume.compound(ClientId(1)).open_handle(body.opaque(16)?)?;
            body.end()?;
            assert_eq!(child, volume.child(volume.root_id(), name)?);
            assert!(!x.boolean()?);
            assert!(!x.boolean()?);
            x.end()
        };
        let result = run();
        std::fs::remove_dir_all(root)?;
        result
    }
}

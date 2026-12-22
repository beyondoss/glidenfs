//! NFS attribute bitmaps, fattr4 and directory enumeration.
use super::*;
use crate::status::{
    ATTRNOTSUPP, BAD_COOKIE, INVAL, NOT_SAME, NOTSUPP, SAME, STALE, TOOSMALL, WRONG_TYPE,
};

// Linux ext4_max_size on the extent + huge_file format used by the
// export images. One logical block number is reserved. Cache per mount.
pub(super) fn max_file_size(root: &File) -> io::Result<u64> {
    let stat = fs::fstatfs(root)?;
    if stat.f_type == 0xef53 {
        let block = u64::try_from(stat.f_bsize).map_err(io::Error::other)?;
        return block
            .checked_mul(u64::from(u32::MAX))
            .ok_or_else(|| io::Error::other("invalid ext4 block size"));
    }
    Ok(i64::MAX.unsigned_abs())
}

// RFC 8881 §5.8.1.2. GETATTR, VERIFY and READDIR use this same mapping.
fn nfs_type(kind: fs::FileType) -> Result<u32> {
    match kind {
        fs::FileType::RegularFile => Ok(1),
        fs::FileType::Directory => Ok(2),
        fs::FileType::BlockDevice => Ok(3),
        fs::FileType::CharacterDevice => Ok(4),
        fs::FileType::Symlink => Ok(5),
        fs::FileType::Socket => Ok(6),
        fs::FileType::Fifo => Ok(7),
        fs::FileType::Unknown => Err(WRONG_TYPE),
    }
}

// Wire cookies stay ordinal. Never use a client value as a kernel offset.
// Only a matching continuation on an unchanged directory may skip a scan.
pub(super) struct Checkpoint {
    change: u64,
    cookie: u64,
    position: u64,
    // The first omitted name, and the last returned one (entry cookie - 1).
    next: Box<[u8]>,
    last: Box<[u8]>,
}

impl Checkpoint {
    fn resume(&self, parent: &Node) -> Option<(fs::Dir, fs::DirEntry)> {
        let file = parent.directory().ok()?;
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
pub(super) fn rebase(saved: &Option<Box<Checkpoint>>, cookie: u64) -> Option<&[u8]> {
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
    parent: &Node,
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
        && let Some((dir, next)) = point.resume(parent)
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
            fs::Dir::new(parent.directory()?)?,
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
        if !matches!(name, b"." | b"..") {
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

// RFC 8881 §§5.5-5.7. These are set-only even on an export that
// does not implement them.
const SET_ONLY: u128 = (1 << 48) | (1 << 54) | (1 << 63) | (1 << 70) | (1 << 72) | (1 << 74);

// bitmap4 is unbounded on the wire. Only GETATTR and READDIR may
// discard unknown requested bits. Never truncate an update or comparison.
#[derive(Clone, Copy)]
pub(crate) struct Bitmap<'a> {
    bits: u128,
    extra: &'a [u8],
}

impl<'a> Bitmap<'a> {
    pub(crate) fn read(x: &mut Input<'a>) -> Result<Self> {
        let n = x.word()?;
        let mut bits = 0;
        for i in 0..n.min(4) {
            bits |= u128::from(x.word()?) << (32 * i);
        }
        // discard: TryFromIntError carries no information; the size is the caller's
        let words = usize::try_from(n.saturating_sub(4)).map_err(|_| BAD_XDR)?;
        let extra = x.take(words.checked_mul(4).ok_or(BAD_XDR)?)?;
        Ok(Self { bits, extra })
    }

    pub(super) fn exact(self) -> Option<u128> {
        self.extra.iter().all(|&b| b == 0).then_some(self.bits)
    }

    pub(super) fn readable(self) -> Result<u128> {
        if self.bits & SET_ONLY != 0 {
            return Err(INVAL);
        }
        Ok(self.bits)
    }
}

pub(super) fn mask(x: &mut Input<'_>) -> Result<u128> {
    Bitmap::read(x)?.exact().ok_or(ATTRNOTSUPP)
}

// RFC 8881 §18.16.3. Any bit outside suppattr_exclcreat is INVAL,
// including a nonzero word beyond the local representation.
pub(super) fn exclusive_mask(x: &mut Input<'_>) -> Result<u128> {
    Bitmap::read(x)?
        .exact()
        .filter(|bits| bits & !creation::EXCLUSIVE_ATTRS == 0)
        .ok_or(INVAL)
}
pub(super) fn bitmap(out: &mut Output, mut bits: u128) -> Result<()> {
    let n = (128 - bits.leading_zeros()).div_ceil(32).max(1);
    out.word(n);
    for _ in 0..n {
        // discard: TryFromIntError carries no information; the size is the caller's
        out.word(u32::try_from(bits & 0xffff_ffff).map_err(|_| BAD_XDR)?);
        bits >>= 32;
    }
    Ok(())
}
// RFC 8881 §4.2. Only a recovery export reproduces every handle after a
// restart (§4.2.2). A default export draws a fresh identity key per boot, and
// its cache may evict a handle, so a handle can stop resolving at any time.
const RDATTR_ERROR: u128 = 1 << 11;

// RFC 8881 §5.8.2.7: the fileid of the pseudo-fs root directory.
const PSEUDO_FILEID: u64 = 1;
pub(super) const fn fh_expire_type(recovery: bool) -> u32 {
    if recovery {
        0 // FH4_PERSISTENT
    } else {
        2 // FH4_VOLATILE_ANY
    }
}
fn supported() -> u128 {
    [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 19, 20, 21, 22, 23, 26, 27, 28, 29, 30, 31, 33,
        34, 35, 36, 37, 41, 42, 43, 44, 45, 47, 48, 51, 52, 53, 54, 55, 75, 76,
    ]
    .into_iter()
    .fold(0, |bits, i| bits | (1u128 << i))
}
fn time(out: &mut Output, secs: i64, nanos: i64) -> Result<()> {
    out.0.extend_from_slice(&secs.to_be_bytes());
    // discard: TryFromIntError carries no information; the size is the caller's
    out.word(u32::try_from(nanos).map_err(|_| BAD_XDR)?);
    Ok(())
}
// Compare the values in fattr4 order. Both lists must be consumed even if
// an earlier value differed, so an invalid mode cannot authorize NVERIFY.
fn equal(mut bits: u128, current: &[u8], expected: &[u8]) -> Result<bool> {
    let mut a = Input(current);
    let mut b = Input(expected);
    let mut same = true;
    while bits != 0 {
        let attr = bits.trailing_zeros();
        bits &= bits - 1;
        same &= match attr {
            0 | 75 => Some(mask(&mut a)?) == Bitmap::read(&mut b)?.exact(),
            5..=7 | 9 | 15 | 26 | 34 => a.boolean()? == b.boolean()?,
            1 | 2 | 10 | 28 | 29 | 35 | 76 => a.word()? == b.word()?,
            3 | 4 | 20..=23 | 27 | 30 | 31 | 41..=45 | 55 => a.quad()? == b.quad()?,
            8 => a.take(16)? == b.take(16)?,
            19 => a.opaque(128)? == b.opaque(128)?,
            33 => {
                let mode = b.word()?;
                if mode & !0o7777 != 0 {
                    return Err(INVAL);
                }
                a.word()? == mode
            }
            36 | 37 => a.opaque(usize::MAX)? == b.opaque(usize::MAX)?,
            47 | 51..=53 => {
                let seconds = b.quad()?;
                let nanos = b.word()?;
                if nanos >= 1_000_000_000 {
                    return Err(INVAL);
                }
                (a.quad()?, a.word()?) == (seconds, nanos)
            }
            _ => return Err(ATTRNOTSUPP),
        };
    }
    a.end()?;
    b.end()?;
    Ok(same)
}

impl Files<'_> {
    pub(super) fn verify(&self, args: &args::VerifyArgs<'_>, out: &mut Output) -> Result<()> {
        let bits = args.mask.exact().ok_or(ATTRNOTSUPP)?;
        let expected = args.expected;
        let handle = self.handle()?;
        if bits & ((1 << 11) | SET_ONLY) != 0 {
            return Err(INVAL);
        }
        if bits & !supported() != 0 {
            return Err(ATTRNOTSUPP);
        }
        // Reuse GETATTR's snapshot and the connection buffer. No attribute
        // bytes are part of either operation's result.
        let start = out.0.len();
        let result = (|| {
            self.encode(handle, bits, out)?;
            let mut current = Input(out.0.get(start..).ok_or(BAD_XDR)?);
            mask(&mut current)?;
            equal(bits, current.opaque(usize::MAX)?, expected)
        })();
        out.0.truncate(start);
        match (args.op, result?) {
            (OpCode::Nverify, true) => Err(SAME),
            (OpCode::Verify, false) => Err(NOT_SAME),
            _ => Ok(()),
        }
    }
    pub(super) fn attrs(&self, requested: Bitmap<'_>, out: &mut Output) -> Result<()> {
        let requested = requested.readable()?;
        self.encode(self.handle()?, requested, out)
    }
    fn encode(&self, h: &Handle, requested: u128, out: &mut Output) -> Result<()> {
        let (pseudo, node, id) = match h {
            Handle::Pseudo => (true, &self.volume.root, &self.volume.pseudo),
            Handle::Real(node) => (false, node, &node.id),
        };
        self.encode_metadata(node.snapshot()?, pseudo, Some(id), requested, out)
            .map(drop)
    }
    /// The file system's space and file counts (RFC 8881 §5.8.2.12-14,
    /// §5.8.2.30-32). One `statvfs` serves every such attribute of a reply.
    fn encode_space(
        &self,
        attr: u32,
        stats: &mut Option<fs::StatVfs>,
        out: &mut Output,
    ) -> Result<()> {
        if stats.is_none() {
            durable::fault::hit(durable::fault::Point::StatVfs)?;
            *stats = Some(fs::fstatvfs(&self.volume.root.file)?)
        }
        let st = stats.as_ref().ok_or(BAD_XDR)?;
        out.quad(match attr {
            21 => st.f_favail,
            22 => st.f_ffree,
            23 => st.f_files,
            42 => st.f_bavail.saturating_mul(st.f_frsize),
            43 => st.f_bfree.saturating_mul(st.f_frsize),
            _ => st.f_blocks.saturating_mul(st.f_frsize),
        });
        Ok(())
    }
    fn encode_metadata(
        &self,
        (m, generation): (Metadata, u64),
        pseudo: bool,
        id: Option<&[u8]>,
        requested: u128,
        out: &mut Output,
    ) -> Result<Option<std::ops::Range<usize>>> {
        let mut deferred = None;
        let mut bits = supported() & requested;
        bitmap(out, bits)?;
        let size = out.0.len();
        out.word(0);
        let mut stats = None;
        while bits != 0 {
            let attr = bits.trailing_zeros();
            bits &= bits - 1;
            match attr {
                0 => bitmap(out, supported())?,
                1 => out.word(nfs_type(fs::FileType::from_raw_mode(m.mode()))?),
                2 => out.word(fh_expire_type(self.volume.recovery.is_some())),
                3 => out.quad(generation),
                4 => out.quad(m.len()),
                5 | 6 | 9 | 15 | 17 | 18 | 26 | 34 => out.word(1),
                7 | 11 => out.word(0),
                8 => {
                    out.quad(u64::from(!pseudo));
                    out.quad(0);
                }
                10 => out.word(crate::session::LEASE_SECONDS),
                19 => match id {
                    Some(id) => out.opaque(id)?,
                    None => {
                        out.opaque(&[0; CHILD_ID_BYTES])?;
                        deferred = Some(out.0.len() - CHILD_ID_BYTES..out.0.len());
                    }
                },
                20 => out.quad(if pseudo { PSEUDO_FILEID } else { m.ino() }),
                // RFC 8881 §5.8.2.23: the root of a file system reports the
                // fileid of the directory it is mounted on, which for the
                // export root is the pseudo-fs directory that names it.
                55 => out.quad(if pseudo || id == Some(&self.volume.root.id[..]) {
                    PSEUDO_FILEID
                } else {
                    m.ino()
                }),
                21..=23 | 42..=44 => self.encode_space(attr, &mut stats, out)?,
                27 => out.quad(self.volume.max_file_size),
                28 => out.word(65000),
                29 => out.word(MAX_NAME),
                30 | 31 => out.quad(65536),
                33 => out.word(if pseudo { 0o555 } else { m.mode() & 0o7777 }),
                35 => out.word(u32::try_from(m.nlink()).unwrap_or(u32::MAX)),
                // RFC 8881 §5.9. Report the same numeric IDs used by the
                // filesystem for permission checks, including foreign inodes.
                36 => out.opaque(rustix::path::DecInt::new(m.uid()).as_bytes())?,
                37 => out.opaque(rustix::path::DecInt::new(m.gid()).as_bytes())?,
                41 => out.words(&[fs::major(m.rdev()), fs::minor(m.rdev())]),
                45 => out.quad(m.blocks().saturating_mul(512)),
                47 => time(out, m.atime(), m.atime_nsec())?,
                51 => time(out, 0, 1)?,
                52 => time(out, m.ctime(), m.ctime_nsec())?,
                53 => time(out, m.mtime(), m.mtime_nsec())?,
                75 => bitmap(out, creation::EXCLUSIVE_ATTRS)?,
                // §14.4: names are bytes; FSCHARSET_CAP4_CONTAINS_NON_UTF8.
                76 => out.word(1),
                _ => return Err(NOTSUPP),
            }
        }
        out.patch(
            size,
            // discard: TryFromIntError carries no information; the size is the caller's
            u32::try_from(out.0.len() - size - 4).map_err(|_| BAD_XDR)?,
        )?;
        Ok(deferred)
    }
    // One READDIR entry's attributes. A child with a handle to report comes
    // back with the span to patch once the entry is known to fit.
    fn entry_attrs(
        &self,
        dir: Option<&Arc<Node>>,
        name: &[u8],
        attrs: u128,
        out: &mut Output,
    ) -> Result<Option<(File, std::ops::Range<usize>)>> {
        if attrs == 0 {
            out.words(&[0, 0]);
            return Ok(None);
        }
        let Some(dir) = dir else {
            self.encode(&Handle::Real(self.volume.root.clone()), attrs, out)?;
            return Ok(None);
        };
        // Leave unknown children unpinned until their entry fits.
        let entry = durable::fault::hit(durable::fault::Point::ReaddirEntry)
            .map_err(|e| Volume::not_across_mounts(Status::from(e)))
            .and_then(|()| Volume::child_descriptor(dir, name))
            .and_then(|file| {
                let snapshot = self.volume.entry_snapshot(&file, attrs & (1 << 3) != 0)?;
                Ok((file, snapshot))
            });
        match entry {
            Ok((file, snapshot)) => Ok(self
                .encode_metadata(snapshot, false, None, attrs, out)?
                .map(|range| (file, range))),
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

    // Pin the child of an entry that fit and write its handle into the span.
    fn pin_entry(
        &self,
        file: File,
        range: std::ops::Range<usize>,
        dir: Option<&Arc<Node>>,
        name: &[u8],
        out: &mut Output,
    ) -> Result<()> {
        let node = self
            .volume
            .pin(file, cache::Source::Child(dir.ok_or(STALE)?, name))?;
        let bytes = out.0.get_mut(range).ok_or(BAD_XDR)?;
        if node.id.len() != bytes.len() {
            return Err(BAD_XDR);
        }
        bytes.copy_from_slice(&node.id);
        Ok(())
    }

    pub(super) fn list(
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
        let dir = match self.handle()? {
            Handle::Pseudo => None,
            Handle::Real(d) => Some(d),
        };
        let mut guard = dir.map(|d| lock(&d.namespace)).transpose()?;
        let change = match dir {
            Some(n) => n.change()?,
            None => 0,
        };
        if matches!(cookie, 1 | 2) {
            return Err(BAD_COOKIE);
        }
        let anchor = resume_anchor(guard.as_deref(), cookie, verifier != change)?;
        out.quad(change);
        let mut used = 0;
        let mut visit = |index, name: &[u8]| -> Result<bool> {
            let offset = out.0.len();
            out.word(1);
            out.quad(index);
            out.opaque(name)?;
            let issue = match self.entry_attrs(dir, name, attrs, out) {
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
            if let Some((file, range)) = issue {
                self.pin_entry(file, range, dir, name, out)?;
            }
            used += 1;
            Ok(true)
        };
        let eof = match (dir, guard.as_deref_mut()) {
            (Some(parent), Some(saved)) => {
                enumerate(parent, saved, change, cookie, anchor.as_deref(), visit)?
            }
            (None, None) if cookie == 0 => visit(3, b"v000")?,
            (None, None) if cookie == 3 => true,
            _ => return Err(BAD_COOKIE),
        };
        out.words(&[0, u32::from(eof)]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{ATTRNOTSUPP, BADTYPE, EXIST, INVAL, WRONG_TYPE};

    fn check(bits: u128, left: &[u32], right: &[u32]) -> Result<bool> {
        let mut a = Output::default();
        let mut b = Output::default();
        a.words(left);
        b.words(right);
        equal(bits, &a.0, &b.0)
    }

    #[test]
    fn validate_all_fields_even_after_a_difference() {
        let fields = (1 << 1) | (1 << 33);
        assert_eq!(check(fields, &[1, 0o644], &[2, 0o10000]), Err(INVAL));
        assert_eq!(check(fields, &[1, 0o644], &[2]), Err(BAD_XDR));
        assert_eq!(check(fields, &[1, 0o644], &[1, 0o644, 0]), Err(BAD_XDR));
        assert_eq!(check(fields, &[1, 0o644], &[1, 0o444]), Ok(false));
    }

    #[test]
    fn special_type_values_are_distinct_from_regular_files() {
        for (mode, kind) in [(0o060600, 3), (0o020600, 4), (0o140600, 6), (0o010600, 7)] {
            assert_eq!(nfs_type(fs::FileType::from_raw_mode(mode)), Ok(kind));
        }
        assert_eq!(nfs_type(fs::FileType::Unknown), Err(WRONG_TYPE));
    }

    #[test]
    fn create_sets_special_type_mode_and_current_handle() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "glidenfs-create-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&root)?;
        let volume = Volume::new(&root)?;
        let mut ops = volume.compound(ClientId(1));
        let create = |ops: &mut Files<'_>, kind, name: &[u8]| -> Result<()> {
            ops.set(Handle::Real(volume.root.clone()));
            let mut arg = Output::default();
            arg.word(kind);
            if matches!(kind, 3 | 4) {
                arg.words(&[1, 2]);
            }
            arg.opaque(name)?;
            arg.words(&[2, 0, 2, 4, 0o666]);
            let mut out = Output::default();
            ops.operation(6, &mut Input(&arg.0), &mut out, Budget::UNLIMITED)?;
            let mut reply = Input(&out.0);
            reply.take(20)?;
            assert_eq!(mask(&mut reply)?, 1 << 33);
            reply.end()
        };
        for kind in [1, 3, 4, 8, 9] {
            assert_eq!(create(&mut ops, kind, b"other"), Err(BADTYPE));
        }
        assert_eq!(std::fs::read_dir(&root)?.count(), 0);
        for (name, kind) in [(b"pipe", 7), (b"sock", 6)] {
            create(&mut ops, kind, name)?;
            let node = ops.node()?;
            assert_eq!(node.id, volume.open_child(&volume.root, name)?.id);
            assert_eq!(nfs_type(node.kind)?, kind);
            assert_eq!(node.file.metadata()?.mode() & 0o7777, 0o666);
            assert_eq!(reopen(&node, 1).err(), Some(WRONG_TYPE));
            assert_eq!(reopen(&node, 2).err(), Some(WRONG_TYPE));
            assert_eq!(create(&mut ops, kind, name), Err(EXIST));
        }
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn special_handles_carry_metadata_without_reopening_for_data() -> Result<()> {
        // Use named objects on the export filesystem so the same native
        // identity checks run as in LOOKUP.
        let root = std::env::temp_dir().join(format!(
            "glidenfs-special-{:x}",
            u64::from_be_bytes(random()?)
        ));
        std::fs::create_dir(&root)?;
        let volume = Volume::new(&root)?;
        fs::mknodat(
            &volume.root.file,
            "pipe",
            fs::FileType::Fifo,
            Mode::from_bits_truncate(0o600),
            0,
        )?;
        let _listener = std::os::unix::net::UnixListener::bind(root.join("sock"))?;
        let mut ops = volume.compound(ClientId(1));
        for (name, kind) in [(b"pipe", 7), (b"sock", 6)] {
            let node = volume.open_child(&volume.root, name)?;
            assert_eq!(reopen(&node, 1).err(), Some(WRONG_TYPE));
            assert_eq!(reopen(&node, 2).err(), Some(WRONG_TYPE));
            ops.set(Handle::Real(node.clone()));
            let run = |ops: &mut Files<'_>, op, words: &[u32]| -> Result<Vec<u8>> {
                let mut request = Output::default();
                request.words(words);
                let mut out = Output::default();
                ops.operation(op, &mut Input(&request.0), &mut out, Budget::UNLIMITED)?;
                Ok(out.0)
            };
            let attrs = run(&mut ops, 9, &[2, 2, 512])?;
            let mut reply = Input(&attrs);
            assert_eq!(mask(&mut reply)?, 2 | (1 << 41));
            let mut fields = Input(reply.opaque(12)?);
            assert_eq!(fields.word()?, kind);
            assert_eq!(fields.quad()?, 0);
            fields.end()?;
            reply.end()?;
            assert_eq!(run(&mut ops, 3, &[63])?, [0; 8]);
            for mode in [0, 0o640] {
                let before = node.change()?;
                let set = run(&mut ops, 34, &[0, 0, 0, 0, 2, 0, 2, 4, mode])?;
                let mut result = Input(&set);
                assert_eq!(mask(&mut result)?, 1 << 33);
                result.end()?;
                assert_eq!(node.file.metadata()?.mode() & 0o7777, mode);
                assert_ne!(node.change()?, before);
            }
            let before = node.change()?;
            assert_eq!(
                run(&mut ops, 34, &[0, 0, 0, 0, 2, 16, 2, 12, 0, 1, 0o600]),
                Err(WRONG_TYPE)
            );
            assert_eq!(node.change()?, before);
            assert_eq!(node.file.metadata()?.mode() & 0o7777, 0o640);
            assert_eq!(run(&mut ops, 25, &[0, 0, 0, 0, 0, 0, 1]), Err(WRONG_TYPE));
        }
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn attribute_directions_reject_read_only_sets() -> Result<()> {
        for bit in [
            0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 26, 27,
            28, 29, 30, 31, 34, 35, 38, 39, 40, 41, 42, 43, 44, 45, 47, 51, 52, 53, 55, 56, 57, 60,
            61, 62, 64, 65, 66, 67, 68, 69, 71, 75, 76,
        ] {
            let mut arg = Output::default();
            bitmap(&mut arg, 1u128 << bit)?;
            arg.words(&[4, 1]);
            assert_eq!(
                namespace::Attributes::for_setattr(&mut Input(&arg.0)).err(),
                Some(INVAL),
                "bit {bit}"
            );
        }
        Ok(())
    }

    #[test]
    fn extended_attribute_masks_preserve_unsupported_bits() {
        assert_eq!(check(1, &[1, 7], &[5, 7, 0, 0, 0, 0]), Ok(true));
        assert_eq!(check(1, &[1, 7], &[5, 7, 0, 0, 0, 1]), Ok(false));
        assert_eq!(check(1, &[1, 7], &[5, 7, 0, 0, 0]), Err(BAD_XDR));
        let mut arg = Output::default();
        arg.words(&[5, 0, 2, 0, 0, 1, 4, 0o700]);
        assert_eq!(
            namespace::Attributes::for_setattr(&mut Input(&arg.0)).err(),
            Some(ATTRNOTSUPP)
        );
    }

    #[test]
    fn compare_sets_independently_of_bitmap_padding() {
        assert_eq!(check(1, &[1, 7], &[3, 7, 0, 0]), Ok(true));
        assert_eq!(check(1 << 75, &[1, 0], &[0]), Ok(true));
        assert_eq!(check(1, &[1, 7], &[2, 7, 1]), Ok(false));
    }
}

#[cfg(test)]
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
        let volume = Volume::new(&root)?;
        let mut ops = volume.compound(ClientId(1));
        for bits in [(1 << 1) | (1 << 4), 1 << 19] {
            ops.set(Handle::Real(volume.root.clone()));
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
                    assert!(volume.lookup(fh).is_ok());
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
                lock(&volume.handles)?.by_id.len(),
                if bits == 1 << 19 { 130 } else { 1 }
            );
        }
        Ok(())
    };
    let result = run();
    std::fs::remove_dir_all(root)?;
    result
}

#[cfg(test)]
fn paginated_listing(volume: &Volume, count: usize, max: u32) -> Result<usize> {
    let mut ops = volume.compound(ClientId(1));
    ops.set(Handle::Real(volume.root.clone()));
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

#[cfg(test)]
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
        let volume = Volume::new(&root)?;
        for _ in 0..repeats {
            let start = std::time::Instant::now();
            let pages = paginated_listing(&volume, count, max)?;
            eprintln!(
                "entries={count} max={max} pages={pages} us={}",
                start.elapsed().as_micros()
            );
        }
        assert_eq!(lock(&volume.handles)?.by_id.len(), 1);
        Ok(())
    };
    let result = run();
    std::fs::remove_dir_all(root)?;
    result
}

#[cfg(test)]
#[test]
fn readdir_returns_every_name_once_across_tiny_pages() -> Result<()> {
    listing_trial(97, 48, 1)
}

#[cfg(test)]
#[test]
#[ignore = "local release paginated READDIR timing"]
fn readdir_page_cost() -> Result<()> {
    for count in [1024, 4096, 16384] {
        listing_trial(count, 4096, 5)?;
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn readdir_distinguishes_stale_verifiers_and_invalid_cookies() -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "glidenfs-cookie-{:x}",
        u64::from_be_bytes(random()?)
    ));
    std::fs::create_dir(&root)?;
    let run = || -> Result<()> {
        let volume = Volume::new(&root)?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        let current = volume.root.change()?;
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

#[cfg(test)]
#[test]
fn readdir_checks_the_name_at_a_saved_offset_before_using_it() -> Result<()> {
    let root =
        std::env::temp_dir().join(format!("glidenfs-hint-{:x}", u64::from_be_bytes(random()?)));
    std::fs::create_dir(&root)?;
    let run = || -> Result<()> {
        for name in ["x", "y", "z"] {
            File::create_new(root.join(name))?;
        }
        let volume = Volume::new(&root)?;
        let root = &volume.root;
        let mut point = None;
        let change = root.change()?;
        let mut names = Vec::new();
        assert!(enumerate(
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

#[cfg(test)]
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
        let volume = Volume::new(&root)?;
        let mut ops = volume.compound(ClientId(1));
        ops.set(Handle::Real(volume.root.clone()));
        let mut list = |max| {
            let mut req = Output::default();
            req.words(&[0, 0, 0, 0, max, max, 1, 1 << 19]);
            let mut out = Output::default();
            ops.operation(26, &mut Input(&req.0), &mut out, Budget::UNLIMITED)?;
            Ok::<_, Status>(out.0)
        };
        // 16 bytes of framing plus 52 bytes per entry.
        assert_eq!(list(67), Err(TOOSMALL));
        assert_eq!(lock(&volume.handles)?.by_id.len(), 1);
        let page = list(68)?;
        assert_eq!(lock(&volume.handles)?.by_id.len(), 2);
        assert_eq!(list(68)?, page);
        let mut x = Input(&page);
        x.quad()?;
        assert!(x.boolean()?);
        assert_eq!(x.quad()?, 3);
        let name = x.opaque(255)?;
        assert_eq!(mask(&mut x)?, 1 << 19);
        let mut body = Input(x.opaque(20)?);
        let child = volume.lookup(body.opaque(16)?)?;
        body.end()?;
        assert!(Arc::ptr_eq(&child, &volume.open_child(&volume.root, name)?));
        assert!(!x.boolean()?);
        assert!(!x.boolean()?);
        x.end()
    };
    let result = run();
    std::fs::remove_dir_all(root)?;
    result
}

//! Filehandles: what a handle names is in State's table, and a handle that is
//! not there is found again by its route in the catalog. Lookups run with
//! nothing reserved: `view` a directory, open the name from its pin, then tell
//! State what was there, which refuses when a name went away in between.
use super::*;
use crate::status::{DELAY, NOENT, NOTDIR, STALE, SYMLINK};
use execute::Pinned;
use glidenfs_state::{ObjectKind, View};
use std::collections::HashSet;

/// Lookups made again because a name went away underneath, before DELAY.
const TRIES: usize = 4;

/// RFC 8881 §18.13.4: a symbolic link where a directory is needed is
/// NFS4ERR_SYMLINK, every other non-directory is `other`.
pub(super) fn directory_or(kind: ObjectKind, other: Status) -> Result<()> {
    match kind {
        ObjectKind::Directory => Ok(()),
        ObjectKind::Symlink => Err(SYMLINK),
        _ => Err(other),
    }
}

impl Files<'_> {
    /// The pin and kind of `id`, resolved from the catalog when State has
    /// given its descriptor up.
    pub(super) fn view(&self, id: ObjectId) -> Result<View<Server>> {
        match self.core.view(id) {
            Some(view) => Ok(view),
            None => self.resolve(id),
        }
    }

    /// The object a wire handle names (PUTFH).
    pub(super) fn open_handle(&self, bytes: &[u8]) -> Result<ObjectId> {
        // An impossible encoding differs from a valid handle whose object disappeared.
        if bytes.len() != CHILD_ID_BYTES && bytes.len() != self.volume.root.id.len() {
            return Err(BADHANDLE);
        }
        let id = ObjectId::new(bytes).ok_or(BADHANDLE)?;
        match self.core.view(id) {
            Some(view) => {
                if id != self.volume.root.id {
                    self.volume.contained(&view.pin)?;
                }
            }
            // Found by descending from the root, so contained.
            None => drop(self.resolve(id)?),
        }
        Ok(id)
    }

    fn resolve(&self, id: ObjectId) -> Result<View<Server>> {
        'again: for _ in 0..TRIES {
            let mut route = Vec::new();
            let mut current = id;
            let mut seen = HashSet::new();
            while self.core.view(current).is_none() {
                if !seen.insert(current) {
                    return Err(DELAY);
                }
                let edge = lock(&self.volume.catalog)?
                    .route(&current)
                    .cloned()
                    .ok_or(STALE)?;
                let parent = ObjectId::new(&edge.parent).ok_or(STALE)?;
                route.push((current, parent, edge));
                current = parent;
            }
            for (expected, parent, edge) in route.into_iter().rev() {
                if self.core.view(expected).is_some() {
                    continue;
                }
                let Some(dir) = self.core.view(parent) else {
                    continue 'again;
                };
                if lock(&self.volume.catalog)?.route(&expected) != Some(&edge) {
                    continue 'again;
                }
                let pinned = self
                    .volume
                    .pin_name(&dir.pin, &edge.name)
                    .map_err(|e| if e == NOENT { STALE } else { e })?;
                if pinned.id != expected {
                    return Err(STALE);
                }
                match self
                    .core
                    .found(self.running, parent, dir.token, pinned.entry())
                {
                    Ok(()) => {}
                    Err(DELAY) => continue 'again,
                    Err(e) => return Err(e),
                }
            }
            if let Some(view) = self.core.view(id) {
                return Ok(view);
            }
        }
        Err(DELAY)
    }

    /// Tell State what `name` showed in the directory `dir`, seen as `view`,
    /// and record the route. DELAY: look again.
    pub(super) fn admit(
        &self,
        dir: ObjectId,
        view: &View<Server>,
        name: &[u8],
        pinned: Pinned,
    ) -> Result<()> {
        self.volume.record_name(&dir, &view.pin, name, &pinned)?;
        self.core
            .found(self.running, dir, view.token, pinned.entry())
    }

    /// LOOKUP of `name` in the directory `dir`.
    pub(super) fn child(&self, dir: ObjectId, name: &[u8]) -> Result<ObjectId> {
        for _ in 0..TRIES {
            let view = self.view(dir)?;
            directory_or(view.kind, NOTDIR)?;
            let pinned = self.volume.pin_name(&view.pin, name)?;
            let id = pinned.id;
            match self.admit(dir, &view, name, pinned) {
                Ok(()) => return Ok(id),
                Err(DELAY) => {}
                Err(e) => return Err(e),
            }
        }
        Err(DELAY)
    }

    /// LOOKUPP of the current filehandle.
    pub(super) fn parent(&self) -> Result<Handle> {
        let Handle::Real(dir) = *self.handle()? else {
            return Err(NOENT);
        };
        if dir == self.volume.root.id {
            return Ok(Handle::Pseudo);
        }
        let view = self.view(dir)?;
        directory_or(view.kind, NOTDIR)?;
        if view.pin.metadata()?.nlink() == 0 {
            return Err(STALE);
        }
        // A directory the host moved out of the export has no parent inside
        // it: STALE (RFC 8881 §15.1.2.7), never the retryable DELAY that
        // answers a parent this server cannot match.
        self.volume.contained(&view.pin)?;
        // Never add authority via "..": only match the observed parent against
        // the root or a verified descent through the catalog.
        let up = File::from(fs::openat2(
            &**view.pin,
            c"..",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
        )?);
        let key = Key::from(&up.metadata()?);
        if key == self.volume.root.key {
            return Ok(Handle::Real(self.volume.root.id));
        }
        // The directory `..` names, when it has been seen: the host may have
        // moved `dir` since its route was recorded.
        let parent = {
            let catalog = lock(&self.volume.catalog)?;
            catalog
                .id_of(key.1)
                .or_else(|| catalog.route(&dir).map(|edge| &edge.parent[..]))
                .and_then(ObjectId::new)
                .ok_or(STALE)?
        };
        if Key::from(&self.view(parent)?.pin.metadata()?) != key {
            return Err(DELAY);
        }
        Ok(Handle::Real(parent))
    }
}

impl Volume {
    // A pinned descriptor is a capability that outlives the host moving its
    // object out of the export. Re-prove containment where a wire handle is
    // resolved: the object's current path (the kernel's live view of the
    // dentry chain, so a rename anywhere above it shows) must lie under the
    // export root's current path. A moved-out object is STALE (RFC 8881 4.2.2,
    // 15.1.6.2). Objects found by descending from the root need no check. An
    // unlinked-but-open object keeps its last path.
    pub(super) fn contained(&self, pin: &File) -> Result<()> {
        use std::{ffi::CStr, io::Write, mem::MaybeUninit};
        // Stack buffers: no allocation on the PUTFH path. A path that fills
        // the buffer is treated as not contained (fail closed).
        fn live<'b>(file: &File, buf: &'b mut [MaybeUninit<u8>; 4096]) -> Option<&'b [u8]> {
            let mut path = [0u8; 40];
            let mut w = &mut path[..39];
            write!(w, "/proc/self/fd/{}", file.as_raw_fd()).ok()?;
            let path = CStr::from_bytes_until_nul(&path).ok()?;
            let (got, _) = fs::readlinkat_raw(fs::CWD, path, buf).ok()?;
            (got.len() < 4096).then_some(&*got)
        }
        let (mut a, mut b) = ([MaybeUninit::uninit(); 4096], [MaybeUninit::uninit(); 4096]);
        let (Some(here), Some(root)) = (live(pin, &mut a), live(&self.root.file, &mut b)) else {
            return Err(STALE);
        };
        let root = root.strip_suffix(b"/").unwrap_or(root);
        // A name must follow the slash: an export served through a detached
        // mount reads as `/`, and so does everything outside that mount.
        if here.len() > root.len() + 1
            && here.starts_with(root)
            && here.get(root.len()) == Some(&b'/')
        {
            Ok(())
        } else {
            Err(STALE)
        }
    }

    /// The root's entry, which State is given once and keeps.
    pub(crate) fn root_entry(&self) -> io::Result<glidenfs_state::Entry<Server>> {
        Ok(glidenfs_state::Entry {
            object: self.root.id,
            kind: ObjectKind::Directory,
            fd: data::Descriptor::pin(self.root.file.try_clone()?),
        })
    }
}

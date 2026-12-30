//! Filehandles: what a handle names is in State's table, and one that is not
//! there is opened by its handle. Lookups and opens run with nothing
//! reserved: take State's token or stamp, ask the file system, then tell State
//! what was there, which refuses when a name went away in between.
use super::*;
use crate::status::{ACCESS, DELAY, NOENT, NOTDIR, SERVERFAULT, STALE, SYMLINK};
use execute::Pinned;
use glidenfs_kernels::handle::{bare_openable, openable};
use glidenfs_state::{ObjectKind, View};
use name_to_handle_at::AT_EMPTY_PATH;
use rustix::io::Errno;

/// Lookups and opens made again because a name went away underneath, before DELAY.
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
    /// The pin and kind of `id`, opened again when State has given its
    /// descriptor up.
    pub(super) fn view(&self, id: ObjectId) -> Result<View<Server>> {
        match self.core.view(id) {
            Some(view) => Ok(view),
            None => self.resolve(id),
        }
    }

    /// The object a wire handle names (PUTFH).
    pub(super) fn open_handle(&self, bytes: &[u8]) -> Result<ObjectId> {
        match <[u8; object::NATIVE]>::try_from(bytes) {
            Ok(native) => self.open_bare(native),
            Err(_) => self.open_sealed(object::parse(bytes)?),
        }
    }

    /// The object an 8-byte handle names. It carries no check, so what it
    /// names is all that is judged: [`bare_openable`], then as any handle,
    /// where an object owned outside the export's ids (the server's private
    /// files) is refused. Every refusal is STALE: whether a guessed number is
    /// in use is not said.
    fn open_bare(&self, native: [u8; object::NATIVE]) -> Result<ObjectId> {
        let [i0, i1, i2, i3, g0, g1, g2, g3] = native;
        let inode = u32::from_le_bytes([i0, i1, i2, i3]);
        let generation = u32::from_le_bytes([g0, g1, g2, g3]);
        let opened = if bare_openable(inode, generation) {
            self.open_sealed(object::seal(&self.volume.identity_key, native)?)
        } else {
            Err(STALE)
        };
        opened.map_err(|status| match status {
            STALE | ACCESS => {
                self.volume.bare_stale.bump(
                    "bare_handle_stale",
                    &format_args!("inode {inode} generation {generation}"),
                );
                STALE
            }
            other => other,
        })
    }

    /// The object `id` names. A directory is proved to lie in the export; no
    /// path test says anything of a file opened by its handle.
    fn open_sealed(&self, id: ObjectId) -> Result<ObjectId> {
        // A resolved handle is proved too: the host may have moved it out.
        let view = self.view(id)?;
        if id != self.volume.root.id && view.kind == ObjectKind::Directory {
            self.volume.contained(&view.pin)?;
        }
        Ok(id)
    }

    /// Open the object `id` names and give it to State. STALE if the handle is
    /// not this export's, the object is gone or has no name left.
    fn resolve(&self, id: ObjectId) -> Result<View<Server>> {
        let native = object::verified(&self.volume.identity_key, &id).ok_or(STALE)?;
        self.would_wait_for(&id)?;
        if self.must_not_wait.is_some() {
            return Err(self.waits());
        }
        for _ in 0..TRIES {
            let stamp = self.core.stamp();
            let pinned = self.volume.reopen(&native)?;
            // Generation 0 is any generation to ext4.
            if pinned.id != id || pinned.metadata.nlink() == 0 {
                return Err(STALE);
            }
            match self
                .core
                .admit_reopened(self.running, stamp, pinned.entry())
            {
                Ok(()) | Err(DELAY) => {}
                Err(e) => return Err(e),
            }
            if let Some(view) = self.core.view(id) {
                return Ok(view);
            }
        }
        Err(DELAY)
    }

    /// This COMPOUND may not wait and would have to: DELAY here, and its
    /// reader gives it to a thread that may.
    pub(super) fn waits(&self) -> Status {
        if let Some(waited) = &self.must_not_wait {
            waited.set(true);
        }
        DELAY
    }

    /// Tell State what a name showed in the directory `dir`, seen as `view`.
    /// DELAY: look again.
    pub(super) fn admit(
        &self,
        dir: ObjectId,
        view: &View<Server>,
        name: &[u8],
        pinned: Pinned,
    ) -> Result<()> {
        self.core
            .found(self.running, dir, view.token, name, pinned.entry())
    }

    /// Whether this COMPOUND may not wait and `name` would make it: a test
    /// stands in for the disk.
    #[cfg_attr(not(test), allow(unused_variables, clippy::unused_self))]
    fn would_wait_for(&self, name: &[u8]) -> Result<()> {
        #[cfg(test)]
        if crate::seam::slow(
            self.running.client(),
            Some(name),
            self.must_not_wait.is_none(),
        ) && let Some(waited) = &self.must_not_wait
        {
            waited.set(true);
            return Err(DELAY);
        }
        Ok(())
    }

    /// LOOKUP's pin of what `name` shows in `dir`, for this COMPOUND. What it
    /// pinned is in memory, and so is its identity.
    fn pin(&self, dir: &File, name: &[u8]) -> Result<Pinned> {
        self.would_wait_for(name)?;
        let uncached = self.must_not_wait.as_ref();
        let file = disk::caller::lookup(&self.caller(), dir, name, uncached)?;
        self.volume.identify(file)
    }

    /// LOOKUP of `name` in the directory `dir`.
    pub(super) fn child(&self, dir: ObjectId, name: &[u8]) -> Result<ObjectId> {
        for _ in 0..TRIES {
            let view = self.view(dir)?;
            directory_or(view.kind, NOTDIR)?;
            let pinned = self.pin(&view.pin, name)?;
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
        let uncached = self.must_not_wait.as_ref();
        let stamp = self.core.stamp();
        let up = disk::caller::parent(&self.caller(), &view.pin, uncached)?;
        if Key::from(&up.metadata()?) == self.volume.root.key {
            return Ok(Handle::Real(self.volume.root.id));
        }
        // What `..` names, admitted as an object opened by its handle is: it
        // lies in the export, as `dir` was just proved to.
        let pinned = self.volume.identify(up)?;
        let parent = pinned.id;
        if self.core.view(parent).is_none() {
            self.core
                .admit_reopened(self.running, stamp, pinned.entry())?;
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
    // 15.1.6.2). An unlinked-but-open object keeps its last path.
    //
    /// Whether the directory (or any object with a printable path) lies in the
    /// export. A path too long to print is climbed, so depth has no limit.
    pub(super) fn contained(&self, pin: &File) -> Result<()> {
        match self.printed(pin)? {
            Some(true) => Ok(()),
            Some(false) => Err(STALE),
            None => self.climb(pin),
        }
    }

    /// Whether the kernel's path of `pin` lies under the root's; `None` when
    /// either is too long to print. Anything else that fails is STALE.
    fn printed(&self, pin: &File) -> Result<Option<bool>> {
        use std::mem::MaybeUninit;
        // Stack buffers: no allocation on the PUTFH path. A path that fills
        // the buffer may be cut short, so it counts as unprintable.
        fn live<'b>(file: &File, buf: &'b mut [MaybeUninit<u8>; 4096]) -> Result<Option<&'b [u8]>> {
            match disk::held::path(file, buf) {
                Ok(path) => Ok(path),
                Err(_) => Err(STALE),
            }
        }
        let (mut a, mut b) = ([MaybeUninit::uninit(); 4096], [MaybeUninit::uninit(); 4096]);
        let (Some(here), Some(root)) = (live(pin, &mut a)?, live(&self.root.file, &mut b)?) else {
            return Ok(None);
        };
        let root = root.strip_suffix(b"/").unwrap_or(root);
        // A name must follow the slash: an export served through a detached
        // mount reads as `/`, and so does everything outside that mount.
        Ok(Some(
            here.len() > root.len().saturating_add(1)
                && here.starts_with(root)
                && here.get(root.len()) == Some(&b'/'),
        ))
    }

    /// `..` by `..` from a directory until it is the export root (inside) or
    /// the file system's (moved out). Each step is the kernel's own view of
    /// the dentry chain, one system call, with no path.
    fn climb(&self, dir: &File) -> Result<()> {
        let server = AsServer::server();
        let mut here = dir.try_clone()?;
        let mut key = Key::from(&here.metadata()?);
        while key != self.root.key {
            here = disk::server::parent(&server, &here).map_err(|e| match e {
                // Above a mount point there is no export, and from a directory
                // moved out of a mount the kernel has no `..` to give.
                Errno::XDEV | Errno::NOENT => STALE,
                other => other.into(),
            })?;
            let up = Key::from(&here.metadata()?);
            if up == key {
                return Err(STALE);
            }
            key = up;
        }
        Ok(())
    }

    /// The object the ext4 handle `native` names now, identified from the
    /// descriptor its open gave. The volume's root and the file system's own
    /// inodes are never opened.
    pub(super) fn reopen(&self, native: &[u8; object::NATIVE]) -> Result<Pinned> {
        let [i0, i1, i2, i3, ..] = *native;
        if !openable(u32::from_le_bytes([i0, i1, i2, i3])) {
            return Err(STALE);
        }
        match disk::server::open_by_handle(&AsServer::server(), &self.root.file, native) {
            Ok(file) => self.identify(file),
            // No such object.
            Err(e) if e.raw_os_error() == Some(Errno::STALE.raw_os_error()) => Err(STALE),
            // Asked while the inode's number is being given to a new file, the
            // kernel says ENOMEM (`iget_locked` meets an inode it is still
            // creating); asked again, it says whether the object is there.
            Err(e) if e.raw_os_error() == Some(Errno::NOMEM.raw_os_error()) => Err(DELAY),
            Err(e) => {
                crate::report::report(format_args!("opening by handle: {e}"));
                Err(SERVERFAULT)
            }
        }
    }

    /// Refuse to serve a volume this thread cannot open by handle: without
    /// that no filehandle outlives its place in the table.
    pub(crate) fn check_handles(&self) -> io::Result<()> {
        let handle = disk::checked::name_to_handle(&self.root.file, Path::new(""), AT_EMPTY_PATH)?;
        let native = <[u8; object::NATIVE]>::try_from(handle.handle.as_slice())
            .map_err(|e| io::Error::other(format!("a volume that is not ext4: {e}")))?;
        let opened = disk::server::open_by_handle(&AsServer::server(), &self.root.file, &native)
            .map_err(|e| io::Error::new(e.kind(), format!("opening the root by handle: {e}")))?;
        if Key::from(&opened.metadata()?) != self.root.key {
            return Err(io::Error::other("the root's handle names another object"));
        }
        Ok(())
    }

    /// A handle with a good check over any inode and generation.
    #[cfg(test)]
    pub(crate) fn seal_for_test(&self, native: [u8; object::NATIVE]) -> Result<Vec<u8>> {
        Ok(object::seal(&self.identity_key, native)?.to_vec())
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

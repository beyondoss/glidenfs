//! `execute`: the one function that performs the disk work State plans
//! (`glidenfs_state::Work`) on the export. State decides what runs and holds
//! what it needs; the arguments it does not decide on come in [`Args`].
//!
//! Every flush failure is `Done::FlushFailed`, which fences the export. A
//! failure before anything changed is `Done::Err`, one after a change that
//! was not a flush is `Done::Late`.

use super::*;
use crate::core::Server;
use crate::status::{DELAY, IO, NOENT, SERVERFAULT, STALE};
use glidenfs_state::{At, Entry, ObjectKind, Work};

mod flush;
mod names;
mod objects;
mod transfer;

#[cfg(test)]
pub(super) use flush::PER_EXPORT;
pub(crate) use flush::SHAPE;
pub(super) use flush::Writeback;
pub(super) use objects::{Make, New, Opening, Setting};
pub(super) use transfer::Reading;

/// What a request asks of the disk beyond what State decides.
pub(super) enum Args<'r, 'a> {
    /// Nothing: REMOVE, RENAME, and the operations that plan no work.
    Names(Seen),
    /// LINK, of this object.
    Link(ObjectId),
    /// CREATE.
    Create(Make<'r, 'a>),
    /// OPEN, by name or by handle.
    Open(Opening<'r>),
    /// OPEN with CLAIM_PREVIOUS: the open the client held before a restart.
    Reclaim,
    /// SETATTR.
    SetAttr(Setting<'r>),
    /// READ.
    Read(Reading<'r>),
    /// WRITE, and how many bytes it stored.
    Write {
        bytes: &'r [u8],
        offset: u64,
        count: usize,
    },
    /// COMMIT.
    Commit,
}

/// What the last lookup of an operation on names found, by name.
#[derive(Clone, Copy, Default)]
pub(super) struct Seen(pub(super) [Option<(ObjectId, u64)>; 2]);

/// Why a plan did not end in plain success.
pub(super) struct Failure {
    pub(super) done: Done<Server>,
    pub(super) status: Status,
}

impl Failure {
    /// Nothing changed.
    fn unchanged(status: Status) -> Self {
        Self {
            done: Done::Err,
            status,
        }
    }

    /// The change was made and may not survive.
    fn flush() -> Self {
        Self {
            done: Done::FlushFailed,
            status: IO,
        }
    }
}

impl From<Status> for Failure {
    fn from(status: Status) -> Self {
        Self::unchanged(status)
    }
}

impl From<rustix::io::Errno> for Failure {
    fn from(errno: rustix::io::Errno) -> Self {
        Self::unchanged(errno.into())
    }
}

impl From<io::Error> for Failure {
    fn from(source: io::Error) -> Self {
        Self::unchanged(source.into())
    }
}

pub(super) type Outcome = std::result::Result<Done<Server>, Failure>;

/// The kind State knows an object by.
pub(super) fn object_kind(metadata: &Metadata) -> ObjectKind {
    match fs::FileType::from_raw_mode(metadata.mode()) {
        fs::FileType::RegularFile => ObjectKind::File,
        fs::FileType::Directory => ObjectKind::Directory,
        fs::FileType::Symlink => ObjectKind::Symlink,
        _ => ObjectKind::Special,
    }
}

impl Volume {
    /// Pin what `name` shows in the directory behind `dir`: the descriptor,
    /// identity and inode State is told of.
    #[cfg(test)]
    pub(super) fn pin_name(&self, dir: &File, name: &[u8]) -> Result<Pinned> {
        self.identify(disk::server::lookup(&AsServer::server(), dir, name, None)?)
    }

    /// The identity of what `file` pins.
    pub(super) fn identify(&self, file: File) -> Result<Pinned> {
        let metadata = Self::metadata(&file)?;
        let id = recovery::object_id(&self.identity_key, &file, &metadata)?;
        let id = ObjectId::new(&id).ok_or(SERVERFAULT)?;
        // The pseudo-root and the root are never a child.
        if *id == *self.pseudo || id == self.root.id {
            return Err(DELAY);
        }
        Ok(Pinned { file, id, metadata })
    }

    /// Perform one plan of an operation whose other arguments are `args`, for
    /// the user `who`.
    pub(super) fn execute(
        &self,
        who: &AsCaller<'_>,
        work: Work<Server>,
        args: &mut Args<'_, '_>,
    ) -> Outcome {
        let server = AsServer::server();
        match work {
            Work::Lookup { first, second } => self.lookup_names(who, &first, second.as_ref(), args),
            Work::Build { dir } => self.build_object(who, &dir, args),
            Work::Publish { at, staged, data } => {
                self.publish(who, &at, staged.as_deref(), data.as_deref(), args)
            }
            Work::Discard { at, directory } => self.discard(&server, &at, directory),
            Work::Undo(undo) => self.undo(&server, &undo),
            Work::OpenData {
                object,
                parent,
                access,
                truncate,
            } => self.open_data(who, &object, &parent, access, truncate, args),
            Work::OpenFile { pin, access, .. } => {
                self.open_file(who, &pin, access, matches!(args, Args::Reclaim))
            }
            Work::Link { object, at } => self.link(who, &object, &at, args),
            Work::Remove { at, directory } => self.remove(who, &at, directory, args),
            Work::Rename { from, to } => self.rename(who, &from, &to, args),
            Work::SetAttr { pin, fd, size, .. } => {
                self.set_attr(who, &pin, fd.as_deref(), size, args)
            }
            Work::Read { pin, fd, .. } => self.read_file(who, &pin, fd.as_deref(), args),
            Work::Write {
                pin,
                fd,
                witness,
                sync,
                drain,
                ..
            } => self.write_file(who, &pin, fd, witness, sync, drain.as_deref(), args),
            Work::Flush { pin, witness, .. } => self.flush_file(&pin, witness.as_deref()),
            // READDIR lists in its own closure (volume/readdir.rs).
            Work::List { .. }
            | Work::Confirm { .. }
            | Work::Record { .. }
            | Work::Expire { .. } => Err(SERVERFAULT.into()),
        }
    }

    /// The names' current targets. An OPEN's own checks of what it found run
    /// here, before State reserves or changes anything for it.
    fn lookup_names(
        &self,
        who: &AsCaller<'_>,
        first: &At<Server>,
        second: Option<&At<Server>>,
        args: &mut Args<'_, '_>,
    ) -> Outcome {
        let find = |at: &At<Server>| -> Result<Option<Pinned>> {
            let looked = disk::caller::lookup(who, &at.pin, &at.name, None);
            match looked.and_then(|file| self.identify(file)) {
                Ok(pinned) => Ok(Some(pinned)),
                Err(NOENT) => Ok(None),
                Err(e) => Err(e),
            }
        };
        let found = [find(first)?, second.map(find).transpose()?.flatten()];
        match args {
            Args::Names(seen) => {
                seen.0 = found
                    .each_ref()
                    .map(|p| p.as_ref().map(|p| (p.id, p.metadata.ino())));
            }
            Args::Open(opening) => {
                if let Some(refused) = opening.look(who, &first.pin, found[0].as_ref(), self)? {
                    return Ok(Done::Refused(refused));
                }
            }
            _ => {}
        }
        // A handle must still resolve once its descriptor is given up. A name
        // CREATE or LINK finds in its way is not used.
        let used = !matches!(args, Args::Create(_) | Args::Link(_));
        for (pinned, at) in found.iter().zip([Some(first), second]).filter(|_| used) {
            if let (Some(pinned), Some(at)) = (pinned, at) {
                self.record_name(&at.dir, &at.pin, &at.name, pinned)?;
            }
        }
        Ok(Done::Found(found.map(|p| p.map(Pinned::entry))))
    }

    /// Record `name` in the directory `dir` as a route to `pinned`.
    pub(super) fn record_name(
        &self,
        dir: &ObjectId,
        pin: &File,
        name: &[u8],
        pinned: &Pinned,
    ) -> Result<()> {
        let inode = pinned.metadata.ino();
        lock(&self.catalog)?.found(&pinned.id, inode, catalog::Route::new(dir, name), || {
            disk::server::stat(&AsServer::server(), pin, name)
                .is_ok_and(|stat| stat.st_ino == inode)
        })
    }
}

/// An object found by name or just made.
pub(super) struct Pinned {
    pub(super) file: File,
    pub(super) id: ObjectId,
    pub(super) metadata: Metadata,
}

impl Pinned {
    pub(super) fn entry(self) -> Entry<Server> {
        Entry {
            object: self.id,
            kind: object_kind(&self.metadata),
            fd: data::Descriptor::pin(self.file),
        }
    }
}

//! Each authority holds a pinned volume directory. No client-supplied absolute
//! paths, process working-directory changes or path concatenation during lookup.
use crate::status::{
    ACCESS, BAD_STATE, BADHANDLE, BADNAME, DELAY, INVAL, IO, ISDIR, NAMETOOLONG, NO_FH, NOENT,
    NOTDIR, ROFS, SYMLINK, WRONG_TYPE, XDEV,
};
use crate::{
    core::{Core, ObjectId, Running, Server},
    nfs::{Budget, FileOp},
    random::random,
    sync::lock,
    xdr::{BAD_XDR, Input, Output, Result, Status},
};
use glidenfs_kernels::{
    descriptors::Plan,
    identity::{Credentials, Policy},
    opcode::OpCode,
};
use glidenfs_state::{self as state, Done, Locker, ObjectKind, Op, Res, Share, Work};
use rustix::{
    fs::{self, AtFlags, Mode, OFlags, ResolveFlags},
    io::Errno,
};
use std::{
    collections::HashMap,
    fs::{File, Metadata, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt},
    },
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

mod access;
pub(crate) mod args;
mod attribute_table;
mod attrs;
pub(crate) use attrs::Bitmap;
#[cfg(test)]
pub(crate) use readdir::zero_offsets;
mod attributes;
mod catalog;
mod creation;
mod credentials;
pub(crate) mod data;
mod durable;
mod errors;
mod execute;
mod handles;
#[cfg(test)]
pub(crate) use durable::Directory as DurableDirectory;
/// The fault points, armed by dispatcher tests (`nfs/tests`).
#[cfg(test)]
pub(crate) use durable::fault;
/// A test arms a syscall fault for its thread, then drives COMPOUND.
#[cfg(all(test, feature = "fixture"))]
pub(crate) use durable::fault::arm as arm_fault;
/// The revocation marker's crash window is a fault point of its own.
pub(crate) use durable::fault::{Point as FaultPoint, hit as hit_fault};
mod epoch;
#[cfg(test)]
pub(crate) use recovery::{object_id, scan_reserving};
#[cfg(test)]
pub(crate) mod ext4;
mod snapshot;
mod stat;
use attribute_table::Attribute;
use creation::Creation;
use handles::directory_or;
#[cfg(test)]
pub(crate) use snapshot::{Kind as SnapshotKind, LIMIT as SNAPSHOT_LIMIT, Records, Snapshot};
#[cfg(all(test, feature = "fixture"))]
mod fault_rows;
#[cfg(test)]
mod gaps;
mod locks;
mod namespace;
#[cfg(test)]
mod namespace_gaps;
mod open;
#[cfg(test)]
mod persistent_rows;
mod readdir;
pub(crate) mod records;
mod recovery;
mod root;
#[cfg(test)]
mod seams;
mod shared;
#[cfg(test)]
mod state_gaps;
mod stateid;
mod storage;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod unprivileged;
#[cfg(test)]
mod wire;
mod writeback;
use args::Secinfo;
pub(crate) use root::{VolumeRoot, reopen};
pub(crate) use stateid::StateId;
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key(u64, u64);
impl From<&Metadata> for Key {
    fn from(m: &Metadata) -> Self {
        Key(m.dev(), m.ino())
    }
}
const CHILD_ID_BYTES: usize = 16;

/// The export's root directory: the one object State never gives up.
struct Root {
    id: ObjectId,
    key: Key,
    file: File,
}

// The epoch is durable before this export serves (epoch::reserve), so every
// change value of this instance lies above every earlier one's. An export
// without recovery state has no earlier instance to repeat. Returns the write
// verifier and the epoch.
fn instance_epoch(recovery: Option<&recovery::Index>) -> io::Result<([u8; 8], u64)> {
    let Some(index) = recovery else {
        return Ok((random()?, 1));
    };
    let verifier = epoch::reserve(&index.private, &index.key, &index.root)?;
    Ok((verifier, epoch::counter(verifier, &index.key)))
}

/// The files of one export. Its opens, locks, handles, sessions and recovery
/// are State's (`core`). The locks here are leaves (ARCHITECTURE.md, "Lock
/// order") and none is held across a call into `core`.
pub(crate) struct Volume {
    root: Root,
    max_file_size: u64,
    recovery: Option<recovery::Index>,
    identity_key: [u8; 32],
    /// Who the requests of this export act as.
    identity: Policy,
    /// OPEN records, and so open files, this export may hold (`descriptors`).
    open_limit: usize,
    /// Resident handles State may pin.
    table: usize,
    /// Names the catalog holds.
    names: usize,
    data_slots: data::Slots,
    /// Recovery records, until `take_records` gives them to `core`.
    records: Option<records::Records>,
    pseudo: Vec<u8>,
    catalog: Mutex<catalog::Catalog>,
    /// Where each directory's last listing stopped.
    listings: Mutex<readdir::Listings>,
    verifier: [u8; 8],
    // First change value of every object in this instance (kernels::change).
    change_seed: u64,
    /// Marks the stateids of this instance (`volume/stateid.rs`).
    boot: [u8; 4],
    /// Namespace changes whose catalog update failed and was repaired by
    /// dropping the affected entries (`after_effect`).
    catalog_repairs: AtomicU64,
    /// The unexpected storage errnos of this export's operations.
    pub(crate) errors: errors::Unexpected,
    writeback: execute::Writeback,
    /// The errno the next COMMIT's access check meets.
    #[cfg(test)]
    commit_fault: Mutex<Option<Errno>>,
}
/// The process-wide pools every export's volume draws on
/// (verify/isolation-design.md 3.3, M4): one floor per export in each, so no
/// export's writeback permits or lock memory can be taken by a neighbour.
pub(crate) struct Pools {
    writeback: Arc<crate::pool::Pool>,
    /// Each export's resident objects and OPEN records.
    table: usize,
    opens: usize,
}

/// One export's handles on [`Pools`].
pub(crate) struct Shares {
    writeback: crate::pool::Share,
    table: usize,
    opens: usize,
}

impl Pools {
    pub(crate) fn new(exports: usize, plan: &Plan) -> io::Result<Self> {
        Ok(Self {
            table: plan.table,
            opens: plan.opens,
            writeback: crate::pool::Pool::new(
                crate::pool::Shape {
                    total: plan.writeback,
                    ceiling: plan.writeback_ceiling,
                    ..execute::SHAPE
                },
                exports,
            )?,
        })
    }
    pub(crate) fn share(&self, export: usize) -> io::Result<Shares> {
        let unknown = || io::Error::from(io::ErrorKind::InvalidInput);
        Ok(Shares {
            table: self.table,
            opens: self.opens,
            writeback: self.writeback.share(export).ok_or_else(unknown)?,
        })
    }
}

impl Shares {
    /// Pools for one export that serves nothing else, as fixtures need.
    #[cfg(test)]
    pub(crate) fn solo() -> Self {
        // What a 1,024 descriptor limit gives one export.
        let (table, opens) = glidenfs_kernels::descriptors::plan(1024, 1)
            .map_or((0, 0), |plan| (plan.table, plan.opens));
        Self {
            table,
            opens,
            writeback: crate::pool::Share::solo(execute::SHAPE),
        }
    }
}

pub(crate) struct LockedRoot(File);

impl LockedRoot {
    /// Lock the client tree behind `tree` against every other server.
    pub(crate) fn lock(tree: File) -> io::Result<Self> {
        // Cooperative exclusion on this host only. The launcher must fence
        // other writers before attaching persistent storage on another host.
        fs::flock(&tree, fs::FlockOperation::NonBlockingLockExclusive)?;
        Ok(Self(tree))
    }
}

impl Volume {
    #[cfg(test)]
    pub(crate) fn new(path: &Path) -> io::Result<Self> {
        Self::build(path, 1, false)
    }
    #[cfg(test)]
    fn build(path: &Path, exports: usize, persistent: bool) -> io::Result<Self> {
        // Unit fixtures share a directory without serving it.
        let private = match path.parent() {
            Some(root) if persistent => Some(File::open(root)?),
            _ => None,
        };
        Self::from_root(File::open(path)?, private, exports, Shares::solo())
    }
    /// `private` is the directory of the server's own files; without one the
    /// export keeps no recovery state.
    fn from_root(
        file: File,
        private: Option<File>,
        exports: usize,
        shares: Shares,
    ) -> io::Result<Self> {
        let metadata = file.metadata()?;
        let max_file_size = attrs::max_file_size(&file)?;
        let key = Key::from(&metadata);
        if exports == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (recovery, catalog) = if let Some(private) = private {
            let (index, catalog) = recovery::Index::load(private, &file, &metadata, exports)?;
            (Some(index), catalog)
        } else {
            (None, catalog::Catalog::new(exports))
        };
        let (root_id, pseudo, identity_key) = match &recovery {
            Some(index) => (index.root.to_vec(), index.pseudo.to_vec(), index.key),
            None => (random::<8>()?.to_vec(), random::<16>()?.to_vec(), random()?),
        };
        // Fail before READY if the filesystem cannot validate cold identities.
        if recovery.is_none() {
            recovery::object_id(&identity_key, &file, &metadata)?;
        }
        let (verifier, epoch) = instance_epoch(recovery.as_ref())?;
        let change_seed = glidenfs_kernels::change::seed(epoch)
            .ok_or_else(|| io::Error::other("change attribute epochs exhausted"))?;
        let root = Root {
            id: ObjectId::new(&root_id).ok_or_else(|| io::Error::other("root handle"))?,
            key,
            file,
        };
        Ok(Self {
            root,
            max_file_size,
            identity_key,
            identity: credentials::own_identity()?,
            open_limit: shares.opens,
            table: shares.table,
            names: glidenfs_kernels::descriptors::names(exports),
            data_slots: data::Slots::new(shares.table),
            records: None,
            pseudo,
            catalog: Mutex::new(catalog),
            listings: Mutex::default(),
            boot: random()?,
            catalog_repairs: AtomicU64::new(0),
            errors: errors::Unexpected::default(),
            //= rfc8881.txt#section-18.32.3
            //# This cookie MUST be unchanged during a single
            //# instance of the NFSv4.1 server and MUST be unique between instances
            //# of the NFSv4.1 server.
            verifier,
            change_seed,
            recovery,
            writeback: execute::Writeback::new(shares.writeback),
            #[cfg(test)]
            commit_fault: Mutex::default(),
        })
    }
    pub(crate) fn compound<'a>(
        &'a self,
        core: &'a Core,
        running: &'a Running,
        credentials: &'a Credentials,
    ) -> Files<'a> {
        Files {
            volume: self,
            core,
            running,
            credentials,
            services: None,
            current: None,
            state: None,
            saved: None,
            must_not_wait: None,
            most_read: usize::MAX,
        }
    }
    /// The first change value of this instance.
    pub(crate) fn change_seed(&self) -> u64 {
        self.change_seed
    }
    fn metadata(file: &File) -> Result<Metadata> {
        let st = file.metadata()?;
        if fs::FileType::from_raw_mode(st.mode()) == fs::FileType::Unknown {
            return Err(WRONG_TYPE);
        }
        Ok(st)
    }
    // The export never crosses a mount point (RESOLVE_NO_XDEV). XDEV is not in
    // the LOOKUP, REMOVE or READDIR error lists (RFC 8881 §15.2), so the
    // refusal is reported as ACCESS, a listed status for all three.
    fn not_across_mounts(status: Status) -> Status {
        if status == XDEV { ACCESS } else { status }
    }
    /// With `uncached`, only from what the kernel holds ([`Volume::open_at`]).
    fn child_descriptor(
        parent: &File,
        name: &[u8],
        uncached: Option<&std::cell::Cell<bool>>,
    ) -> Result<File> {
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Self::open_at(parent, name, flags, RESOLVE, uncached)
    }
    /// `openat2`, or with `uncached` only from what the kernel holds: a walk
    /// that would read the disk marks `uncached` and answers DELAY, which the
    /// caller discards.
    fn open_at(
        dir: &File,
        path: impl rustix::path::Arg,
        flags: OFlags,
        resolve: ResolveFlags,
        uncached: Option<&std::cell::Cell<bool>>,
    ) -> Result<File> {
        let cached = uncached.map_or(ResolveFlags::empty(), |_| ResolveFlags::CACHED);
        match fs::openat2(dir, path, flags, Mode::empty(), resolve | cached) {
            Ok(fd) => Ok(fd.into()),
            // EAGAIN: it would have had to wait. EINVAL: a kernel without
            // RESOLVE_CACHED; a worker reports any other cause.
            Err(e) => match uncached {
                Some(waited) if matches!(e, Errno::AGAIN | Errno::INVAL) => {
                    waited.set(true);
                    Err(DELAY)
                }
                _ => Err(Self::not_across_mounts(Status::from(e))),
            },
        }
    }
}
#[derive(Clone, Copy)]
enum Handle {
    Pseudo,
    Real(ObjectId),
}
pub(crate) struct Files<'a> {
    /// The RPCSEC_GSS services an export accepts; `None` for AUTH_SYS.
    pub(crate) services: Option<glidenfs_kernels::admission::Services>,
    volume: &'a Volume,
    core: &'a Core,
    running: &'a Running,
    /// Who this request acts as; its disk work for the caller is checked
    /// against it.
    credentials: &'a Credentials,
    current: Option<Handle>,
    state: Option<state::StateId>,
    saved: Option<(Handle, Option<state::StateId>)>,
    /// Set when this COMPOUND may not wait, for the disk or for another
    /// request; true once it would have had to.
    pub(crate) must_not_wait: Option<std::cell::Cell<bool>>,
    /// The most data one READ returns: less than asked when the reply's buffer
    /// is smaller than the request wanted.
    pub(crate) most_read: usize,
}

impl Files<'_> {
    pub(crate) fn would_have_waited(&self) -> bool {
        self.must_not_wait
            .as_ref()
            .is_some_and(std::cell::Cell::get)
    }
}
const MAX_NAME: u32 = 255;

/// A component4 as decoded: it has no XDR bound, so maxname and the name
/// rules are checked when the operation runs (RFC 8881 §14.2).
fn component(name: &[u8]) -> Result<&[u8]> {
    if name.len() > MAX_NAME as usize {
        return Err(NAMETOOLONG);
    }
    if name.is_empty() {
        return Err(INVAL);
    }
    if name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0) || private(name) {
        return Err(BADNAME);
    }
    Ok(name)
}
/// A name that is the server's own (`glidenfs_state::STAGED_PREFIX`).
fn private(name: &[u8]) -> bool {
    name.starts_with(glidenfs_state::STAGED_PREFIX)
}
fn reopen_file(file: &File, access: u32) -> Result<File> {
    // The path is formed solely from our still-live descriptor to a regular
    // file. Reopening this descriptor preserves identity across renames.
    let name = format!("/proc/self/fd/{}", file.as_raw_fd());
    Ok(OpenOptions::new()
        .read(access & 1 != 0)
        .write(access & 2 != 0)
        .open(name)?)
}
fn change_info(out: &mut Output, before: u64, after: u64) {
    out.word(1);
    out.quad(before);
    out.quad(after);
}
impl Files<'_> {
    pub(crate) fn has_handle(&self) -> bool {
        self.current.is_some()
    }
    fn handle(&self) -> Result<&Handle> {
        self.current.as_ref().ok_or(NO_FH)
    }
    /// The current object, for a namespace operation.
    fn object(&self) -> Result<ObjectId> {
        match *self.handle()? {
            Handle::Real(id) => Ok(id),
            Handle::Pseudo => Err(ROFS),
        }
    }
    // The pseudo-root holds no open, so a stateid presented there matches
    // no table entry for the current filehandle: BAD_STATEID (RFC 8881
    // 8.2.4), not the ROFS that object() gives for namespace operations.
    fn stateful_object(&self) -> Result<ObjectId> {
        match *self.handle()? {
            Handle::Real(id) => Ok(id),
            Handle::Pseudo => Err(BAD_STATE),
        }
    }
    fn set(&mut self, h: Handle) {
        self.current = Some(h);
        self.state = None;
    }
    fn lookup(&self, name: &[u8]) -> Result<ObjectId> {
        match *self.handle()? {
            Handle::Pseudo if name == b"v000" => Ok(self.volume.root.id),
            Handle::Pseudo => Err(NOENT),
            Handle::Real(dir) => self.child(dir, name),
        }
    }
    fn restore_fh(&mut self) -> Result<()> {
        let (handle, state) = self.saved.ok_or(NO_FH)?;
        // A saved object removed later in the COMPOUND is STALE at its
        // next use (RFC 8881 §15.1.2.7); one still held by an OPEN is
        // kept in the handle table and remains usable.
        if let Handle::Real(id) = handle {
            self.view(id)?;
        }
        self.current = Some(handle);
        self.state = state;
        Ok(())
    }
    fn secinfo(&mut self, op: &Secinfo<'_>, out: &mut Output, budget: Budget) -> Result<()> {
        match *op {
            Secinfo::Name(name) => {
                let name = component(name)?;
                match *self.handle()? {
                    Handle::Real(dir) => {
                        let view = self.view(dir)?;
                        let uncached = self.must_not_wait.as_ref();
                        Volume::metadata(&Volume::child_descriptor(&view.pin, name, uncached)?)?;
                    }
                    Handle::Pseudo if name == b"v000" => {}
                    Handle::Pseudo => return Err(NOENT),
                }
            }
            Secinfo::CurrentFh => {
                self.handle()?;
            }
            Secinfo::Parent => {
                // §15.2 permits SYMLINK for LOOKUPP but only
                // NOTDIR for this SECINFO_NO_NAME type error.
                if let Handle::Real(dir) = *self.handle()?
                    && self.view(dir)?.kind == ObjectKind::Symlink
                {
                    return Err(NOTDIR);
                }
                self.parent()?;
            }
        }
        if let Some(services) = self.services {
            // RFC 8881 §18.29, Kerberos V5, default QOP: one entry
            // for each service the export accepts (§2.6.3.1.1.5).
            use glidenfs_kernels::admission::{INTEGRITY, NONE, PRIVACY};
            let accepted: Vec<u32> = [NONE, INTEGRITY, PRIVACY]
                .into_iter()
                .filter(|service| services.accepts(*service))
                .collect();
            budget.check(4 + 28 * accepted.len())?;
            // discard: TryFromIntError carries no information; the size is the caller's
            out.word(u32::try_from(accepted.len()).map_err(|_| BAD_XDR)?);
            for service in accepted {
                out.word(6);
                out.opaque(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 2])?;
                out.words(&[0, service]);
            }
        } else {
            out.words(&[1, 1]);
        }
        self.current = None;
        self.state = None;
        Ok(())
    }
    fn readlink(&self, out: &mut Output) -> Result<()> {
        // RFC 8881 §18.24.4: anything but a symlink is WRONG_TYPE.
        let Handle::Real(id) = *self.handle()? else {
            return Err(WRONG_TYPE);
        };
        let view = self.view(id)?;
        if view.kind != ObjectKind::Symlink {
            return Err(WRONG_TYPE);
        }
        out.opaque(fs::readlinkat(&**view.pin, "", Vec::new())?.as_bytes())?;
        Ok(())
    }
    /// Run one decoded operation on the current filehandle.
    #[deny(clippy::wildcard_enum_match_arm)]
    pub(crate) fn execute(
        &mut self,
        op: &FileOp<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        // State answers grace, and a fenced export, for every operation it
        // decides. Those that change the disk are also refused after a failed
        // flush before their arguments are looked at.
        if op.code().storage().writeback && self.core.fenced() {
            return Err(IO);
        }
        match op {
            FileOp::PutPubFh | FileOp::PutRootFh => self.set(Handle::Pseudo),
            FileOp::PutFh(id) => {
                self.set(if *id == self.volume.pseudo {
                    Handle::Pseudo
                } else {
                    Handle::Real(self.open_handle(id)?)
                });
            }
            FileOp::SaveFh => self.saved = Some((*self.handle()?, self.state)),
            FileOp::RestoreFh => self.restore_fh()?,
            FileOp::Lookup(name) => self.set(Handle::Real(self.lookup(component(name)?)?)),
            FileOp::LookupP => self.set(self.parent()?),
            FileOp::Secinfo(secinfo) => self.secinfo(secinfo, out, budget)?,
            FileOp::GetFh => out.opaque(match self.handle()? {
                Handle::Pseudo => &self.volume.pseudo,
                Handle::Real(id) => id,
            })?,
            FileOp::Create(args) => self.create(args, out, budget)?,
            FileOp::Link(name) => self.link(name, out, budget)?,
            FileOp::ReadLink => self.readlink(out)?,
            FileOp::Rename { old, new } => self.rename((old, new), out, budget)?,
            FileOp::Setattr(args) => self.setattrs(args, out, budget)?,
            FileOp::Lock(args) | FileOp::Lockt(args) => self.locks(args, out, budget)?,
            FileOp::Locku(args) => self.unlock(args, out, budget)?,
            FileOp::FreeStateid(id) => self.free_stateid(*id, budget)?,
            FileOp::Getattr(bits) => self.attrs(*bits, out)?,
            FileOp::Verify(args) => self.verify(args, out)?,
            FileOp::Readdir(args) => self.list(args, out, budget)?,
            FileOp::Access(requested) => out.words(&self.access(*requested)?),
            FileOp::OpenDowngrade(args) => self.downgrade(args, out, budget)?,
            FileOp::TestStateid(ids) => self.test_stateids(ids, out)?,
            FileOp::Close(id) => self.close(*id, out, budget)?,
            FileOp::Write(args) => self.write(args, out, budget)?,
            FileOp::Read(args) => self.read(args, out, budget)?,
            FileOp::Commit => self.commit(out, budget)?,
            FileOp::Remove(name) => self.remove(name, out, budget)?,
            FileOp::Open(request) => self.open_request(request, out, budget)?,
        }
        Ok(())
    }
}

//! Each authority holds a pinned volume directory. No client-supplied absolute
//! paths, process working-directory changes or path concatenation during lookup.
use crate::status::{
    ACCESS, BAD_STATE, BADHANDLE, DELAY, IO, ISDIR, NO_FH, NOENT, NOTDIR, ROFS, SYMLINK,
    WRONG_TYPE, XDEV,
};
use crate::{
    budget::Budget,
    core::{Core, ObjectId, Running, Server},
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
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

mod access;
mod adopt;
pub(crate) use adopt::{Adopting, Range as AdoptedRange};
pub(crate) mod args;
mod attribute_table;
mod attrs;
pub(crate) use attrs::Bitmap;
mod attributes;
mod creation;
mod credentials;
pub(crate) mod data;
mod disk;
mod errors;
mod execute;
mod fileop;
pub(crate) use entry::{Lent, Placed, Placing};
pub(crate) use fileop::FileOp;
mod entry;
mod gate;
mod handles;
mod object;
pub(crate) mod redo;
pub(crate) use disk::durable::Directory as DurableDirectory;
/// The fault points, armed by dispatcher tests (`nfs/tests`).
#[cfg(test)]
pub(crate) use disk::durable::fault;
/// A test arms a syscall fault for its thread, then drives COMPOUND.
#[cfg(all(test, feature = "fixture"))]
pub(crate) use disk::durable::fault::arm as arm_fault;
/// The revocation marker's crash window is a fault point of its own.
pub(crate) use disk::durable::fault::{Point as FaultPoint, hit as hit_fault};
mod epoch;
#[cfg(test)]
pub(crate) mod ext4;
mod snapshot;
mod staged;
mod stat;
use attribute_table::Attribute;
use creation::Creation;
pub(crate) use disk::durable::NONE as NO_RECORD;
use disk::{AsCaller, AsServer, durable, recovery};
use handles::directory_or;
pub(crate) use snapshot::discard as discard_records;
#[cfg(test)]
pub(crate) use snapshot::{
    Entry, Kind as SnapshotKind, LIMIT as SNAPSHOT_LIMIT, Records, Snapshot,
};
#[cfg(all(test, feature = "fixture"))]
#[cfg(test)]
mod gaps;
mod locks;
mod meta;
pub(crate) use meta::{Listed, Walk};
mod namespace;
#[cfg(test)]
mod namespace_gaps;
mod open;
mod opener;
pub(crate) use opener::Opener;
mod permission;
mod resume;
pub(crate) use resume::{Saved, Token};
pub(crate) const HANDLE_BYTES: usize = object::HANDLE_BYTES;
/// The handle a client would hold of `file`.
#[cfg(test)]
pub(crate) fn handle_for_test(volume: &Volume, file: &File) -> io::Result<Vec<u8>> {
    Ok(object::of(&volume.identity_key, file)?.to_vec())
}
#[cfg(test)]
pub(crate) fn object_for_test(handle: &[u8]) -> crate::xdr::Result<ObjectId> {
    object::parse(handle)
}
#[cfg(test)]
mod persistent_rows;
mod readdir;
pub(crate) mod records;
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
pub(crate) use disk::revocation;
pub(crate) use disk::root::{VolumeRoot, reopen};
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

/// The export's root directory: the one object State never gives up.
struct Root {
    id: ObjectId,
    key: Key,
    file: File,
}

// The epoch is durable before this export serves (epoch::reserve), so every
// change value of this instance lies above every earlier one's, and the nonce
// drawn here keeps it from repeating one after a restore. An export without
// recovery state has no earlier instance to repeat. Returns the write verifier
// and the first change value.
fn instance_epoch(recovery: Option<&recovery::Index>) -> io::Result<([u8; 8], u64)> {
    let nonce = u64::from_be_bytes(random()?);
    let Some(index) = recovery else {
        let first = glidenfs_kernels::change::seed(1, nonce).ok_or(io::ErrorKind::InvalidInput)?;
        return Ok((random()?, first));
    };
    let verifier = epoch::reserve(&index.private, &index.key, &index.root, nonce)?;
    Ok((verifier, epoch::first_change(verifier, &index.key)))
}

/// The files of one export. Its opens, locks, handles, sessions and recovery
/// are State's (`core`). The locks here are leaves (ARCHITECTURE.md, "Lock
/// order") and none is held across a call into `core`.
pub(crate) struct Volume {
    root: Root,
    max_file_size: u64,
    /// [`Self::time_range`], once asked.
    times: OnceLock<(i64, i64)>,
    /// The `maxread` and `maxwrite` this export advertises.
    max_transfer: u32,
    recovery: Option<recovery::Index>,
    identity_key: [u8; 32],
    /// Who the requests of this export act as.
    identity: Policy,
    /// Requests refused because their ids are not the export's.
    unmapped: crate::report::Counter,
    /// OPEN records, and so open files, this export may hold (`descriptors`).
    open_limit: usize,
    /// Resident handles State may pin.
    table: usize,
    data_slots: data::Slots,
    /// Recovery records, until `take_records` gives them to `core`.
    records: Option<records::Records>,
    pseudo: ObjectId,
    /// Opens what State no longer holds (`glidenfs-prepare --open`).
    opener: OnceLock<Opener>,
    verifier: [u8; 8],
    /// The number of this instance among those of its volume, with recovery.
    epoch: u64,
    // First change value of every object in this instance (kernels::change).
    change_seed: u64,
    /// Marks the stateids of this instance (`volume/stateid.rs`).
    boot: [u8; 4],
    /// Objects refused because their owners are not the export's.
    outside: crate::report::Counter,
    /// 8-byte handles refused: a file gone, or a guess.
    pub(crate) bare_stale: crate::report::Counter,
    /// Opens the helper did not answer in time.
    slow_opens: crate::report::Counter,
    /// The unexpected storage errnos of this export's operations.
    pub(crate) errors: errors::Unexpected,
    writeback: execute::Writeback,
    /// What a test makes the next COMMIT's access check meet.
    commit_fault: crate::seam::CommitFault,
    /// The lock on the tree, let go after everything above has.
    tree_lock: Option<LockedRoot>,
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

/// The lock goes with its owner, not with the last copy of the descriptor: a
/// process being started holds a copy of each until it execs.
impl Drop for LockedRoot {
    fn drop(&mut self) {
        // Cannot fail for a descriptor that is open and locked; were it to,
        // closing it lets go as before.
        fs::flock(&self.0, fs::FlockOperation::Unlock).ok();
    }
}

impl LockedRoot {
    /// Write the filesystem under this tree to disk.
    pub(crate) fn sync(&self) -> io::Result<()> {
        rustix::fs::syncfs(&self.0).map_err(Into::into)
    }

    /// Lock the client tree behind `tree` against every other server.
    pub(crate) fn lock(tree: File) -> io::Result<Self> {
        // Cooperative exclusion on this host only. The launcher must fence
        // other writers before attaching persistent storage on another host.
        fs::flock(&tree, fs::FlockOperation::NonBlockingLockExclusive)?;
        Ok(Self(tree))
    }
}

impl Volume {
    /// This export is served under RPCSEC_GSS, whose channel is smaller:
    /// advertise no transfer it would refuse.
    #[cfg(feature = "krb5i")]
    pub(crate) fn advertise_protected(&mut self) {
        self.max_transfer = crate::limits::PROTECTED_TRANSFER;
    }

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
        let recovery = private
            .map(|private| recovery::Index::load(private, &file))
            .transpose()?;
        let (root_id, identity_key) = match &recovery {
            Some(index) => (index.root, index.key),
            None => {
                let identity_key = random()?;
                // Fails before READY if the file system has no handles.
                (object::of(&identity_key, &file)?, identity_key)
            }
        };
        let pseudo = object::pseudo(&identity_key)?;
        let (verifier, change_seed) = instance_epoch(recovery.as_ref())?;
        let root = Root {
            id: root_id,
            key,
            file,
        };
        Ok(Self {
            root,
            max_file_size,
            times: OnceLock::new(),
            max_transfer: crate::limits::TRANSFER,
            identity_key,
            identity: match disk::identity::owned() {
                Some(owned) => owned.policy.clone(),
                // An unconfined fixture server acts as itself.
                #[cfg(any(test, feature = "fixture"))]
                None => credentials::own_identity()?,
                #[cfg(not(any(test, feature = "fixture")))]
                None => return Err(io::Error::other("a volume is served only confined")),
            },
            unmapped: crate::report::Counter::new(),
            open_limit: shares.opens,
            table: shares.table,
            data_slots: data::Slots::new(shares.table),
            records: None,
            pseudo,
            opener: OnceLock::new(),
            boot: random()?,
            epoch: 0,
            outside: crate::report::Counter::new(),
            bare_stale: crate::report::Counter::new(),
            slow_opens: crate::report::Counter::new(),
            errors: errors::Unexpected::default(),
            //= rfc8881.txt#section-18.32.3
            //# This cookie MUST be unchanged during a single
            //# instance of the NFSv4.1 server and MUST be unique between instances
            //# of the NFSv4.1 server.
            verifier,
            change_seed,
            recovery,
            writeback: execute::Writeback::new(shares.writeback),
            commit_fault: Default::default(),
            tree_lock: None,
        })
    }
    /// The helper a confined process was handed.
    /// The oldest and newest whole seconds since 1970 the volume keeps of a
    /// file's times ([`disk::entry::time_range`]).
    pub(crate) fn time_range(&self) -> Result<(i64, i64)> {
        if let Some(range) = self.times.get() {
            return Ok(*range);
        }
        let range = disk::entry::time_range(&AsServer::server(), &self.root.file)?;
        Ok(*self.times.get_or_init(|| range))
    }
    pub(crate) fn use_opener(&mut self, opener: Opener) {
        self.opener = OnceLock::from(opener);
    }

    pub(crate) fn compound<'a>(
        &'a self,
        core: &'a Core,
        running: &'a Running,
        credentials: &'a Credentials,
        owners: Option<&'a crate::owner::Ownership>,
    ) -> Files<'a> {
        Files {
            owners,
            volume: self,
            core,
            running,
            credentials,
            services: None,
            current: None,
            state: None,
            saved: None,
            must_not_wait: None,
            moved_folder: false,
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
}

#[derive(Clone, Copy)]
enum Handle {
    Pseudo,
    Real(ObjectId),
}
pub(crate) struct Files<'a> {
    /// The RPCSEC_GSS services an export accepts; `None` for AUTH_SYS.
    pub(crate) services: Option<glidenfs_kernels::admission::Services>,
    /// Asked before an operation touches a name or object.
    owners: Option<&'a crate::owner::Ownership>,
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
    /// The RENAME just performed moved a folder, whatever the gate saw there.
    moved_folder: bool,
}

impl Files<'_> {
    pub(crate) fn would_have_waited(&self) -> bool {
        self.must_not_wait
            .as_ref()
            .is_some_and(std::cell::Cell::get)
    }
}
const MAX_NAME: u32 = glidenfs_wire::owner::NAME_MOST;

/// A component4 as decoded: it has no XDR bound, so maxname and the name
/// rules are checked when the operation runs (RFC 8881 §14.2).
fn component(name: &[u8]) -> Result<&[u8]> {
    glidenfs_wire::owner::name_refused(name).map_or(Ok(name), Err)
}
/// A name that is the server's own.
fn private(name: &[u8]) -> bool {
    name.starts_with(glidenfs_state::STAGED_PREFIX)
}
fn change_info(out: &mut Output, before: u64, after: u64) {
    out.word(1);
    out.quad(before);
    out.quad(after);
}
impl<'a> Files<'a> {
    /// The authority of this request's user.
    fn caller(&self) -> AsCaller<'a> {
        AsCaller::caller(self.credentials)
    }
    pub(crate) fn has_handle(&self) -> bool {
        self.current.is_some()
    }
    pub(crate) fn has_filehandle(&self) -> bool {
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
                        let who = self.caller();
                        Volume::metadata(&disk::caller::lookup(&who, &view.pin, name, uncached)?)?;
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
        out.opaque(disk::held::target(&view.pin)?.as_bytes())?;
        Ok(())
    }
    /// Run one decoded operation on the current filehandle, once no grant is
    /// in its way.
    pub(crate) fn execute(
        &mut self,
        op: &FileOp<'_>,
        out: &mut Output,
        budget: Budget,
    ) -> Result<()> {
        let watch = self.watch(op)?;
        #[cfg(test)]
        crate::testing::watched(op);
        let result = self.perform(op, out, budget);
        if let Some(watch) = watch {
            self.seen(op, watch, result.is_ok());
        }
        result
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn perform(&mut self, op: &FileOp<'_>, out: &mut Output, budget: Budget) -> Result<()> {
        // State answers grace, and a fenced export, for every operation it
        // decides. Those that change the disk are also refused after a failed
        // flush before their arguments are looked at.
        if op.code().storage().writeback && self.core.fenced() {
            return Err(IO);
        }
        match op {
            FileOp::PutPubFh | FileOp::PutRootFh => self.set(Handle::Pseudo),
            FileOp::PutFh(id) => {
                self.set(if **id == *self.volume.pseudo {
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

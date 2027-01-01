//! Each authority holds a pinned volume directory. No client-supplied absolute
//! paths, process working-directory changes or path concatenation during lookup.
use crate::account::Account;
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
    claim::PortPolicy,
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
    fs::{File, Metadata},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt},
    },
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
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
pub(crate) use entry::{Lent, PLAIN, Placed, Placing};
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
mod takeover;
pub(crate) use storage::{HOST, require_durable};
pub(crate) use takeover::{CarriedDescriptor, CarriedShared, CarriedVolume};
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod unprivileged;
#[cfg(test)]
mod wire;
mod writeback;
use args::Secinfo;
pub(crate) use disk::root::VolumeRoot;
pub(crate) use stateid::StateId;
pub(crate) use writeback::hold_back;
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
    /// The source ports its callers may use.
    ports: PortPolicy,
    /// Requests refused because their ids are not the export's.
    unmapped: crate::report::Counter,
    /// OPEN records, and so open files, this export may hold (`descriptors`).
    open_limit: usize,
    /// Resident handles State may pin.
    table: usize,
    data_slots: data::Slots,
    /// What this volume holds of the machine.
    account: Arc<Account>,
    /// Recovery records, until `take_records` gives them to `core`.
    records: Option<records::Records>,
    pseudo: ObjectId,
    verifier: [u8; 8],
    /// The number of this instance among those of its volume, with recovery.
    epoch: u64,
    // First change value of every object in this instance (kernels::change).
    change_seed: u64,
    /// Marks the stateids of this instance (`volume/stateid.rs`).
    boot: [u8; 4],
    /// The files kept for plain opens (`volume/entry.rs`), and how many.
    plain_kept: OnceLock<Mutex<HashMap<ObjectId, u64>>>,
    plain_count: AtomicUsize,
    /// Held while one of their names is made or removed.
    plain_names: Mutex<()>,
    /// Objects refused because their owners are not the export's.
    outside: crate::report::Counter,
    /// 8-byte handles refused: a file gone, or a guess.
    pub(crate) bare_stale: crate::report::Counter,
    /// The unexpected storage errnos of this export's operations.
    pub(crate) errors: errors::Unexpected,
    writeback: execute::Writeback,
    /// What a test makes the next COMMIT's access check meet.
    commit_fault: crate::seam::CommitFault,
    /// The lock on the tree, let go after everything above has.
    tree_lock: Option<LockedRoot>,
}
/// The machine-wide pools every volume draws on (verify/isolation-design.md
/// 3.3, M4), and what one volume may draw.
pub(crate) struct Pools {
    writeback: Arc<crate::pool::Pool>,
    /// A volume's resident objects and OPEN records, at most.
    table: usize,
    opens: usize,
}

/// One volume's handles on [`Pools`].
pub(crate) struct Shares {
    writeback: crate::pool::Share,
    account: Arc<Account>,
    table: usize,
    opens: usize,
}

impl Pools {
    pub(crate) fn new(plan: &Plan) -> Self {
        Self {
            table: plan.table,
            opens: plan.opens,
            writeback: crate::pool::Pool::new(crate::pool::Shape {
                total: plan.writeback,
                ceiling: plan.writeback_ceiling,
                reserve: execute::SHAPE.reserve.min(plan.writeback / 4),
                ..execute::SHAPE
            }),
        }
    }

    pub(crate) fn share(&self, account: Arc<Account>) -> Shares {
        Shares {
            account,
            table: self.table,
            opens: self.opens,
            writeback: self.writeback.share(),
        }
    }
}

/// How a volume serves before [`Volume::serve_as`] gives it its own identity.
fn first_policy() -> io::Result<(Policy, PortPolicy)> {
    if disk::identity::confined() {
        let policy = Policy {
            window: disk::identity::ids(),
            root_squash: false,
            forced: None,
        };
        return Ok((policy, PortPolicy::Privileged));
    }
    // An unconfined fixture server acts as itself and takes any source port.
    #[cfg(any(test, feature = "fixture"))]
    {
        Ok((credentials::own_identity()?, PortPolicy::Any))
    }
    #[cfg(not(any(test, feature = "fixture")))]
    Err(io::Error::other("a volume is served only confined"))
}

impl Shares {
    /// Pools for one volume that serves nothing else, as fixtures need.
    #[cfg(test)]
    pub(crate) fn solo() -> Self {
        // What a 4,096 descriptor limit gives: a volume draws a quarter of the
        // pool, and the OPEN and listing fixtures hold some 200 objects.
        let (table, opens) = glidenfs_kernels::descriptors::plan(4096)
            .map_or((0, 0), |plan| (plan.table, plan.opens));
        #[allow(clippy::expect_used, reason = "a fixture's own pool holds its floors")]
        let account = Account::solo().expect("an account of its own pool");
        Self {
            account,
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
        Self::from_root(File::open(path)?, private, exports, Shares::solo(), None)
    }
    /// `private` is the directory of the server's own files; without one the
    /// export keeps no recovery state.
    fn from_root(
        file: File,
        private: Option<File>,
        exports: usize,
        shares: Shares,
        inherited: Option<&CarriedVolume>,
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
                let identity_key = match inherited {
                    Some(from) => from.identity_key,
                    None => random()?,
                };
                // Fails before READY if the file system has no handles.
                (object::of(&identity_key, &file)?, identity_key)
            }
        };
        let pseudo = object::pseudo(&identity_key)?;
        // A successor is the same instance: it reserves no epoch and draws
        // nothing a client can see.
        let (verifier, change_seed, boot, epoch) = match inherited {
            Some(from) => (from.verifier, from.change_seed, from.boot, from.epoch),
            None => {
                let (verifier, change_seed) = instance_epoch(recovery.as_ref())?;
                (verifier, change_seed, random()?, 0)
            }
        };
        let root = Root {
            id: root_id,
            key,
            file,
        };
        let (identity, ports) = first_policy()?;
        let volume = Self {
            root,
            max_file_size,
            times: OnceLock::new(),
            max_transfer: crate::limits::TRANSFER,
            identity_key,
            identity,
            ports,
            unmapped: crate::report::Counter::new(),
            open_limit: shares.opens,
            table: shares.table,
            data_slots: data::Slots::new(shares.table, Arc::clone(&shares.account)),
            account: Arc::clone(&shares.account),
            records: None,
            pseudo,
            boot,
            epoch,
            plain_kept: OnceLock::new(),
            plain_count: AtomicUsize::new(0),
            plain_names: Mutex::default(),
            outside: crate::report::Counter::new(),
            bare_stale: crate::report::Counter::new(),
            errors: errors::Unexpected::default(),
            //= rfc8881.txt#section-18.32.3
            //# This cookie MUST be unchanged during a single
            //# instance of the NFSv4.1 server and MUST be unique between instances
            //# of the NFSv4.1 server.
            verifier,
            change_seed,
            recovery,
            writeback: execute::Writeback::new(shares.writeback).timed(shares.account),
            commit_fault: Default::default(),
            tree_lock: None,
        };
        // A confined server opens handles itself: before READY, that it can.
        if disk::identity::confined() {
            volume.check_handles()?;
        }
        Ok(volume)
    }
    /// The oldest and newest whole seconds since 1970 the volume keeps of a
    /// file's times ([`disk::entry::time_range`]).
    pub(crate) fn time_range(&self) -> Result<(i64, i64)> {
        if let Some(range) = self.times.get() {
            return Ok(*range);
        }
        let range = disk::entry::time_range(&AsServer::server(), &self.root.file)?;
        Ok(*self.times.get_or_init(|| range))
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
            current: None,
            state: None,
            saved: None,
            must_not_wait: None,
            moved_folder: false,
            most_read: usize::MAX,
        }
    }
    pub(crate) fn account(&self) -> &Arc<Account> {
        &self.account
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
    fn secinfo(&mut self, op: &Secinfo<'_>, out: &mut Output) -> Result<()> {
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
        out.words(&[1, 1]);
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
            FileOp::Secinfo(secinfo) => self.secinfo(secinfo, out)?,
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

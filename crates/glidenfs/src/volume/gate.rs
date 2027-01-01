//! Where what a request touches lies, as chains of fileids from the export
//! root, and the question asked before it runs: is a grant in the way?
//!
//! A folder is placed by climbing `..`. A file is placed by the folder it was
//! last found in; a file with several names, or one found before any owner
//! came, is not known, and asking for it takes back everything lent.
use super::args::WriteAt;
use super::*;
use crate::owner::{Ownership, Pass, Reach, Running, parents::Changed};
use crate::status::{DELAY, NOENT, NOTDIR, STALE};
use glidenfs_kernels::ownership::{
    Node, NodeId, is_covered, parents,
    room::{BLOCK, Disk, OWN, Takes},
};
use glidenfs_state::ClientId;

/// How deep a folder can lie and still be lent or placed.
const DEPTH: usize = 4096;

/// What an operation puts its hands on.
#[derive(Clone, Copy)]
enum Touch<'a> {
    /// No name and no object: state of the client's own.
    Nothing,
    /// The current object, or names looked up in it.
    Current,
    /// REMOVE: the folder, and what the name shows.
    Unlinks(&'a [u8]),
    /// RENAME: both folders, what moves and what it lands on.
    Renames(&'a [u8], &'a [u8]),
    /// LINK: the folder and the object that gets another name.
    Links,
}

/// How often an operation is placed again when names are taken meanwhile: one
/// that loses every time is told to wait.
const PLACINGS: usize = 4;

#[deny(clippy::wildcard_enum_match_arm)]
fn touch<'a>(op: &'a FileOp<'a>) -> Touch<'a> {
    match op {
        FileOp::PutPubFh
        | FileOp::PutRootFh
        | FileOp::PutFh(_)
        | FileOp::SaveFh
        | FileOp::RestoreFh
        | FileOp::GetFh
        | FileOp::Close(_)
        | FileOp::OpenDowngrade(_)
        | FileOp::Locku(_)
        | FileOp::FreeStateid(_)
        | FileOp::TestStateid(_) => Touch::Nothing,
        FileOp::Access(_)
        | FileOp::Commit
        | FileOp::Create(_)
        | FileOp::Getattr(_)
        | FileOp::Lock(_)
        | FileOp::Lockt(_)
        | FileOp::Lookup(_)
        | FileOp::LookupP
        | FileOp::Open(_)
        | FileOp::Read(_)
        | FileOp::Readdir(_)
        | FileOp::ReadLink
        | FileOp::Secinfo(_)
        | FileOp::Setattr(_)
        | FileOp::Verify(_)
        | FileOp::Write(_) => Touch::Current,
        FileOp::Remove(name) => Touch::Unlinks(name),
        FileOp::Rename { old, new } => Touch::Renames(old, new),
        FileOp::Link(_) => Touch::Links,
    }
}

/// What a plain operation takes of the volume.
fn takes(op: &FileOp<'_>) -> Takes {
    match op {
        FileOp::Write(args) => Takes::Write {
            offset: match args.at {
                WriteAt::Offset(offset) => offset,
                // Wherever the end is, no offset takes more blocks than one
                // that ends a block.
                WriteAt::End => BLOCK - 1,
            },
            len: u64::try_from(args.data.len()).unwrap_or(u64::MAX),
        },
        // A folder is the dearest of what CREATE makes.
        FileOp::Create(_) => Takes::Folder,
        FileOp::Open(args) if matches!(&args.create, Ok((create, _)) if !matches!(create, Creation::Existing)) => {
            Takes::File
        }
        _ => Takes::Nothing,
    }
}

/// What a request on a watched export holds while it runs one operation.
pub(super) struct Watch<'a> {
    owners: &'a Ownership,
    _pass: Pass<'a>,
    stamp: u64,
    /// The folder a name may be found in by this operation.
    folder: Option<ObjectId>,
    /// Objects whose remembered folder the operation makes wrong, and what
    /// else it may make wrong.
    renamed: Vec<(ObjectId, Changed)>,
}

/// A name an operation takes: its folder, the name and the inode of the folder
/// it showed, if it showed one.
type Taken<'n> = (ObjectId, &'n [u8], Option<u64>);

/// What an operation reaches: what it touches, what it moves and whose
/// remembered folder it makes wrong.
struct Placed<'n> {
    touched: Vec<Node>,
    /// The folder an object comes into.
    into: Vec<Node>,
    /// Folders whose name goes, with all below them.
    moved: Vec<Node>,
    /// Anything else whose name goes.
    unnamed: Vec<Node>,
    /// The folders in which a name is taken, whether or not it names anything
    /// yet.
    taking: Vec<Node>,
    /// What each of those names showed.
    names: Vec<Taken<'n>>,
    renamed: Vec<(ObjectId, Changed)>,
    /// The inodes of those whose chain is not known.
    lost: Vec<u64>,
}

/// The inode of the folder a name was found to show, from [`Volume::named`].
fn folder_of(found: Option<&(ObjectId, Node, bool)>) -> Option<u64> {
    let (_, chain, folder) = found?;
    chain.last().filter(|_| *folder).map(|node| node.0)
}

impl<'a> Files<'a> {
    /// The folder the current handle names, when it names an object.
    fn current_object(&self) -> Option<ObjectId> {
        match self.current {
            Some(Handle::Real(id)) => Some(id),
            Some(Handle::Pseudo) | None => None,
        }
    }

    /// What a change of a name of `id`, at `chain`, may make wrong. `carries`:
    /// a folder goes with the name. One whose inode is not told is taken for
    /// a folder too.
    fn name_changed(&self, id: ObjectId, chain: &Node, carries: bool) -> Changed {
        if carries {
            return Changed::Folder;
        }
        chain
            .last()
            .map(|node| node.0)
            .or_else(|| self.volume.inode_of(self.core, id))
            .map_or(Changed::Folder, Changed::Name)
    }

    /// Where what `touched_by` reaches lies, as grants are placed.
    fn placed<'n>(&self, owners: &Ownership, touched_by: Touch<'n>) -> Result<Placed<'n>> {
        let mut touched = Vec::new();
        let mut into = Vec::new();
        let mut moved = Vec::new();
        let mut unnamed = Vec::new();
        let mut taking = Vec::new();
        let mut names = Vec::new();
        let mut renamed = Vec::new();
        let current = self.current_object();
        let saved = match self.saved {
            Some((Handle::Real(id), _)) => Some(id),
            Some((Handle::Pseudo, _)) | None => None,
        };
        let volume = self.volume;
        let core = self.core;
        let mut lost = Vec::new();
        let mut note = |id: ObjectId, chain: &Node| {
            if chain.is_empty()
                && let Some(inode) = volume.inode_of(core, id)
            {
                lost.push(inode);
            }
        };
        let place = |id| volume.chain_of(core, owners, id);
        match touched_by {
            Touch::Nothing => {}
            Touch::Current => {
                if let Some(id) = current {
                    let chain = place(id)?;
                    note(id, &chain);
                    touched.push(chain);
                }
            }
            Touch::Unlinks(name) => {
                if let Some(dir) = current {
                    let chain = place(dir)?;
                    taking.push(chain.clone());
                    touched.push(chain);
                    if let Some((id, chain, folder)) = self.takes_name(dir, name, &mut names)? {
                        note(id, &chain);
                        // A folder REMOVE takes is empty: none moves.
                        renamed.push((id, self.name_changed(id, &chain, false)));
                        if folder { &mut moved } else { &mut unnamed }.push(chain);
                    }
                }
            }
            Touch::Renames(old, new) => {
                for (dir, name, target) in [(saved, old, false), (current, new, true)] {
                    let Some(dir) = dir else { continue };
                    let chain = place(dir)?;
                    if target {
                        into.push(chain.clone());
                    }
                    taking.push(chain.clone());
                    touched.push(chain);
                    if let Some((id, chain, folder)) = self.takes_name(dir, name, &mut names)? {
                        note(id, &chain);
                        renamed.push((id, self.name_changed(id, &chain, folder)));
                        if folder { &mut moved } else { &mut unnamed }.push(chain);
                    }
                }
            }
            Touch::Links => {
                if let Some(dir) = current {
                    let chain = place(dir)?;
                    into.push(chain.clone());
                    touched.push(chain);
                }
                if let Some(id) = saved {
                    let chain = place(id)?;
                    note(id, &chain);
                    renamed.push((id, self.name_changed(id, &chain, false)));
                    touched.push(chain);
                }
            }
        }
        Ok(Placed {
            touched,
            into,
            moved,
            unnamed,
            taking,
            names,
            renamed,
            lost,
        })
    }

    /// What the name an operation takes shows ([`Volume::named`]), noted in
    /// `names` to be looked at again once claimed.
    fn takes_name<'n>(
        &self,
        dir: ObjectId,
        name: &'n [u8],
        names: &mut Vec<Taken<'n>>,
    ) -> Result<Option<(ObjectId, Node, bool)>> {
        let found = self.volume.named(self.core, dir, name)?;
        names.push((dir, name, folder_of(found.as_ref())));
        Ok(found)
    }

    /// Whether what was claimed for `names` is still what they show
    /// (`parents::claim_stands`).
    fn claim_stands(&self, names: &[Taken<'_>]) -> Result<bool> {
        for &(dir, name, claimed) in names {
            let shows = self.volume.folder_shown(self.core, dir, name)?;
            if !parents::claim_stands(claimed, shows) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Ask whether `op` may run. NFS4ERR_DELAY while a grant is in its way.
    pub(super) fn watch(&mut self, op: &FileOp<'_>) -> Result<Option<Watch<'a>>> {
        let Some(owners) = self.owners else {
            return Ok(None);
        };
        let touched_by = touch(op);
        if matches!(touched_by, Touch::Nothing) {
            return Ok(None);
        }
        let mut pass = owners.enter()?;
        let Pass::Watched(running) = &mut pass else {
            return Ok(Some(Watch {
                owners,
                _pass: pass,
                stamp: u64::MAX,
                folder: None,
                renamed: Vec::new(),
            }));
        };
        // Before any chain of this operation is read.
        running.read_at = owners.parents.stamp();
        // Placing what is touched asks the disk, and a step may write it: a
        // request that may not wait goes on only where neither is needed.
        if self.must_not_wait.is_some() {
            if !self.admit_kept(owners, running, &touched_by, op)? {
                return Err(self.waits());
            }
            return Ok(Some(Watch {
                owners,
                stamp: owners.parents.stamp(),
                folder: self.current_object(),
                _pass: pass,
                renamed: Vec::new(),
            }));
        }
        let client = self.running.client().unwrap_or(ClientId(0));
        let core = self.core;
        // A holder that gives a name under its own grant by a plain request
        // does it past its log: that grant's index may then lack a file. The
        // name goes in the current folder.
        let names = matches!(
            op,
            FileOp::Link(_) | FileOp::Rename { .. } | FileOp::Create(_)
        ) || matches!(op, FileOp::Open(_)) && takes(op) != Takes::Nothing;
        let (stamp, renamed) = self.place_and_claim(owners, running, client, touched_by)?;
        let current = self.current_object();
        // Before the operation runs, so that no index lacking the new name is
        // asked once the name is there.
        if names && let Some((owner, _)) = owners.lent_to(client) {
            let folder = match current {
                Some(id) => self.volume.chain_of(core, owners, id)?,
                None => Node::new(),
            };
            owners.index_spoil(owner, &folder)?;
        }
        match takes(op) {
            Takes::Nothing => {}
            change => owners.room_for(core, client, change)?,
        }
        Ok(Some(Watch {
            owners,
            _pass: pass,
            stamp,
            folder: current,
            renamed,
        }))
    }

    /// Place what `touched_by` reaches and claim it for `client`: the stamp
    /// its chains were read under, and what is renamed. What a name shows may
    /// change before the claim on it is made: it is then read again, a few
    /// times, and then the client is told to wait. A folder put under a name
    /// by what takes no name away is seen by looking again once claimed.
    fn place_and_claim(
        &self,
        owners: &Ownership,
        running: &mut Running<'_>,
        client: ClientId,
        touched_by: Touch<'_>,
    ) -> Result<(u64, Vec<(ObjectId, Changed)>)> {
        for _ in 0..PLACINGS {
            running.read_at = owners.parents.stamp();
            let seen = owners.moves_ended()?;
            let stamp = owners.parents.stamp();
            let Placed {
                touched,
                into,
                moved,
                unnamed,
                taking,
                names,
                renamed,
                lost,
            } = self.placed(owners, touched_by)?;
            // Of a request that takes no name there is nothing to look at again.
            if !names.is_empty() {
                crate::seam::before_claim();
            }
            let reach = Reach {
                touched,
                into,
                moved,
                unnamed,
                taking,
                seen,
                lost,
            };
            // The claim made stays while the names are read again.
            if owners.access(self.core, running, client, reach)? && self.claim_stands(&names)? {
                // Before it runs: a chain read meanwhile is not kept past
                // `seen`. Only once admitted: a stamp of its own made before
                // would have it read everything again, every time.
                for (id, changed) in &renamed {
                    owners.parents.forget(*id, *changed);
                }
                return Ok((stamp, renamed));
            }
        }
        Err(DELAY)
    }

    /// Admit an operation on the current object from what is kept alone: its
    /// chain, and the copy of the grants. False: ask on a thread that may
    /// wait.
    fn admit_kept(
        &self,
        owners: &Ownership,
        running: &mut Running<'_>,
        touched_by: &Touch<'_>,
        op: &FileOp<'_>,
    ) -> Result<bool> {
        if !matches!(touched_by, Touch::Current) || takes(op) != Takes::Nothing {
            return Ok(false);
        }
        let touched = match self.current_object() {
            Some(id) => match owners.parents.chain(id) {
                Some(chain) => vec![chain],
                None => return Ok(false),
            },
            None => Vec::new(),
        };
        let client = self.running.client().unwrap_or(ClientId(0));
        owners.admit_on_copy(running, client, &touched)
    }

    /// After the operation: remember where an object was found, and forget
    /// where renamed ones were.
    pub(super) fn seen(&mut self, op: &FileOp<'_>, watch: Watch<'_>, ran: bool) {
        let moved_folder = std::mem::take(&mut self.moved_folder);
        for (id, changed) in &watch.renamed {
            watch.owners.parents.forget(*id, *changed);
        }
        // Whatever the gate saw under the names, none at all included.
        if moved_folder {
            watch.owners.parents.folder_moved();
        }
        let found = matches!(op, FileOp::Lookup(_) | FileOp::Open(_) | FileOp::Create(_));
        if let (true, true, Some(folder), Some(Handle::Real(id))) =
            (ran, found, watch.folder, self.current)
            && folder != id
        {
            watch.owners.parents.remember(id, folder, watch.stamp);
            self.reached(watch.owners, folder, id);
        }
    }
}

impl Files<'_> {
    /// An owner's own LOOKUP of a file in a folder it is lent: its changes of
    /// it may run there, however many names it has.
    fn reached(&self, owners: &Ownership, folder: ObjectId, file: ObjectId) {
        let Some(client) = self.running.client() else {
            return;
        };
        let Some((owner, lent)) = owners.lent_to(client) else {
            return;
        };
        // A folder that cannot be placed records nothing: the holder is asked
        // to look again.
        let Ok(pin) = self.volume.pin_of(self.core, folder) else {
            return;
        };
        let Ok(chain) = self.volume.climb_chain(&pin) else {
            return;
        };
        for (grant, node) in &lent {
            if is_covered(node, &chain) {
                owners.reached.found(owner, file, (*grant, folder));
            }
        }
    }
}

impl Volume {
    /// A descriptor of `id`, opened again when State has given its own up.
    pub(super) fn pin_of(&self, core: &Core, id: ObjectId) -> Result<Arc<data::Descriptor>> {
        if let Some(view) = core.view(id) {
            return Ok(view.pin);
        }
        let native = object::verified(&self.identity_key, &id).ok_or(STALE)?;
        let pinned = self.reopen(&native)?;
        if pinned.id != id {
            return Err(STALE);
        }
        Ok(data::Descriptor::pin(pinned.file))
    }

    /// A descriptor that writes to `id`, for what will be written out.
    #[allow(clippy::unused_self, reason = "it is the volume's file it opens")]
    pub(crate) fn writer(&self, pin: &File) -> Result<File> {
        disk::server::open_allowed(&AsServer::server(), pin, 2)
    }

    /// The fileids from the export root to the directory behind `dir`.
    pub(super) fn climb_chain(&self, dir: &File) -> Result<Node> {
        let server = AsServer::server();
        let mut here = dir.try_clone()?;
        let mut chain = Vec::new();
        loop {
            let metadata = here.metadata()?;
            chain.push(NodeId(metadata.ino()));
            if Key::from(&metadata) == self.root.key {
                break;
            }
            if chain.len() >= DEPTH {
                return Err(STALE);
            }
            here = disk::server::parent(&server, &here).map_err(|e| match e {
                Errno::XDEV | Errno::NOENT => STALE,
                other => other.into(),
            })?;
            // The file system's root is its own parent: moved out.
            if Key::from(&here.metadata()?) == Key::from(&metadata) {
                return Err(STALE);
            }
        }
        chain.reverse();
        Ok(chain)
    }

    /// The chain of `id`, empty when it is not known.
    pub(crate) fn chain_of(&self, core: &Core, owners: &Ownership, id: ObjectId) -> Result<Node> {
        if let Some(chain) = owners.parents.chain(id) {
            return Ok(chain);
        }
        let stamp = owners.parents.stamp();
        let chain = self.read_chain(core, owners, id)?;
        owners.parents.keep_chain(id, &chain, stamp);
        Ok(chain)
    }

    fn read_chain(&self, core: &Core, owners: &Ownership, id: ObjectId) -> Result<Node> {
        let pin = self.pin_of(core, id)?;
        let metadata = Self::metadata(&pin)?;
        if metadata.is_dir() {
            return self.climb_chain(&pin);
        }
        let remembered = owners.parents.of(id).and_then(|folder| {
            // A folder that has gone places nothing: not known.
            let folder = self.pin_of(core, folder).ok()?;
            let mut chain = self.climb_chain(&folder).ok()?;
            chain.push(NodeId(metadata.ino()));
            Some(chain)
        });
        Ok(parents::touched(metadata.nlink(), remembered))
    }

    /// The folder `dir` and what `name` shows in it, if anything.
    fn looked_up(
        &self,
        core: &Core,
        dir: ObjectId,
        name: &[u8],
    ) -> Result<Option<(Arc<data::Descriptor>, File)>> {
        // A name the operation itself will refuse touches nothing.
        let Ok(name) = component(name) else {
            return Ok(None);
        };
        let folder = self.pin_of(core, dir)?;
        if !Self::metadata(&folder)?.is_dir() {
            return Ok(None);
        }
        match disk::server::lookup(&AsServer::server(), &folder, name, None) {
            Ok(file) => Ok(Some((folder, file))),
            Err(NOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The inode of the folder `name` shows in `dir`, if it shows one.
    fn folder_shown(&self, core: &Core, dir: ObjectId, name: &[u8]) -> Result<Option<u64>> {
        let Some((_, file)) = self.looked_up(core, dir, name)? else {
            return Ok(None);
        };
        let metadata = Self::metadata(&file)?;
        Ok(metadata.is_dir().then(|| metadata.ino()))
    }

    /// What `name` shows in the folder `dir`, its chain, and whether it is a
    /// folder; a file with several names is not known.
    fn named(
        &self,
        core: &Core,
        dir: ObjectId,
        name: &[u8],
    ) -> Result<Option<(ObjectId, Node, bool)>> {
        let Some((folder, file)) = self.looked_up(core, dir, name)? else {
            return Ok(None);
        };
        let metadata = Self::metadata(&file)?;
        let id = object::of(&self.identity_key, &file)?;
        let mut chain = self.climb_chain(&folder)?;
        chain.push(NodeId(metadata.ino()));
        let chain = if metadata.is_dir() {
            chain
        } else {
            parents::touched(metadata.nlink(), Some(chain))
        };
        Ok(Some((id, chain, metadata.is_dir())))
    }

    /// The object a handle names, as sent by an owner.
    pub(crate) fn object_of(&self, handle: &[u8]) -> Result<ObjectId> {
        object::parse(handle)
    }

    /// The folder whose chain is `chain`: each name is looked for by its inode
    /// number. STALE if it is not there.
    pub(crate) fn folder_at(&self, core: &Core, chain: &[NodeId]) -> Result<ObjectId> {
        let server = AsServer::server();
        let mut here = self.root.id;
        for node in chain.iter().skip(1) {
            let pin = self.pin_of(core, here)?;
            let dir = disk::server::flushable(&server, &pin)?;
            let mut found = None;
            for entry in fs::Dir::new(dir)? {
                let entry = entry?;
                let name = entry.file_name().to_bytes();
                if entry.ino() != node.0 || matches!(name, b"." | b"..") {
                    continue;
                }
                let file = disk::server::lookup(&server, &pin, name, None)?;
                found = Some(object::of(&self.identity_key, &file)?);
                break;
            }
            here = found.ok_or(STALE)?;
        }
        Ok(here)
    }

    /// The chain of the folder a handle names, for GRANT.
    pub(crate) fn folder_chain(&self, core: &Core, handle: &[u8]) -> Result<Node> {
        let id = object::parse(handle)?;
        let pin = self.pin_of(core, id)?;
        if !Self::metadata(&pin)?.is_dir() {
            return Err(NOTDIR);
        }
        let climbed = self.climb_chain(&pin)?;
        // Read after the climb. One removed later is refused as a move.
        Ok(parents::folder(Self::metadata(&pin)?.nlink(), climbed))
    }

    /// The chains of `objects`; empty for one that cannot be placed.
    pub(crate) fn chains_of(
        &self,
        core: &Core,
        owners: &Ownership,
        objects: &[ObjectId],
    ) -> Vec<Node> {
        objects
            .iter()
            .map(|id| self.chain_of(core, owners, *id).unwrap_or_default())
            .collect()
    }

    /// `None` when `id` cannot be looked at.
    pub(crate) fn inode_of(&self, core: &Core, id: ObjectId) -> Option<u64> {
        let pin = self.pin_of(core, id).ok()?;
        Some(Self::metadata(&pin).ok()?.ino())
    }

    /// Every inode in the folders of `todo` and below, into `found`, stopping
    /// between folders once `slice` are found: the rest stays in `todo`. No
    /// file is looked at but to tell a folder. False: more than `most` were
    /// found, and a folder was left half read.
    pub(crate) fn inodes_in(
        &self,
        core: &Core,
        todo: &mut Vec<ObjectId>,
        (slice, most): (usize, usize),
        found: &mut Vec<u64>,
    ) -> Result<bool> {
        let server = AsServer::server();
        while found.len() < slice {
            let Some(folder) = todo.pop() else { break };
            let pin = self.pin_of(core, folder)?;
            for entry in fs::Dir::new(disk::server::flushable(&server, &pin)?)? {
                let entry = entry?;
                let name = entry.file_name().to_bytes();
                if matches!(name, b"." | b"..") || crate::volume::private(name) {
                    continue;
                }
                found.push(entry.ino());
                if found.len() > most {
                    return Ok(false);
                }
                if matches!(
                    entry.file_type(),
                    fs::FileType::Directory | fs::FileType::Unknown
                ) {
                    let file = disk::server::lookup(&server, &pin, name, None)?;
                    if Self::metadata(&file)?.is_dir() {
                        todo.push(object::of(&self.identity_key, &file)?);
                    }
                }
            }
        }
        Ok(true)
    }

    /// What a GRANT may promise: what the file system has free for anyone,
    /// less what the server makes for itself.
    pub(crate) fn free_disk(&self) -> Result<Disk> {
        let stat = fs::fstatvfs(&self.root.file)?;
        Ok(Disk {
            blocks: (stat.f_bavail.saturating_mul(stat.f_frsize) / BLOCK)
                .saturating_sub(OWN.blocks),
            inodes: stat.f_favail.saturating_sub(OWN.inodes),
        })
    }

    /// A descriptor on the export's file system, to ask it for its room.
    pub(crate) fn filesystem(&self) -> Result<File> {
        disk::server::flushable(&AsServer::server(), &self.root.file)
    }

    /// Fail unless the export lies where an owner's sync can be kept.
    pub(crate) fn require_ext4(&self) -> io::Result<()> {
        storage::require_ext4(&self.root.file)
    }

    /// Where the server keeps its own files; `None` without recovery.
    pub(crate) fn private_directory(&self) -> io::Result<Option<DurableDirectory>> {
        self.recovery
            .as_ref()
            .map(|index| DurableDirectory::of(&index.private))
            .transpose()
    }
}

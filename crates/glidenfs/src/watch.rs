//! What the ownership table is asked and answers, and what the shell round it
//! does, told to one watcher: the simulator, which fails a story where a step is
//! one the lending model cannot take. Fixture builds only, and nothing is
//! gathered while nobody watches.
use glidenfs_kernels::ownership::{
    Node,
    server::{Event, Reply, Server},
};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

/// One thing done.
#[allow(missing_docs, reason = "the fields are the table's own, by name")]
pub enum Fact<'a> {
    /// The table is about to take `event`. Said under its lock, as is the next.
    Step { table: &'a Server, event: &'a Event },
    /// It took it.
    Stepped { table: &'a Server, reply: &'a Reply },
    /// The table is on disk.
    Saved { table: &'a Server },
    /// The table a server starts with.
    Loaded { table: &'a Server },
    /// Request `id` runs on `node`, moving it or not.
    Running {
        id: u64,
        node: &'a Node,
        moves: bool,
    },
    /// Those requests are over.
    Over { ids: &'a [u64] },
    /// What held for the whole of a GRANT of `owner`: the folders of what other
    /// clients use, and whether State waited for reclaims.
    Granted {
        owner: u128,
        used: &'a [Node],
        reclaiming: bool,
    },
    /// The change at `seq` of `owner`'s log is carried out on the disk;
    /// `makes`, one that makes a file.
    Ran { owner: u128, seq: u64, makes: bool },
    /// The index of the folder `node` is whole: what it lists, and every inode
    /// a walk now finds under the folder.
    Indexed {
        owner: u128,
        node: &'a Node,
        listed: &'a [u64],
        found: &'a [u64],
    },
    /// A step of a walk left names for the next.
    Walking,
    /// SEQUENCE took the request `record` ends, and its operations are about
    /// to run: a test holds one here, before State has claimed anything for
    /// it.
    Taken { record: &'a [u8] },
    /// The server answers a RELEASE of the grant: it is given back.
    Released { owner: u128, number: u64 },
}

/// What is told of each [`Fact`].
pub type Watch = fn(&Fact<'_>);

static WATCH: OnceLock<Watch> = OnceLock::new();
static SLICE: AtomicUsize = AtomicUsize::new(0);

/// Read about `names` names in each step of a walk, so that a walk of a small
/// folder takes more than one. Zero: as many as ever.
pub fn set_walk_slice(names: usize) {
    SLICE.store(names, Ordering::Release);
}

pub(crate) fn walk_slice(whole: usize) -> usize {
    match SLICE.load(Ordering::Acquire) {
        0 => whole,
        names => names,
    }
}

/// Tell `watch` every [`Fact`] from now on. Only the first call counts.
pub fn watch(watch: Watch) {
    let _first = WATCH.set(watch);
}

/// Whether anybody watches: what costs something to say is gathered only then.
pub(crate) fn watched() -> bool {
    WATCH.get().is_some()
}

pub(crate) fn tell(fact: &Fact<'_>) {
    if let Some(watch) = WATCH.get() {
        watch(fact);
    }
}

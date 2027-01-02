//! What outlives a worker: records of fixed size in a memory file the
//! supervisor holds. This module is the only code that knows the layout.
//!
//! ```text
//! header: magic, version, capacities | high-water marks | tables
//!                           after the tables: a count for each node record
//! record: version | copy 0 | copy 1          copy: length | XDR of the value
//! ```
//!
//! A record is written into the copy its version does not name, then the
//! version is stored: that one aligned 8-byte write commits it, so a worker
//! that dies at any instant leaves the old value or the new one. A length of 0
//! is a free record. Nothing relies on two records changing together.
//!
//! Every write of a record is made with `pwrite`, so a write is in the file when
//! the call returns and the order of the calls is the order a successor sees.
//!
//! A node's lookup count changes at every LOOKUP, so it is no part of its
//! record: it is one word ([`Counts`]), which the service maps and stores with
//! no system call. The store is in the file when it is made, before whatever
//! the process does next.
mod holder;
mod store;
mod table;

pub use holder::Held;
pub use store::NfsStore;
pub use table::{Record, Records, Slot};

/// A table, and the records of it that are in use.
pub type Opened<T> = (Records<T>, Vec<(Slot, T)>);

use crate::ring::Mount;
use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::FileExt,
    sync::Arc,
};

/// The layout's version. A successor that speaks another refuses the file.
const VERSION: u32 = 7;
const MAGIC: [u8; 8] = *b"GNFSKEPT";
/// Magic, version and the four capacities.
const PREFIX: usize = 28;
/// Where the mount's name is.
const MOUNT: u64 = 32;
/// Where the name the mount has at the server is.
const NAMED: u64 = 40;
/// Where the high-water marks start: one for each table, 8 bytes each.
const MARKS: u64 = 64;
/// Where the first table starts.
const TABLES: u64 = 4096;

/// Where records are written. A file, or a test's stand-in that dies.
pub trait Medium: Send + Sync {
    /// Fill `into` from `at`.
    fn read_at(&self, into: &mut [u8], at: u64) -> io::Result<()>;
    /// Write all of `from` at `at`.
    fn write_at(&self, from: &[u8], at: u64) -> io::Result<()>;

    /// The little-endian word at `at`, 8 bytes aligned.
    fn word(&self, at: u64) -> io::Result<u64> {
        let mut word = [0; 8];
        self.read_at(&mut word, at)?;
        Ok(u64::from_le_bytes(word))
    }

    /// Store it: a successor reads the old value or this one, and this one
    /// once the caller has done anything after.
    fn set_word(&self, at: u64, value: u64) -> io::Result<()> {
        self.write_at(&value.to_le_bytes(), at)
    }
}

impl Medium for File {
    fn read_at(&self, into: &mut [u8], at: u64) -> io::Result<()> {
        self.read_exact_at(into, at)
    }

    fn write_at(&self, from: &[u8], at: u64) -> io::Result<()> {
        self.write_all_at(from, at)
    }
}

/// How many records of each kind the file holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Geometry {
    /// NFS slots.
    pub slots: u32,
    /// Open files.
    pub opens: u32,
    /// Locked ranges.
    pub locks: u32,
    /// Nodes the guest kernel knows.
    pub nodes: u32,
}

/// One table's place in the file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Place {
    mark: u64,
    at: u64,
    records: u32,
    stride: u64,
}

/// The file, laid out.
#[derive(Clone)]
pub struct Kept {
    medium: Arc<dyn Medium>,
    geometry: Geometry,
}

impl Kept {
    /// The bytes a file of `geometry` has. Only what is written takes memory.
    pub fn length(geometry: Geometry) -> u64 {
        let (at, len) = Self::counted(geometry);
        at + len
    }

    /// Lay a new file out. `medium` reads as zeros, [`Kept::length`] long.
    pub fn create(medium: Arc<dyn Medium>, geometry: Geometry) -> io::Result<Self> {
        medium.write_at(&prefix(geometry), 0)?;
        // FUSE numbers its requests from the start at every mount, so what is
        // logged of one says which mount it was.
        let mut mount = [0; 8];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut mount)?;
        medium.write_at(&mount, MOUNT)?;
        Ok(Self { medium, geometry })
    }

    /// Take up a file an earlier worker used. Refused, loudly, when another
    /// version or another geometry laid it out.
    pub fn open(medium: Arc<dyn Medium>, geometry: Geometry) -> io::Result<Self> {
        let mut found = [0; PREFIX];
        medium.read_at(&mut found, 0)?;
        if found != prefix(geometry) {
            let version = found
                .get(8..12)
                .and_then(|b| b.try_into().ok())
                .map_or(0, u32::from_le_bytes);
            return Err(io::Error::other(format!(
                "the kept records were laid out by version {version}; this is version {VERSION} \
                 with {geometry:?}"
            )));
        }
        Ok(Self { medium, geometry })
    }

    /// This mount's name, the same for every worker of it.
    pub fn mount(&self) -> io::Result<Mount> {
        let mut mount = [0; 8];
        self.medium.read_at(&mut mount, MOUNT)?;
        Ok(Mount(u64::from_le_bytes(mount)))
    }

    /// The name this mount has at the server: what its first worker `offered`,
    /// kept here for every later one. What a worker would offer changes when a
    /// log is set aside, and the server gives opens back only to a client it
    /// knows. 0 is no name, and is what a file not yet named holds.
    pub fn named(&self, offered: u128) -> io::Result<u128> {
        let mut kept = [0; 16];
        self.medium.read_at(&mut kept, NAMED)?;
        match u128::from_le_bytes(kept) {
            0 => {
                self.medium.write_at(&offered.to_le_bytes(), NAMED)?;
                Ok(offered)
            }
            name => Ok(name),
        }
    }

    fn place(&self, table: Table) -> Place {
        let [slots, opens, locks, nodes, session, holder] = places(self.geometry);
        match table {
            Table::Slots => slots,
            Table::Opens => opens,
            Table::Locks => locks,
            Table::Nodes => nodes,
            Table::Session => session,
            Table::Holder => holder,
        }
    }

    /// The holder's record.
    pub fn holder(&self) -> io::Result<Opened<Held>> {
        Records::open(Arc::clone(&self.medium), self.place(Table::Holder))
    }

    /// The lookup counts of the node records.
    pub fn counts(&self) -> Counts {
        let (at, _) = Self::counted(self.geometry);
        Counts {
            medium: Arc::clone(&self.medium),
            at,
            records: self.geometry.nodes,
        }
    }

    /// Where the counts are and how long they are: what a medium maps.
    pub fn counted(geometry: Geometry) -> (u64, u64) {
        let [.., last] = places(geometry);
        let tables = last.at + u64::from(last.records) * last.stride;
        (tables, u64::from(geometry.nodes) * COUNT)
    }

    /// The table of node records, with the live ones.
    pub fn nodes<T: Record>(&self) -> io::Result<Opened<T>> {
        Records::open(Arc::clone(&self.medium), self.place(Table::Nodes))
    }
}

/// A word for each node record, by its number: how often the kernel was told of
/// the node.
pub struct Counts {
    medium: Arc<dyn Medium>,
    at: u64,
    records: u32,
}

impl Counts {
    fn word(&self, slot: Slot) -> io::Result<u64> {
        if slot.0 >= self.records {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a record number past its table",
            ));
        }
        Ok(self.at + u64::from(slot.0) * COUNT)
    }

    /// The count of the node in `slot`.
    pub fn get(&self, slot: Slot) -> io::Result<u64> {
        self.medium.word(self.word(slot)?)
    }

    /// Keep it.
    pub fn set(&self, slot: Slot, count: u64) -> io::Result<()> {
        self.medium.set_word(self.word(slot)?, count)
    }
}

/// The tables, in the order they lie in the file.
#[derive(Clone, Copy)]
enum Table {
    Slots,
    Opens,
    Locks,
    Nodes,
    Session,
    Holder,
}

/// The largest value of each table's records, in [`Table`]'s order.
const CAPACITIES: [usize; 6] = [
    store::SlotRecord::CAPACITY,
    store::OpenRecord::CAPACITY,
    store::LockRecord::CAPACITY,
    NODE_CAPACITY,
    store::SessionRecord::CAPACITY,
    holder::Held::CAPACITY,
];

/// The largest node record.
pub const NODE_CAPACITY: usize = 188;
/// The bytes of a count.
const COUNT: u64 = 8;

fn places(geometry: Geometry) -> [Place; 6] {
    let counts = [
        geometry.slots,
        geometry.opens,
        geometry.locks,
        geometry.nodes,
        1,
        1,
    ];
    let mut at = TABLES;
    let mut mark = MARKS;
    std::array::from_fn(|i| {
        let records = counts.get(i).copied().unwrap_or_default();
        let stride = table::stride(CAPACITIES.get(i).copied().unwrap_or_default());
        let place = Place {
            mark,
            at,
            records,
            stride,
        };
        at += u64::from(records) * stride;
        mark += 8;
        place
    })
}

fn prefix(geometry: Geometry) -> [u8; PREFIX] {
    let mut out = [0; PREFIX];
    let fields = [
        &MAGIC[..],
        &VERSION.to_le_bytes(),
        &geometry.slots.to_le_bytes(),
        &geometry.opens.to_le_bytes(),
        &geometry.locks.to_le_bytes(),
        &geometry.nodes.to_le_bytes(),
    ];
    for (to, from) in out.iter_mut().zip(fields.into_iter().flatten()) {
        *to = *from;
    }
    out
}

#[cfg(test)]
mod tests;

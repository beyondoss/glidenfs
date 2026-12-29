//! What the volumes of one server hold of the machine: the memory of their
//! protocol state, the descriptors their handles and opens pin, and their
//! request buffers. Each has a floor, taken at `ADD` and its own until the
//! volume ends, and above it draws on what is free; no volume has a share of
//! that. The decision is [`glidenfs_kernels::budget::lease`]; this keeps the
//! counts. One lock, under which nothing is locked, taken only when a volume
//! crosses one of its steps.
use crate::sync::{Rank, Ranked};
use glidenfs_kernels::{budget::lease, descriptors::PER_VOLUME};
use glidenfs_state::Growth;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

/// State memory every volume is sure of: a client with one session of 64
/// slots, 237 KiB, and a few hundred records.
const MEMORY_FLOOR: usize = 512 << 10;
/// What State's record of removed names takes of each volume once names have
/// gone all over it: two arrays of 65,536 words (`state/src/files/forgotten.rs`).
const FORGOTTEN: usize = 1 << 20;
/// The most one operation adds to State: a session of 64 slots and its
/// records. A volume grows only while it holds this much beyond its use.
const MEMORY_STEP: usize = 256 << 10;
/// The most state memory of one volume; its tables bind before this.
const MEMORY_CEILING: usize = 512 << 20;
/// Handles every volume is sure of, and what one operation adds.
const HANDLE_FLOOR: usize = 16;
const HANDLE_STEP: usize = glidenfs_kernels::descriptors::HOLDS * 2;
/// Data descriptors every volume is sure of.
const DATA_FLOOR: usize = 4;
/// A descriptor opens cannot take, for an owner's write: with it, one always
/// comes free once a written file is closed.
const OWNERS_SPARE: usize = 1;
/// Request and reply buffers every volume is sure of: a large one and more
/// than a dozen small ones.
const BUFFER_FLOOR: usize = 2 << 20;
const BUFFER_STEP: usize = 4 << 20;
const BUFFER_CEILING: usize = 2 * crate::limits::EXPORT_BUFFER_BYTES;

#[derive(Clone, Copy)]
enum Of {
    Memory = 0,
    Descriptors = 1,
    Buffers = 2,
}

/// The pools of one server.
pub(crate) struct Machine {
    free: Ranked<[usize; 3]>,
    refused: [crate::report::Counter; 3],
}

impl Machine {
    pub(crate) fn new(memory: usize, descriptors: usize, buffers: usize) -> Arc<Self> {
        Arc::new(Self {
            free: Ranked::new(Rank::Shared, [memory, descriptors, buffers]),
            refused: std::array::from_fn(|_| crate::report::Counter::new()),
        })
    }
}

/// One volume's holding of one resource: `held` changes only under the pool's
/// lock.
struct Holding {
    of: Of,
    floor: usize,
    ceiling: usize,
    held: AtomicUsize,
    /// The pool refused the last step asked for.
    short: AtomicBool,
}

impl Holding {
    fn new(of: Of, floor: usize, ceiling: usize) -> Self {
        Self {
            of,
            floor,
            ceiling: ceiling.max(floor),
            held: AtomicUsize::new(0),
            short: AtomicBool::new(false),
        }
    }

    /// Ask to hold `want`; the answer is what is held now. No lock while that
    /// is what would be held anyway.
    fn settle(&self, machine: &Machine, want: usize) -> usize {
        self.settle_to(machine, || want).0
    }

    /// [`Holding::settle`] for a count others change: `want` is read again
    /// under the pool's lock, so an old figure is never settled last. Answers
    /// what is held and what was wanted.
    fn settle_to(&self, machine: &Machine, want: impl Fn() -> usize) -> (usize, usize) {
        let held = self.held.load(Ordering::Relaxed);
        let first = want();
        if held == first.clamp(self.floor, self.ceiling) {
            return (held, first);
        }
        let Ok(mut free) = machine.free.lock() else {
            return (held, first);
        };
        let Some(free) = free.get_mut(self.of as usize) else {
            return (held, first);
        };
        let held = self.held.load(Ordering::Relaxed);
        let want = want();
        let now = lease(held, want, self.floor, self.ceiling, *free);
        *free = free.saturating_add(held).saturating_sub(now);
        self.held.store(now, Ordering::Relaxed);
        (now, want)
    }

    fn give_back(&self, machine: &Machine) {
        let Ok(mut free) = machine.free.lock() else {
            return;
        };
        if let Some(free) = free.get_mut(self.of as usize) {
            *free = free.saturating_add(self.held.swap(0, Ordering::Relaxed));
        }
    }
}

/// One volume's holdings, from `ADD` to its end, over all its instances.
pub(crate) struct Account {
    machine: Arc<Machine>,
    /// Its listener, mounts and directories.
    standing: Holding,
    memory: Holding,
    handles: Holding,
    data: Holding,
    buffers: Holding,
    /// Data descriptors in use.
    opened: AtomicUsize,
    /// The spare for owners is in use.
    spare: AtomicBool,
}

impl Account {
    /// What [`Account::open`] takes: bytes of state memory and descriptors.
    #[cfg(test)]
    pub(crate) const FLOORS: (usize, usize) = (
        FORGOTTEN + MEMORY_FLOOR + MEMORY_STEP,
        PER_VOLUME + OWNERS_SPARE + HANDLE_FLOOR + HANDLE_STEP + DATA_FLOOR,
    );

    /// Take the floors of one more volume, which may pin `table` handles and
    /// as many data descriptors; `None` when the machine has not that much.
    pub(crate) fn open(machine: &Arc<Machine>, table: usize) -> Option<Arc<Self>> {
        let memory = FORGOTTEN + MEMORY_FLOOR + MEMORY_STEP;
        let table = table.max(HANDLE_FLOOR + HANDLE_STEP);
        let account = Self {
            machine: Arc::clone(machine),
            standing: Holding::new(
                Of::Descriptors,
                PER_VOLUME + OWNERS_SPARE,
                PER_VOLUME + OWNERS_SPARE,
            ),
            memory: Holding::new(Of::Memory, memory, MEMORY_CEILING),
            handles: Holding::new(Of::Descriptors, HANDLE_FLOOR + HANDLE_STEP, table),
            data: Holding::new(Of::Descriptors, DATA_FLOOR, table),
            buffers: Holding::new(Of::Buffers, BUFFER_FLOOR, BUFFER_CEILING),
            opened: AtomicUsize::new(0),
            spare: AtomicBool::new(false),
        };
        let all = [
            &account.standing,
            &account.memory,
            &account.handles,
            &account.data,
            &account.buffers,
        ];
        // Dropping the account returns what was taken.
        all.iter()
            .all(|h| h.settle(machine, h.floor) == h.floor)
            .then(|| Arc::new(account))
    }

    /// An account of a pool of its own, for fixtures that serve one volume.
    #[cfg(test)]
    pub(crate) fn solo() -> Option<Arc<Self>> {
        Self::open(&Machine::new(1 << 30, 1 << 20, 1 << 30), 1 << 17)
    }

    /// What State may add, holding `footprint` bytes and `handles` handles.
    pub(crate) fn growth(&self, footprint: usize, handles: usize) -> Growth {
        let memory = FORGOTTEN.saturating_add(footprint);
        Growth {
            memory: self.room(&self.memory, memory, MEMORY_STEP),
            handles: self.room(&self.handles, handles, HANDLE_STEP),
        }
    }

    /// Whether `holding` covers `used` and one step more, asking the pool for
    /// that in whole steps.
    fn room(&self, holding: &Holding, used: usize, step: usize) -> bool {
        let next = used.saturating_add(step);
        let want = next.checked_next_multiple_of(step).unwrap_or(next);
        let ok = holding.settle(&self.machine, want) >= next;
        // Asked at every operation: count each time the pool runs short, not
        // each operation that finds it so.
        if !holding.short.swap(!ok, Ordering::Relaxed) && !ok {
            self.refused(holding.of, used);
        }
        ok
    }

    fn refused(&self, of: Of, used: usize) {
        let name = match of {
            Of::Memory => "process_memory_refused",
            Of::Descriptors => "process_descriptors_refused",
            Of::Buffers => "process_buffers_refused",
        };
        if let Some(counter) = self.machine.refused.get(of as usize) {
            counter.bump(name, &format_args!("{used} in use"));
        }
    }

    /// One more data descriptor, if the machine has it.
    pub(crate) fn take_data(&self) -> bool {
        let used = self
            .opened
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let (held, want) = self.settle_data();
        if held >= used.min(want) {
            return true;
        }
        self.opened.fetch_sub(1, Ordering::Relaxed);
        self.refused(Of::Descriptors, used);
        false
    }

    fn settle_data(&self) -> (usize, usize) {
        self.data
            .settle_to(&self.machine, || self.opened.load(Ordering::Relaxed))
    }

    /// [`Account::take_data`], given back when dropped.
    pub(crate) fn data(self: &Arc<Self>) -> Option<Data> {
        self.take_data().then(|| Data {
            account: Arc::clone(self),
            spare: false,
        })
    }

    /// [`Account::data`] for a file an owner wrote, or the volume's spare.
    pub(crate) fn owners_data(self: &Arc<Self>) -> Option<Data> {
        self.data().or_else(|| {
            (!self.spare.swap(true, Ordering::AcqRel)).then(|| Data {
                account: Arc::clone(self),
                spare: true,
            })
        })
    }

    /// A data descriptor was closed.
    pub(crate) fn give_data(&self) {
        self.opened.fetch_sub(1, Ordering::Relaxed);
        self.settle_data();
    }

    /// Whether the volume's buffers may come to `bytes`. Asked again with what
    /// they then come to, it gives the rest back.
    pub(crate) fn buffers(&self, bytes: usize) -> bool {
        let want = bytes
            .checked_next_multiple_of(BUFFER_STEP)
            .unwrap_or(bytes)
            .max(bytes);
        let want = if bytes <= BUFFER_FLOOR { bytes } else { want };
        self.buffers.settle(&self.machine, want) >= bytes
    }
}

/// One data descriptor of a volume, held outside its slots.
pub(crate) struct Data {
    account: Arc<Account>,
    spare: bool,
}

impl Drop for Data {
    fn drop(&mut self) {
        if self.spare {
            self.account.spare.store(false, Ordering::Release);
        } else {
            self.account.give_data();
        }
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        for holding in [
            &self.standing,
            &self.memory,
            &self.handles,
            &self.data,
            &self.buffers,
        ] {
            holding.give_back(&self.machine);
        }
    }
}

//! Per-export OPEN data descriptors.
use super::*;
use crate::status::DELAY;
use crate::sync::{Rank, Ranked};
use glidenfs_kernels::io_check::Approvals;
use std::sync::{Weak, atomic::AtomicUsize};

/// Free descriptor slots, the descriptors opens can share, and how many opens
/// were refused for want of a slot.
pub(super) struct Slots {
    free: Arc<AtomicUsize>,
    limit: usize,
    account: Arc<Account>,
    pub(super) shared: Ranked<HashMap<(Key, u32), Weak<Descriptor>>>,
    refused: crate::report::Counter,
}

/// One of the volume's slots and one of the machine's descriptors.
pub(super) struct Slot(Arc<AtomicUsize>, Arc<Account>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
        self.1.give_data();
    }
}

/// What a descriptor is charged to. A pin is bounded by State's handle table.
pub(super) enum Charge {
    Pin,
    Open(#[allow(dead_code, reason = "held for its Drop")] Slot),
    Witness(#[allow(dead_code, reason = "held for its Drop")] crate::pool::Permit),
}

/// A descriptor State holds (`state::Types::Fd`): a handle's pin, an open's
/// data descriptor or an errseq witness.
pub(crate) struct Descriptor {
    // Field order closes the descriptor before returning its charge.
    file: File,
    /// The open that made the file with a mode that admits no writer: the
    /// server cannot open such a file again, so this description stands in
    /// for the writeback witness and carries the right to COMMIT.
    made_read_only: bool,
    /// The yeses the kernel gave about I/O through this descriptor (real
    /// owners). They die with the opens that hold it.
    pub(super) approved: Ranked<Approvals>,
    _charge: Charge,
}

impl Descriptor {
    /// Whether the file has no name left, so that nobody can open it again.
    /// One call and no I/O, the inode being held. No when it cannot be told.
    pub(crate) fn unlinked(&self) -> bool {
        self.file.metadata().is_ok_and(|m| m.nlink() == 0)
    }

    pub(super) fn pin(file: File) -> Arc<Self> {
        Arc::new(Self {
            file,
            made_read_only: false,
            approved: Ranked::new(Rank::Leaf, Approvals::default()),
            _charge: Charge::Pin,
        })
    }

    pub(super) fn witness(file: File, permit: crate::pool::Permit) -> Arc<Self> {
        Arc::new(Self {
            file,
            made_read_only: false,
            approved: Ranked::new(Rank::Leaf, Approvals::default()),
            _charge: Charge::Witness(permit),
        })
    }
}

impl Descriptor {
    pub(super) fn charge(&self) -> &Charge {
        &self._charge
    }

    pub(super) fn adopted(
        file: File,
        made_read_only: bool,
        approvals: Approvals,
        charge: Charge,
    ) -> Arc<Self> {
        Arc::new(Self {
            file,
            made_read_only,
            approved: Ranked::new(Rank::Leaf, approvals),
            _charge: charge,
        })
    }

    pub(crate) fn made_read_only(&self) -> bool {
        self.made_read_only
    }
}

impl std::ops::Deref for Descriptor {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}

impl Slots {
    pub(super) fn new(limit: usize, account: Arc<Account>) -> Self {
        Self {
            account,
            free: Arc::new(AtomicUsize::new(limit)),
            limit,
            shared: Ranked::new(Rank::Leaf, HashMap::new()),
            refused: crate::report::Counter::new(),
        }
    }

    /// One slot and one of the machine's descriptors, for an open.
    pub(super) fn charge(&self) -> Result<Charge> {
        self.free
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .map_err(|left| {
                self.refused
                    .bump("fd_budget_refused", &format_args!("{left} slots free"));
                DELAY
            })?;
        if !self.account.take_data() {
            self.free.fetch_add(1, Ordering::Relaxed);
            return Err(DELAY);
        }
        Ok(Charge::Open(Slot(
            self.free.clone(),
            Arc::clone(&self.account),
        )))
    }

    /// The descriptor of `key` with `access` that an open holds, or `file`
    /// charged to a free slot. Even a shared one is asked for with a fresh,
    /// authorized open of that access.
    pub(super) fn retain(&self, file: File, key: Key, access: u32) -> Result<Arc<Descriptor>> {
        self.retain_as(file, key, access, false)
    }

    /// [`Slots::retain`], for the descriptor of an OPEN that made its file.
    pub(super) fn retain_as(
        &self,
        file: File,
        key: Key,
        access: u32,
        made_read_only: bool,
    ) -> Result<Arc<Descriptor>> {
        let mut shared = lock(&self.shared)?;
        if let Some(held) = shared.get(&(key, access)).and_then(Weak::upgrade) {
            return Ok(held);
        }
        let descriptor =
            Descriptor::adopted(file, made_read_only, Approvals::default(), self.charge()?);
        // Closed descriptors leave their entries: at most `limit` are live.
        if shared.len() >= self.limit {
            shared.retain(|_, held| held.strong_count() > 0);
        }
        shared.insert((key, access), Arc::downgrade(&descriptor));
        Ok(descriptor)
    }
}

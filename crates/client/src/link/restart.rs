//! What a server that restarted is told before any APPLY: the name changes
//! still in the log, oldest first, a page at a time. It may have made some of
//! them with no record of it, and has forgotten the ids of what they made.
use crate::{owner::Owner, ring::Entry};
use glidenfs_kernels::ownership::{Position, holder::log_end};
use glidenfs_wire::{
    attr::Time,
    owner::{self as wire, Change, Seq},
};
use std::io;

/// The name changes that are still to be sent.
pub(super) struct Restart {
    /// The last change the server made durable, as HELLO said.
    pub(super) applied: wire::Position,
    /// The grants HELLO listed.
    pub(super) held: wire::List<wire::GrantId, { wire::GRANTS }>,
    /// Where the next page starts, and where the last one ends.
    next: Position,
    end: Position,
    /// How many names went in pages the server took.
    before: u32,
    /// The page that is out: what follows it, and how many names it has.
    out: Option<Sent>,
}

#[derive(Clone, Copy)]
struct Sent {
    next: Position,
    names: u32,
}

/// One page, with the entries its names are read from.
pub(super) struct Page {
    entries: Vec<Entry>,
    pub(super) before: u32,
    pub(super) last: bool,
}

fn names(change: &Change<'_>) -> bool {
    use Change as C;
    match change {
        C::Create { .. }
        | C::Rename { .. }
        | C::Link { .. }
        | C::Remove { .. }
        | C::Drop { .. } => true,
        C::Write { .. } | C::Setattr { .. } | C::Skipped {} => false,
    }
}

impl Page {
    pub(super) fn names(&self) -> io::Result<Vec<wire::Named<'_>>> {
        let named = self.entries.iter().map(|entry| {
            let (_, change): (Time, Change<'_>) = entry.change()?;
            Ok(wire::Named {
                at: Seq(entry.stamp.position.0),
                change,
            })
        });
        named.collect()
    }
}

impl Restart {
    pub(super) fn new(
        owner: &Owner,
        applied: wire::Position,
        held: wire::List<wire::GrantId, { wire::GRANTS }>,
    ) -> Self {
        let end = owner.holder(log_end);
        let next = owner.first().unwrap_or(Position(end.0 + 1));
        Self {
            applied,
            held,
            next,
            end,
            before: 0,
            out: None,
        }
    }

    /// The page to send now; none while one is out.
    pub(super) fn page(&mut self, owner: &Owner) -> io::Result<Option<Page>> {
        if self.out.is_some() {
            return Ok(None);
        }
        let mut entries = Vec::new();
        let mut at = self.next;
        while at <= self.end && entries.len() < wire::NAMES {
            let Some(entry) = owner.entry(at)? else {
                let why = "an entry whose name is to be sent is not in the ring";
                return Err(io::Error::new(io::ErrorKind::InvalidData, why));
            };
            if names(&entry.change()?.1) {
                entries.push(entry);
            }
            at = Position(at.0 + 1);
        }
        let count = u32::try_from(entries.len()).map_err(io::Error::other)?;
        self.out = Some(Sent {
            next: at,
            names: count,
        });
        Ok(Some(Page {
            entries,
            before: self.before,
            last: at > self.end,
        }))
    }

    /// The server took the page that was out: whether it was the last.
    pub(super) fn taken(&mut self) -> bool {
        let Some(sent) = self.out.take() else {
            return false;
        };
        self.next = sent.next;
        self.before = self.before.saturating_add(sent.names);
        self.next > self.end
    }

    /// The page that was out was not taken: it is sent again.
    pub(super) fn not_taken(&mut self) {
        self.out = None;
    }

    /// The server has another count of names: from the first page again.
    pub(super) fn again(&mut self, owner: &Owner) {
        *self = Self::new(owner, self.applied, self.held.clone());
    }
}

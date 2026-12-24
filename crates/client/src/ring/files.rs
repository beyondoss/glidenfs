//! Reading a file that has unsent changes: the ring's bytes, newest first; else
//! below `valid` the server's; else zeros.
use super::Ring;
use glidenfs_kernels::ownership::{
    NodeId,
    valid::{self, From},
};
use glidenfs_wire::{attr::Time, codec::Xdr, owner::Change, xdr::Input};
use std::{io, ops::Range, os::unix::fs::FileExt};

/// What an entry does to its file's data.
#[derive(Clone, Copy, Debug)]
pub(super) enum Effect {
    /// Nothing: a change of names or other attributes.
    None,
    /// Bytes written.
    Write {
        /// Where in the file.
        offset: u64,
        /// How many.
        length: usize,
        /// Where they start in the entry's change.
        from: usize,
    },
    /// The length set.
    Truncate { size: u64 },
}

impl Effect {
    /// Of an entry's XDR: a time and a change.
    pub(super) fn of(bytes: &[u8]) -> io::Result<Self> {
        let malformed =
            |_| io::Error::new(io::ErrorKind::InvalidData, "a whole entry does not decode");
        let mut input = Input(bytes);
        Time::decode(&mut input).map_err(malformed)?;
        Ok(match Change::decode(&mut input).map_err(malformed)? {
            Change::Write { offset, data, .. } => {
                // The data is the last field, padded to four bytes.
                let padded = data.0.len().next_multiple_of(4);
                Self::Write {
                    offset,
                    length: data.0.len(),
                    from: bytes.len() - padded,
                }
            }
            Change::Setattr { set, .. } => {
                set.size.map_or(Self::None, |size| Self::Truncate { size })
            }
            _ => Self::None,
        })
    }

    /// Bytes of data written.
    pub(super) fn written(self) -> u64 {
        match self {
            Self::Write { length, .. } => length as u64,
            Self::None | Self::Truncate { .. } => 0,
        }
    }

    pub(super) fn is_data(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// What a read still needs after the ring has given what it has.
#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    /// Offsets in the file to read from the server; a byte past the server's
    /// end is a zero.
    pub server: Vec<Range<u64>>,
    released: u64,
}

impl Ring {
    /// Whether entries have left since `plan` was made: the server's bytes read
    /// for it may then be older than what left, so the read is made again.
    pub fn stale(&self, plan: &Plan) -> bool {
        plan.released != self.released
    }

    /// Fill `into`, the bytes of `node` from `offset`, with what the log holds
    /// and with zeros, and say what is the server's to fill.
    pub fn read(&self, node: NodeId, offset: u64, into: &mut [u8]) -> io::Result<Plan> {
        let end = offset.saturating_add(into.len() as u64);
        let mut plan = Plan {
            server: Vec::new(),
            released: self.released,
        };
        let Some(positions) = self.data.get(&node) else {
            if offset < end {
                plan.server.push(offset..end);
            }
            return Ok(plan);
        };
        let metas = || positions.iter().filter_map(|p| self.meta(*p));
        let size_then = metas().next().map_or(0, |m| m.stamp.size_before);
        let truncates = metas()
            .filter_map(|m| match m.effect {
                Effect::Truncate { size } => Some(size),
                _ => None,
            })
            .collect();
        let valid = valid::computed(size_then, &truncates);

        // Newest first: each write fills what no newer one did, up to the
        // shortest length set since it was made.
        let mut missing: Vec<_> = std::iter::once(offset..end).collect();
        let mut cut = u64::MAX;
        for meta in metas().rev() {
            match meta.effect {
                Effect::Truncate { size } => cut = cut.min(size),
                Effect::Write {
                    offset: at,
                    length,
                    from,
                } => {
                    let written = at..at.saturating_add(length as u64).min(cut);
                    let file = self.file(meta.segment)?;
                    let start = meta.at + (super::format::HEADER + from) as u64;
                    let mut left = Vec::with_capacity(missing.len() + 1);
                    for gap in missing {
                        let lo = gap.start.max(written.start);
                        let hi = gap.end.min(written.end);
                        if lo >= hi {
                            left.push(gap);
                            continue;
                        }
                        let to = part(into, offset, lo..hi)?;
                        file.read_exact_at(to, start + (lo - at))?;
                        left.extend(
                            [gap.start..lo, hi..gap.end]
                                .into_iter()
                                .filter(|r| r.start < r.end),
                        );
                    }
                    missing = left;
                }
                Effect::None => {}
            }
        }
        for gap in missing {
            // What `valid` divides is divided at it.
            let middle = valid.clamp(gap.start, gap.end);
            for run in [gap.start..middle, middle..gap.end] {
                if run.is_empty() {
                    continue;
                }
                match valid::source(run.start, false, valid) {
                    From::Server => plan.server.push(run),
                    From::Zero | From::Ring => part(into, offset, run)?.fill(0),
                }
            }
        }
        plan.server.sort_by_key(|r| r.start);
        Ok(plan)
    }
}

/// The bytes of `into`, which starts at `offset` of the file, that are `run`.
fn part(into: &mut [u8], offset: u64, run: Range<u64>) -> io::Result<&mut [u8]> {
    let index = |at: u64| usize::try_from(at - offset).ok();
    index(run.start)
        .zip(index(run.end))
        .and_then(|(lo, hi)| into.get_mut(lo..hi))
        .ok_or_else(|| io::Error::other("a run outside its read"))
}

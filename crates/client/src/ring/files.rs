//! Reading a file that has unsent changes: the kernel says of each byte whether
//! it is the ring's, the server's or a zero.
use super::Ring;
use glidenfs_kernels::ownership::{
    NodeId, Position,
    room::Takes,
    valid::{self, Data, From},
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
    /// Names, which count this much against the holder's cap of bytes.
    Name(u64),
}

impl Effect {
    /// Of an entry's XDR, a time and a change: both, and whether the server
    /// keeps a file for it.
    /// Also what it takes of its grant's room ([`Change::takes`]).
    pub(super) fn of(bytes: &[u8]) -> io::Result<((Time, Self, bool), Takes)> {
        let malformed =
            |_| io::Error::new(io::ErrorKind::InvalidData, "a whole entry does not decode");
        let mut input = Input(bytes);
        let time = Time::decode(&mut input).map_err(malformed)?;
        let change = Change::decode(&mut input).map_err(malformed)?;
        let effect = (time, Self::written_as(&change, bytes.len()), change.keeps());
        Ok((effect, change.takes()))
    }

    /// Of `change`, logged as `length` bytes of XDR.
    pub(super) fn written_as(change: &Change<'_>, length: usize) -> Self {
        match *change {
            Change::Write { offset, data, .. } => {
                // The data is the last field, padded to four bytes.
                let padded = data.0.len().next_multiple_of(4);
                Self::Write {
                    offset,
                    length: data.0.len(),
                    from: length - padded,
                }
            }
            Change::Setattr { set, .. } => {
                set.size.map_or(Self::None, |size| Self::Truncate { size })
            }
            _ => match change.logged_bytes() {
                0 => Self::None,
                counted => Self::Name(counted),
            },
        }
    }

    /// What the entry counts against the holder's cap of bytes
    /// ([`Change::logged_bytes`]).
    pub(super) fn counted(self) -> u64 {
        match self {
            Self::Write { length, .. } => length as u64,
            Self::Name(counted) => counted,
            Self::None | Self::Truncate { .. } => 0,
        }
    }

    pub(super) fn is_data(self) -> bool {
        matches!(self, Self::Write { .. } | Self::Truncate { .. })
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
    /// and with zeros, and say what is the server's to fill. `durable` is up
    /// to where the server holds the log ([`valid::is_source`]); none for a
    /// file it cannot be asked about.
    pub fn read(
        &self,
        node: NodeId,
        offset: u64,
        into: &mut [u8],
        durable: Option<Position>,
    ) -> io::Result<Plan> {
        let end = offset.saturating_add(into.len() as u64);
        let mut plan = Plan {
            server: Vec::new(),
            released: self.released,
        };
        let positions = self.data.get(&node).into_iter().flatten();
        let sources = positions.filter(|p| valid::is_source(**p, durable));
        let metas: Vec<_> = sources.filter_map(|p| self.meta(*p)).collect();
        if metas.is_empty() {
            if offset < end {
                plan.server.push(offset..end);
            }
            return Ok(plan);
        }
        let size_then = metas.first().map_or(0, |m| m.stamp.size_before);
        // Positions of this index hold data changes only, so `data` is one for
        // one with `metas` and the plan's entry numbers index both.
        let data: Vec<Data> = metas
            .iter()
            .map(|m| match m.effect {
                Effect::Write { offset, length, .. } => Data::Write {
                    at: offset,
                    len: length as u64,
                },
                Effect::Truncate { size } => Data::Truncate { size },
                Effect::None | Effect::Name(_) => Data::Write { at: 0, len: 0 },
            })
            .collect();
        for run in valid::plan(&data, size_then, offset, end) {
            match run.from {
                From::Ring { entry } => {
                    let meta = metas.get(entry);
                    let Some((
                        meta,
                        Effect::Write {
                            offset: at, from, ..
                        },
                    )) = meta.map(|m| (m, m.effect))
                    else {
                        return Err(io::Error::other("a byte of an entry that writes none"));
                    };
                    let start = meta.at + (super::format::HEADER + from) as u64;
                    let to = part(into, offset, run.lo..run.hi)?;
                    self.file(meta.segment)?
                        .read_exact_at(to, start + (run.lo - at))?;
                }
                From::Server => plan.server.push(run.lo..run.hi),
                From::Zero => part(into, offset, run.lo..run.hi)?.fill(0),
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

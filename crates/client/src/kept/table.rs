//! One table of records of one kind.
use super::{Medium, Place};
use glidenfs_wire::{
    codec::Xdr,
    xdr::{Input, Output},
};
use std::{io, marker::PhantomData, sync::Arc};

/// A value a table keeps.
pub trait Record: for<'a> Xdr<'a> {
    /// The most bytes one encodes to.
    const CAPACITY: usize;
}

/// The length before a copy's value.
const LENGTH: usize = 4;
/// The version before the two copies.
const VERSION: u64 = 8;

/// A copy with its length, rounded so that the next starts aligned.
fn copy_stride(capacity: usize) -> u64 {
    (LENGTH + capacity).next_multiple_of(8) as u64
}

pub(super) fn stride(capacity: usize) -> u64 {
    VERSION + 2 * copy_stride(capacity)
}

/// A record's number in its table.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Slot(pub u32);

/// A table, and which of its records are free. One writer at a time: the
/// caller holds it by `&mut`.
pub struct Records<T> {
    medium: Arc<dyn Medium>,
    place: Place,
    /// Records below this have been used.
    high: u32,
    free: Vec<Slot>,
    values: PhantomData<fn() -> T>,
}

impl<T: Record> Records<T> {
    pub(super) fn open(
        medium: Arc<dyn Medium>,
        place: Place,
    ) -> io::Result<(Self, Vec<(Slot, T)>)> {
        let mut mark = [0; 8];
        medium.read_at(&mut mark, place.mark)?;
        let high = u32::try_from(u64::from_le_bytes(mark))
            .ok()
            .filter(|high| *high <= place.records)
            .ok_or_else(|| corrupt("a high-water mark past its table"))?;
        let mut records = Self {
            medium,
            place,
            high,
            free: Vec::new(),
            values: PhantomData,
        };
        let mut live = Vec::new();
        for slot in (0..high).rev().map(Slot) {
            match records.read(slot)? {
                Some(value) => live.push((slot, value)),
                None => records.free.push(slot),
            }
        }
        live.reverse();
        Ok((records, live))
    }

    fn start(&self, slot: Slot) -> u64 {
        self.place.at + u64::from(slot.0) * self.place.stride
    }

    fn version(&self, slot: Slot) -> io::Result<u64> {
        let mut version = [0; 8];
        self.medium.read_at(&mut version, self.start(slot))?;
        Ok(u64::from_le_bytes(version))
    }

    fn copy(&self, slot: Slot, version: u64) -> u64 {
        self.start(slot) + VERSION + (version & 1) * copy_stride(T::CAPACITY)
    }

    /// The value of `slot`, or `None` if it is free.
    pub fn read(&self, slot: Slot) -> io::Result<Option<T>> {
        let version = self.version(slot)?;
        if version == 0 {
            return Ok(None);
        }
        let at = self.copy(slot, version);
        let mut length = [0; LENGTH];
        self.medium.read_at(&mut length, at)?;
        let length = usize::try_from(u32::from_le_bytes(length))
            .ok()
            .filter(|length| *length <= T::CAPACITY)
            .ok_or_else(|| corrupt("a record longer than its kind"))?;
        if length == 0 {
            return Ok(None);
        }
        let mut bytes = vec![0; length];
        self.medium.read_at(&mut bytes, at + LENGTH as u64)?;
        let mut input = Input(&bytes);
        let value = T::decode(&mut input).and_then(|value| input.end().map(|()| value));
        value
            .map(Some)
            .map_err(|_malformed| corrupt("a committed record does not decode"))
    }

    fn commit(&mut self, slot: Slot, value: &[u8]) -> io::Result<()> {
        let next = self.version(slot)?.wrapping_add(1);
        let mut copy = Vec::with_capacity(LENGTH + value.len());
        let length = u32::try_from(value.len()).map_err(|_| corrupt("a record too long"))?;
        copy.extend_from_slice(&length.to_le_bytes());
        copy.extend_from_slice(value);
        self.medium.write_at(&copy, self.copy(slot, next))?;
        self.medium.write_at(&next.to_le_bytes(), self.start(slot))
    }

    /// Replace the value of a slot [`Records::insert`] or
    /// [`Records::open`] gave.
    pub fn write(&mut self, slot: Slot, value: &T) -> io::Result<()> {
        let mut out = Output::default();
        Self::encoded(value, &mut out)?;
        self.commit(slot, &out.0)
    }

    /// [`Records::write`] for a value written often and changed seldom:
    /// nothing is written when `last`, what the slot was given before, is what
    /// it encodes to now. `scratch` is room to encode in.
    pub fn rewrite(
        &mut self,
        slot: Slot,
        value: &T,
        last: &mut Vec<u8>,
        scratch: &mut Vec<u8>,
    ) -> io::Result<()> {
        let mut out = Output(std::mem::take(scratch));
        out.0.clear();
        let encoded = Self::encoded(value, &mut out);
        *scratch = out.0;
        encoded?;
        if scratch != last {
            // A commit that fails part way leaves the slot unknown: the next
            // call writes it whatever it encodes to.
            last.clear();
            self.commit(slot, scratch)?;
            std::mem::swap(last, scratch);
        }
        Ok(())
    }

    fn encoded(value: &T, out: &mut Output) -> io::Result<()> {
        value
            .encode(out)
            .ok()
            .filter(|()| out.0.len() <= T::CAPACITY)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a value larger than its record",
                )
            })
    }

    /// Keep `value` in a free record, or `None` if every one is taken.
    pub fn insert(&mut self, value: &T) -> io::Result<Option<Slot>> {
        let slot = match self.free.pop() {
            Some(slot) => slot,
            None if self.high < self.place.records => {
                let slot = Slot(self.high);
                self.high += 1;
                // Before the record: a successor looks at what is below it.
                self.medium
                    .write_at(&u64::from(self.high).to_le_bytes(), self.place.mark)?;
                slot
            }
            None => return Ok(None),
        };
        self.write(slot, value)?;
        Ok(Some(slot))
    }

    /// Put `value` in the record numbered `slot`, for a table whose numbers
    /// are the caller's own.
    pub fn put(&mut self, slot: Slot, value: &T) -> io::Result<()> {
        if slot.0 >= self.place.records {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a record number past its table",
            ));
        }
        if slot.0 >= self.high {
            self.high = slot.0 + 1;
            self.medium
                .write_at(&u64::from(self.high).to_le_bytes(), self.place.mark)?;
        }
        self.free.retain(|free| *free != slot);
        self.write(slot, value)
    }

    /// Free a record.
    pub fn remove(&mut self, slot: Slot) -> io::Result<()> {
        self.commit(slot, &[])?;
        self.free.push(slot);
        Ok(())
    }
}

/// A kept record that cannot be what was written: the file is not ours.
fn corrupt(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

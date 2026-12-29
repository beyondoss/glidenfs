//! READ, WRITE and COMMIT's disk half.

use super::*;
use crate::limits::MAX_TRANSFER;
use crate::status::DELAY;
use crate::status::FBIG;
use crate::volume::args::WriteAt;
use crate::xdr::BAD_XDR;
use glidenfs_kernels::io_check::Access;
use rustix::fs::{Advice, fadvise};
use rustix::io::{ReadWriteFlags, preadv2, pwritev2};
use std::io::{IoSlice, IoSliceMut};
use std::num::NonZeroU64;

/// READ's arguments and the reply it fills.
pub(crate) struct Reading<'r> {
    pub(crate) args: &'r args::ReadArgs,
    pub(crate) out: &'r mut Output,
    pub(crate) budget: Budget,
    /// The most data this READ returns, whatever it asks for.
    pub(crate) most: usize,
    /// Set when the READ may take only what is cached; made true if the disk
    /// would have had to be read.
    pub(crate) uncached: Option<&'r std::cell::Cell<bool>>,
    /// Whose READ this is, for a test hook.
    pub(crate) seam: crate::seam::Reader,
}

/// Whether `offset + len` fits under the export's maximum file size.
fn extent_fits(offset: u64, len: usize, max: u64) -> bool {
    offset.checked_add(len as u64).is_some_and(|end| end <= max)
}

impl Volume {
    /// The open's descriptor, or one of this request's own.
    fn data_file(
        &self,
        who: &AsCaller<'_>,
        pin: &File,
        fd: Option<&data::Descriptor>,
        access: u32,
    ) -> Result<Option<File>> {
        Ok(match fd {
            Some(_) => None,
            None => {
                crate::seam::mid_anonymous_io();
                Some(self.open_for(who, pin, access, true)?)
            }
        })
    }

    pub(super) fn read_file(
        &self,
        who: &AsCaller<'_>,
        pin: &File,
        fd: Option<&data::Descriptor>,
        args: &mut Args<'_, '_>,
    ) -> Outcome {
        let Args::Read(request) = args else {
            return Err(SERVERFAULT.into());
        };
        if let Some(fd) = fd {
            self.permit_io(who, pin, fd, Access::Read)?;
        }
        let own = self.data_file(who, pin, fd, 1)?;
        let file = fd.map(|fd| &**fd).or(own.as_ref()).ok_or(SERVERFAULT)?;
        encode_read(file, request)?;
        Ok(Done::Ok)
    }

    /// Write the request's bytes, with the witness that will hear of a failed
    /// writeback opened first. Without one the write is made stable.
    #[allow(clippy::too_many_arguments, reason = "the fields of Work::Write")]
    pub(super) fn write_file(
        &self,
        who: &AsCaller<'_>,
        pin: &File,
        fd: Option<std::sync::Arc<data::Descriptor>>,
        witness: bool,
        sync: bool,
        drain: Option<&data::Descriptor>,
        args: &mut Args<'_, '_>,
    ) -> Outcome {
        let Args::Write { bytes, at, count } = args else {
            return Err(SERVERFAULT.into());
        };
        let (bytes, at) = (*bytes, *at);
        // Writing fewer than sent is allowed (§18.32.3): a payload past the
        // advertised maxwrite is cut to it.
        let bytes = bytes.get(..MAX_TRANSFER).unwrap_or(bytes);
        // FBIG is decided here, not by pwrite: an offset above i64::MAX would
        // reach the kernel as a negative offset and come back as EINVAL.
        // An append has no offset to judge: the file system refuses one that
        // would pass its limit.
        if let WriteAt::Offset(offset) = at
            && !extent_fits(offset, bytes.len(), self.max_file_size)
        {
            return Err(FBIG.into());
        }
        self.writeback.ready()?;
        if let Some(fd) = fd.as_deref() {
            self.permit_io(who, pin, fd, Access::Write)?;
        }
        let own = self.data_file(who, pin, fd.as_deref(), 2)?;
        let file = fd.as_deref().map(|fd| &**fd).or(own.as_ref());
        let file = file.ok_or(SERVERFAULT)?;
        // The writer can already hold a valid OPEN despite a later chmod. An
        // unavailable extra descriptor forces a synchronous write.
        let opened = (witness && !bytes.is_empty())
            .then(|| {
                let permit = self.writeback.permit()?;
                let file = disk::server::witness(&AsServer::server(), pin, fd.as_deref())?;
                Some(data::Descriptor::witness(file, permit))
            })
            .flatten();
        let synced = sync || witness && opened.is_none() && !bytes.is_empty();
        if !bytes.is_empty() {
            // As the caller, not whoever the thread last was: the kernel takes
            // the set-id bits by the writer's capabilities and groups.
            *count = match at {
                WriteAt::Offset(offset) => who.run(|| file.write_at(bytes, offset))?,
                // The kernel finds the end and writes under the inode's lock,
                // so no other write comes between.
                WriteAt::End => who.run(|| {
                    pwritev2(file, &[IoSlice::new(bytes)], 0, ReadWriteFlags::APPEND)
                        .map_err(std::io::Error::from)
                })?,
            };
            if *count == 0 {
                return Err(crate::status::IO.into());
            }
        }
        if !synced {
            let from = match at {
                WriteAt::Offset(offset) => offset,
                WriteAt::End => file.metadata()?.len().saturating_sub(*count as u64),
            };
            start_writeback(file, from, *count)?;
        }
        if synced {
            self.writeback.sync(file)?;
            if let Some(drain) = drain {
                self.writeback.sync(drain)?;
            }
        }
        Ok(Done::Wrote {
            witness: opened,
            synced,
            changed: *count != 0,
        })
    }

    pub(super) fn flush_file(&self, pin: &File, witness: Option<&data::Descriptor>) -> Outcome {
        match witness {
            Some(witness) => self.writeback.sync(witness)?,
            // Nothing is pending. COMMIT has made its access check.
            None => self
                .writeback
                .sync(&disk::server::open_to_commit(&AsServer::server(), pin)?)?,
        }
        Ok(Done::Ok)
    }
}

/// Unsynced writes start going to disk a window at a time.
const WRITEBACK_WINDOW: u64 = 8 << 20;

/// A write that ends a window, or passes its end, starts that window's
/// writeback without waiting. An export's memory is capped, and dirty pages
/// that nobody is writing out cannot be reclaimed.
fn start_writeback(file: &File, offset: u64, count: usize) -> std::io::Result<()> {
    let end = offset.saturating_add(count as u64) / WRITEBACK_WINDOW;
    if end == offset / WRITEBACK_WINDOW {
        return Ok(());
    }
    let from = end.saturating_sub(1).saturating_mul(WRITEBACK_WINDOW);
    // `DONTNEED` starts writeback and keeps the pages under it. A writeback
    // that fails is reported by the file's fsync, not here.
    fadvise(
        file,
        from,
        NonZeroU64::new(WRITEBACK_WINDOW),
        Advice::DontNeed,
    )?;
    Ok(())
}

/// `pread`, or with `uncached` only what is cached: a READ that would have to
/// go to the disk, or get less than the file holds, is marked and answered
/// DELAY, which the caller discards.
fn read_data(fd: &File, request: &mut Reading<'_>, start: usize, offset: u64) -> Result<usize> {
    let into = request.out.0.get_mut(start..).ok_or(BAD_XDR)?;
    let Some(waited) = request.uncached else {
        return Ok(fd.read_at(into, offset)?);
    };
    if request.seam.uncached() {
        waited.set(true);
        return Err(DELAY);
    }
    let wanted = into.len();
    let read = preadv2(
        fd,
        &mut [IoSliceMut::new(into)],
        offset,
        ReadWriteFlags::NOWAIT,
    );
    match read {
        Ok(n) if n == wanted || offset.saturating_add(n as u64) >= fd.metadata()?.len() => Ok(n),
        // Partly cached, not cached, or a filesystem that cannot say: a
        // worker reads it, and reports any real error.
        _ => {
            waited.set(true);
            Err(DELAY)
        }
    }
}

fn encode_read(fd: &File, reading: &mut Reading<'_>) -> Result<()> {
    let (args, budget) = (reading.args, reading.budget);
    let out = &mut *reading.out;
    let offset = args.offset;
    let request = args.count as usize;
    let count = request
        .min(MAX_TRANSFER)
        .min(reading.most)
        .min(budget.available().saturating_sub(8) & !3);
    // An empty read at EOF is valid. A short read before EOF must
    // leave enough space to make progress on the next request.
    if count == 0 && request != 0 && offset < fd.metadata()?.len() {
        budget.check(12)?;
    }
    let pos = out.0.len();
    out.words(&[0, 0]);
    let start = out.0.len();
    out.0.resize(start.saturating_add(count), 0);
    // An offset above i64::MAX is past any file: pread would reject it
    // as negative. RFC 8881 18.22.3 answers OK, no data, eof TRUE.
    let n = if i64::try_from(offset).is_ok() {
        read_data(fd, reading, start, offset)?
    } else {
        0
    };
    let out = &mut *reading.out;
    out.0.resize(start.saturating_add(n.next_multiple_of(4)), 0);
    let eof = offset.saturating_add(n as u64) >= fd.metadata()?.len();
    out.patch(pos, u32::from(eof))?;
    // discard: TryFromIntError carries no information; the size is the caller's
    let length = u32::try_from(n).map_err(|_| BAD_XDR)?;
    out.patch(pos.saturating_add(4), length)?;
    Ok(())
}

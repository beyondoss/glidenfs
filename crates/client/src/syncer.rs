//! The wait for every write of the mount, before a lock is let go or a lent
//! folder given back.
//!
//! A page the kernel is writing back looks written to whoever waits for the
//! page: FUSE ends its writeback as soon as it has copied it for the request.
//! `fsync` waits for the requests, but takes the file's inode lock, which a
//! call parked for a give-back may hold. So it is done in two halves that take
//! none:
//!
//! - `syncfs` of the mount starts the writeback of every dirty page. It waits
//!   for no request, and is made on the folder the mount was made with
//!   (`fuse/folder.rs`): a process never opens its own mount while serving it.
//! - `WritebackTmp` in `/proc/meminfo` counts the pages of every FUSE write
//!   that is not answered, queued ones too. Read as 0, after the per-CPU
//!   counts are folded, none that was begun before is out. Another FUSE file
//!   system's writes are counted with ours, and one that is never answered
//!   holds every wait on the machine.
//!
//! From Linux 6.16 a page stays under writeback until its write is answered
//! and `WritebackTmp` is always 0: `syncfs` alone waits, for this mount only.
//! From 6.18.21, 6.19.11 and 7.0 it skips FUSE: nothing is mounted (`fuse/mount.rs`).
use crate::fuse::Device;
use std::{
    io, thread,
    time::{Duration, Instant},
};

/// How often a wait that goes on is said.
const SAID: Duration = Duration::from_secs(10);

/// Have the writeback of every dirty page of `device`'s mount begun. A mount
/// that is in no mount table has no folder left, and the kernel writes its
/// pages as its files are closed.
///
/// What `syncfs` says of the mount is not whether this was done: Linux begins
/// every writeback of a FUSE mount like ours without a way to fail, then
/// answers with any write back of any file that failed since it was last asked.
/// That is for the program that wrote, whose `fsync` or `close` says it, and
/// not for the one whose lock call this is.
pub(crate) fn write_back(device: &Device) -> io::Result<()> {
    let Some(folder) = device.folder() else {
        return Ok(());
    };
    match rustix::fs::syncfs(&folder) {
        Err(rustix::io::Errno::BADF) => Err(rustix::io::Errno::BADF.into()),
        Ok(()) | Err(_) => Ok(()),
    }
}

/// Wait until every write begun before is answered, calling `long` each time
/// another [`SAID`] has gone by. A write that failed is answered: the program
/// is told by its own `fsync` or `close`.
pub(crate) fn written(long: impl FnMut()) -> io::Result<()> {
    none_out(long, || {
        // A count still in a CPU's own bucket would read as not there.
        std::fs::read("/proc/sys/vm/stat_refresh")?;
        std::fs::read_to_string("/proc/meminfo")
    })
}

/// [`written`], with the text of `/proc/meminfo` as `meminfo` reads it.
fn none_out(
    mut long: impl FnMut(),
    mut meminfo: impl FnMut() -> io::Result<String>,
) -> io::Result<()> {
    let mut pause = Duration::from_micros(100);
    let mut said = Instant::now();
    loop {
        let info = meminfo()?;
        let out = writeback_tmp(&info).ok_or_else(|| io::Error::other("no WritebackTmp"))?;
        if out == 0 {
            return Ok(());
        }
        if said.elapsed() >= SAID {
            said = Instant::now();
            long();
        }
        thread::sleep(pause);
        pause = pause.saturating_mul(2).min(Duration::from_millis(10));
    }
}

/// The KiB of FUSE writes not answered, in the text of `/proc/meminfo`.
fn writeback_tmp(info: &str) -> Option<u64> {
    let line = info.lines().find_map(|l| l.strip_prefix("WritebackTmp:"))?;
    line.split_whitespace().next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wait_for_writes_ends_only_once_none_is_out() {
        let mut left = [8, 4, 4, 0].into_iter();
        let waited = none_out(
            || {},
            || {
                let out = left.next().ok_or_else(|| io::Error::other("read past 0"))?;
                Ok(format!("WritebackTmp: {out} kB\n"))
            },
        );
        assert!(waited.is_ok(), "{waited:?}");
        assert_eq!(left.len(), 0, "it ended with writes still out");
    }
}

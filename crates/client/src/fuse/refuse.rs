//! The mount with no server that will start, or none that reaches the NFS
//! server: every call gets EIO, not a hang.
use super::{Config, Device, abi, slots};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
};
use std::{
    io,
    os::fd::AsFd,
    time::{Duration, Instant},
};

/// Answer everything with EIO for `time`, starting with what dead servers
/// held. Only while no server takes requests. False: the mount is gone.
pub fn refuse(device: &Device, config: Config, time: Duration) -> io::Result<bool> {
    let failed = abi::error_of(Errno::IO);
    let mut out = [0; abi::OUT_HEADER];
    let mut answer = |unique| abi::reply(device.fuse.as_fd(), &mut out, unique, failed, &[]);
    slots::abandon(&device.memory, config, &mut answer)?;
    let mut request = vec![0; config.max_write as usize + abi::HEADROOM];
    let began = Instant::now();
    while let Some(left) = time.checked_sub(began.elapsed()) {
        let wait = Timespec::try_from(left).map_err(io::Error::other)?;
        match poll(&mut [PollFd::new(&device.fuse, PollFlags::IN)], Some(&wait)) {
            Ok(0) | Err(Errno::INTR) => continue,
            Ok(_) => {}
            Err(e) => return Err(e.into()),
        }
        match rustix::io::read(&device.fuse, &mut request) {
            Ok(_) => {
                if let Some(header) = abi::Header::read(&request) {
                    answer(header.unique)?;
                }
            }
            Err(Errno::NOENT | Errno::INTR | Errno::AGAIN) => {}
            Err(Errno::NODEV) => return Ok(false),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(true)
}

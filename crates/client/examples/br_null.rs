//! A mount that answers at once and does nothing, on this crate's transport:
//! the floor under a call's time (`verify/client-speed`). Not part of the
//! product.
//!   br_null TARGET
//! One folder. A name beginning `n` is absent until created; any other is a
//! file.
use glidenfs_client::{
    fuse::{self, Call, Filesystem, Request, reply},
    mount,
};
use rustix::io::Errno;
use std::{
    io,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

/// How long the kernel may trust a name: long enough that only the call
/// measured reaches us.
const VALID: Duration = Duration::from_secs(3600);

struct Null {
    made: AtomicU64,
}

fn stat(node: u64) -> reply::Stat {
    reply::Stat {
        ino: node,
        mode: if node == 1 { 0o40_755 } else { 0o100_644 },
        nlink: 1,
        ..reply::Stat::default()
    }
}

impl Filesystem for Null {
    fn handle(&self, request: Request) {
        let node = request.header().nodeid;
        let answer = match request.call() {
            Some(Call::Forget { .. } | Call::BatchForget { .. }) => return request.done(),
            Some(Call::Lookup { name }) if name.starts_with(b"n") => Err(Errno::NOENT),
            Some(Call::Lookup { .. }) => Ok(reply::entry(2, 0, VALID, &stat(2)).to_vec()),
            Some(Call::Getattr { .. } | Call::Setattr { .. }) => {
                Ok(reply::attributes(VALID, &stat(node)).to_vec())
            }
            Some(Call::Create { .. }) => {
                let made = 3 + self.made.fetch_add(1, Ordering::Relaxed);
                let mut data = reply::entry(made, 0, VALID, &stat(made)).to_vec();
                data.extend_from_slice(&reply::opened(made, 0));
                Ok(data)
            }
            Some(Call::Open { .. }) => Ok(reply::opened(node, 0).to_vec()),
            Some(Call::Write { data, .. }) => {
                Ok(reply::size(u32::try_from(data.len()).unwrap_or(u32::MAX)).to_vec())
            }
            Some(Call::Flush { .. } | Call::Release { .. }) => Ok(Vec::new()),
            _ => Err(Errno::NOSYS),
        };
        match answer {
            Ok(data) => request.reply(&data),
            Err(e) => request.fail(e),
        }
    }
}

fn main() -> io::Result<()> {
    let target = std::env::args()
        .nth(1)
        .ok_or_else(|| io::Error::other("br_null TARGET"))?;
    let device = fuse::attach(&PathBuf::from(target), mount::FUSE)?;
    let null = Null {
        made: AtomicU64::new(0),
    };
    fuse::serve(&device, mount::FUSE, Arc::new(null))
}

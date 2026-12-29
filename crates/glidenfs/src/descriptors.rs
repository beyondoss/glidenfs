//! The process's descriptor limit, raised and divided at startup.
use glidenfs_kernels::descriptors::{self, MINIMUM, Plan};
use rustix::process::{Resource, getrlimit, setrlimit};
use std::io;

/// Descriptors the process's table has room for from its start: half a
/// megabyte of kernel memory, and some ten thousand volumes.
const TABLE: usize = 1 << 16;

/// Raise the soft `RLIMIT_NOFILE` to the hard limit and divide it into the
/// pools every volume draws on, or refuse to start.
pub(crate) fn plan() -> io::Result<Plan> {
    let limit = raise()?;
    reserve(limit.min(TABLE))?;
    descriptors::plan(limit).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "the descriptor limit (RLIMIT_NOFILE) is {limit}: the server needs at least {MINIMUM}"
            ),
        )
    })
}

fn raise() -> io::Result<usize> {
    let mut limit = getrlimit(Resource::Nofile);
    if limit.current != limit.maximum {
        limit.current = limit.maximum;
        setrlimit(Resource::Nofile, limit)?;
    }
    // Unlimited, or more than the address space: no bound of ours.
    Ok(limit
        .current
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(usize::MAX))
}

/// Grow the descriptor table to `count` while no other thread shares it. A
/// table of several threads grows only after every CPU has passed a quiet
/// state, each time it doubles: a successor taking 4,400 descriptors spent
/// 115 ms there, with its predecessor stopped.
fn reserve(count: usize) -> io::Result<()> {
    let Some(last) = count.checked_sub(1) else {
        return Ok(());
    };
    let last = i32::try_from(last).map_err(io::Error::other)?;
    let (any, _other) = io::pipe()?;
    // The table keeps its size when the descriptor is closed.
    rustix::io::fcntl_dupfd_cloexec(&any, last).map(drop)?;
    Ok(())
}

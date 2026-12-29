//! The process's descriptor limit, raised and divided at startup.
use glidenfs_kernels::descriptors::{self, MINIMUM, Plan};
use rustix::process::{Resource, getrlimit, setrlimit};
use std::io;

/// Raise the soft `RLIMIT_NOFILE` to the hard limit and divide it into the
/// pools every volume draws on, or refuse to start.
pub(crate) fn plan() -> io::Result<Plan> {
    let limit = raise()?;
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

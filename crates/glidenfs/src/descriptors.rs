//! The process's descriptor limit, raised and divided at startup.
use glidenfs_kernels::descriptors::{self, MAX_EXPORTS, Plan};
use rustix::process::{Resource, getrlimit, setrlimit};
use std::io;

/// Raise the soft `RLIMIT_NOFILE` to the hard limit and divide it between the
/// consumers, or refuse to start.
pub(crate) fn plan(exports: usize) -> io::Result<Plan> {
    let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidInput, why);
    if !(1..=MAX_EXPORTS).contains(&exports) {
        return Err(invalid("expected 1 to 256 exports".into()));
    }
    let limit = raise()?;
    descriptors::plan(limit, exports).ok_or_else(|| {
        invalid(format!(
            "the descriptor limit (RLIMIT_NOFILE) is {limit}: {exports} exports need at least {}",
            descriptors::minimum(exports)
        ))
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

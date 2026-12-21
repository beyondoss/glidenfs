//! Random identifiers from the operating system. A leaf.
use crate::report::report;
use std::io;

pub(crate) fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut id = [0; N];
    getrandom::fill(&mut id).map_err(|e| {
        // A local fault (the OS errno is in the message), not a peer's: reported.
        report(format_args!("no system entropy: {e}"));
        io::Error::other(format!("no system entropy: {e}"))
    })?;
    Ok(id)
}

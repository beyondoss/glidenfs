//! An inherited launcher pipe can permanently revoke a listener grant.
use super::*;
use std::sync::atomic::AtomicUsize;

const REVOKED: usize = 1 << (usize::BITS - 1);

#[derive(Default)]
pub(crate) struct Grant(AtomicUsize);
pub(crate) struct Permit<'a>(&'a AtomicUsize);

impl Grant {
    pub(crate) fn enter(&self) -> Option<Permit<'_>> {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state < REVOKED - 1).then(|| state + 1)
            })
            .ok()
            .map(|_| Permit(&self.0))
    }
    fn revoke(&self) {
        self.0.fetch_or(REVOKED, Ordering::AcqRel);
    }
    fn drained(&self) -> bool {
        self.0.load(Ordering::Acquire) == REVOKED
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

pub(super) fn run(exports: &[(u16, Arc<Export>)], stop: &AtomicBool) -> io::Result<()> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let stdin = io::stdin();
    let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
    let mut pending: Vec<(u16, &rpc::krb5i::Acceptor)> = Vec::new();
    let mut line = Vec::with_capacity(12);
    while !stop.load(Ordering::Acquire) {
        for (port, acceptor) in pending.extract_if(.., |(_, a)| a.grant.drained()) {
            acceptor.clear()?;
            let mut out = io::stdout().lock();
            writeln!(out, "REVOKED {port}")?;
            out.flush()?;
        }
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: if pending.is_empty() {
                100_000_000
            } else {
                1_000_000
            },
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        // Avoid buffering a second command where poll cannot see it.
        let mut buf = [0; 1024];
        let count = rustix::io::read(&stdin, &mut buf)?;
        if count == 0 {
            return Err(io::Error::other("grant controller closed"));
        }
        for &byte in buf.get(..count).ok_or_else(invalid)? {
            if byte != b'\n' {
                if line.len() >= 12 {
                    return Err(invalid());
                }
                line.push(byte);
                continue;
            }
            let port = line
                .strip_prefix(b"REVOKE ")
                .and_then(|s| std::str::from_utf8(s).ok())
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(invalid)?;
            let (_, export) = exports
                .iter()
                .find(|(p, _)| *p == port)
                .ok_or_else(invalid)?;
            let acceptor = export.sessions.integrity.as_ref().ok_or_else(invalid)?;
            acceptor.grant.revoke();
            if !pending.iter().any(|(p, _)| *p == port) {
                pending.push((port, acceptor))
            }
            line.clear();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn revoke_stops_admission_before_the_last_send_finishes() -> io::Result<()> {
        let grant = Grant::default();
        let a = grant.enter().ok_or_else(invalid)?;
        let b = grant.enter().ok_or_else(invalid)?;
        grant.revoke();
        assert!(grant.enter().is_none());
        drop(a);
        assert!(!grant.drained());
        grant.revoke();
        drop(b);
        assert!(grant.drained());
        assert!(grant.enter().is_none());
        Ok(())
    }
}

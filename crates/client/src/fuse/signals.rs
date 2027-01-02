//! Which signals end a waiting call. Linux NFS waits killable: only a signal
//! that is ending the program does. A blocking lock is ended by any, as POSIX
//! asks.
use super::opcode;

/// SIGKILL's bit in the pending masks of `/proc/<pid>/status`.
const KILL_BIT: u64 = 1 << 8;

/// Whether a call whose program was signalled is to be answered EINTR.
pub(crate) fn ends_wait(opcode: u32, pid: u32) -> bool {
    opcode == opcode::SETLKW || being_killed(pid)
}

/// Whether the program of thread `pid` is seen to be killed, for one the
/// kernel said nothing of: one that cannot be looked at is left alone.
pub(crate) fn killed(pid: u32) -> bool {
    pid != 0
        && std::fs::read_to_string(format!("/proc/{pid}/status"))
            .is_ok_and(|status| kill_in(&status))
}

/// The kernel marks SIGKILL pending for every signal that ends a program
/// without a core. A program that cannot be looked at (pid 0 is one of another
/// pid namespace; or it is gone) is let go, so that a kill always works.
pub(super) fn being_killed(pid: u32) -> bool {
    if pid == 0 {
        return true;
    }
    std::fs::read_to_string(format!("/proc/{pid}/status")).map_or(true, |status| kill_in(&status))
}

fn kill_in(status: &str) -> bool {
    status
        .lines()
        .filter_map(|line| {
            line.strip_prefix("SigPnd:")
                .or_else(|| line.strip_prefix("ShdPnd:"))
        })
        .any(|mask| u64::from_str_radix(mask.trim(), 16).is_ok_and(|mask| mask & KILL_BIT != 0))
}

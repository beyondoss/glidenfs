//! What status a host errno stands for. The server answers with it; the
//! client's [`errno`] turns it back for the program.
use crate::status::{
    ACCESS, BADNAME, BADOWNER, DELAY, DQUOT, EXIST, FBIG, FILE_OPEN, INVAL, IO, ISDIR, MLINK,
    NAMETOOLONG, NO_SPACE, NOENT, NOTDIR, NOTEMPTY, NOTSUPP, NXIO, PERM, ROFS, STALE, SYMLINK,
    WRONG_TYPE, XDEV,
};
use crate::xdr::Status;
use rustix::io::Errno;
use std::{cell::Cell, io};

thread_local! {
    /// The errno of the last unexpected storage error converted on this
    /// thread: 0 for an I/O error that carries none.
    static UNEXPECTED: Cell<Option<i32>> = const { Cell::new(None) };
}

fn note(raw: i32) {
    UNEXPECTED.set(Some(raw));
}

/// The errno no rule expected that this thread converted since the last call,
/// if any: its status hides it, so whoever converts must report it.
pub fn take_unexpected() -> Option<i32> {
    UNEXPECTED.take()
}

impl From<io::Error> for Status {
    fn from(error: io::Error) -> Self {
        Errno::from_io_error(&error).map_or_else(
            || {
                note(0);
                IO
            },
            Self::from,
        )
    }
}

impl From<Errno> for Status {
    fn from(errno: Errno) -> Self {
        // RFC 5662 nfsstat4 numbers are independent of the host errno ABI.
        match errno {
            Errno::PERM => PERM,
            Errno::NOENT => NOENT,
            Errno::NXIO => NXIO,
            Errno::ACCESS => ACCESS,
            Errno::EXIST => EXIST,
            Errno::XDEV => XDEV,
            Errno::NOTDIR => NOTDIR,
            Errno::ISDIR => ISDIR,
            Errno::INVAL => INVAL,
            Errno::FBIG => FBIG,
            Errno::NOSPC => NO_SPACE,
            Errno::ROFS => ROFS,
            Errno::MLINK => MLINK,
            Errno::NAMETOOLONG => NAMETOOLONG,
            Errno::NOTEMPTY => NOTEMPTY,
            Errno::DQUOT => DQUOT,
            Errno::STALE => STALE,
            Errno::LOOP => SYMLINK,
            Errno::MFILE | Errno::NFILE | Errno::NOMEM => {
                note(errno.raw_os_error());
                DELAY
            }
            _ => {
                note(errno.raw_os_error());
                IO
            }
        }
    }
}

/// The errno a program is given for `status`. A status that says something
/// about the protocol and nothing about the program's call is EIO.
pub fn errno(status: Status) -> Errno {
    const TABLE: [(Status, Errno); 23] = [
        (PERM, Errno::PERM),
        (NOENT, Errno::NOENT),
        (NXIO, Errno::NXIO),
        (ACCESS, Errno::ACCESS),
        (EXIST, Errno::EXIST),
        (XDEV, Errno::XDEV),
        (NOTDIR, Errno::NOTDIR),
        (ISDIR, Errno::ISDIR),
        (INVAL, Errno::INVAL),
        (FBIG, Errno::FBIG),
        (NO_SPACE, Errno::NOSPC),
        (ROFS, Errno::ROFS),
        (MLINK, Errno::MLINK),
        (NAMETOOLONG, Errno::NAMETOOLONG),
        (NOTEMPTY, Errno::NOTEMPTY),
        (DQUOT, Errno::DQUOT),
        (STALE, Errno::STALE),
        (SYMLINK, Errno::LOOP),
        (NOTSUPP, Errno::NOTSUP),
        (BADNAME, Errno::INVAL),
        (BADOWNER, Errno::INVAL),
        (FILE_OPEN, Errno::BUSY),
        (WRONG_TYPE, Errno::INVAL),
    ];
    TABLE
        .iter()
        .find(|(s, _)| *s == status)
        .map_or(Errno::IO, |(_, e)| *e)
}

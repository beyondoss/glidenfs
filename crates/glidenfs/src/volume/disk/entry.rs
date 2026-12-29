//! The calls that carry out one change of a holder's log, under the server's
//! own authority: the holder has decided that the program may.
use super::*;
use crate::status::INVAL;
use rustix::fs::{Gid, RenameFlags, Timestamps, Uid};
use std::{
    io,
    os::unix::fs::{FileExt, MetadataExt},
};

pub(in crate::volume) enum Staged<'a> {
    Folder,
    Symlink(&'a [u8]),
    Special(fs::FileType),
}

/// A file with no name yet, so that none ever names half of one.
pub(in crate::volume) fn unnamed(who: &AsServer, dir: &File) -> Result<File> {
    who.run(|| {
        let flags = OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC;
        Ok(fs::openat(dir, c".", flags, Mode::RUSR | Mode::WUSR)?.into())
    })
}

/// Give `file`, which has no name yet or a private one, the attribute
/// `name`.
pub(in crate::volume) fn attribute(
    who: &AsServer,
    file: &File,
    name: &str,
    value: &[u8],
) -> Result<()> {
    who.run(|| Ok(fs::fsetxattr(file, name, value, fs::XattrFlags::CREATE)?))
}

/// Make `what` under the server's private `name`.
pub(in crate::volume) fn stage(
    who: &AsServer,
    dir: &File,
    name: &[u8],
    what: &Staged<'_>,
) -> Result<()> {
    let mode = Mode::RWXU;
    who.run(|| {
        match *what {
            Staged::Folder => fs::mkdirat(dir, name, mode)?,
            Staged::Symlink(target) => fs::symlinkat(target, dir, name)?,
            Staged::Special(kind) => fs::mknodat(dir, name, kind, mode, 0)?,
        }
        Ok(())
    })
}

/// Give `object` the name `name`, never over another.
pub(in crate::volume) fn link(
    who: &AsServer,
    object: &File,
    dir: &File,
    name: &[u8],
) -> Result<()> {
    who.run(|| {
        let from = proc_path(object);
        Ok(fs::linkat(
            fs::CWD,
            from,
            dir,
            name,
            AtFlags::SYMLINK_FOLLOW,
        )?)
    })
}

pub(in crate::volume) fn rename(
    who: &AsServer,
    (from, name): (&File, &[u8]),
    (to, newname): (&File, &[u8]),
    flags: RenameFlags,
) -> Result<()> {
    who.run(|| Ok(fs::renameat_with(from, name, to, newname, flags)?))
}

/// The names in the directory `dir` pins.
pub(in crate::volume) fn names(who: &AsServer, dir: &File) -> Result<Vec<Vec<u8>>> {
    let dir = super::server::flushable(who, dir)?;
    who.run(|| {
        let mut names = Vec::new();
        for entry in fs::Dir::read_from(&dir)? {
            let name = entry?.file_name().to_bytes().to_vec();
            if name != b"." && name != b".." {
                names.push(name);
            }
        }
        Ok(names)
    })
}

pub(in crate::volume) fn owner(
    who: &AsServer,
    pin: &File,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<()> {
    // An id the volume does not have, "leave unchanged" among them, changes
    // nothing.
    let host = |id: Option<u32>| match id {
        Some(id) => identity::host_id(id).map(Some).ok_or(INVAL),
        None => Ok(None),
    };
    let (uid, gid) = (host(uid)?, host(gid)?);
    who.run_keeping_setgid(|| {
        let (uid, gid) = (uid.map(Uid::from_raw), gid.map(Gid::from_raw));
        Ok(fs::chownat(pin, c"", uid, gid, AtFlags::EMPTY_PATH)?)
    })
}

pub(in crate::volume) fn mode(who: &AsServer, pin: &File, mode: u32) -> Result<()> {
    who.run_keeping_setgid(|| {
        let mode = Mode::from_raw_mode(mode & 0o7777);
        Ok(fs::chmodat(
            fs::CWD,
            proc_path(pin),
            mode,
            AtFlags::empty(),
        )?)
    })
}

pub(in crate::volume) fn times(who: &AsServer, pin: &File, times: &Timestamps) -> Result<()> {
    who.run(|| {
        Ok(fs::utimensat(
            fs::CWD,
            proc_path(pin),
            times,
            AtFlags::empty(),
        )?)
    })
}

/// The oldest and newest whole seconds since 1970 the file system of `dir`
/// keeps of a file's times: what is set outside them reads back as the nearer
/// of the two. Asked of a file with no name, which goes with this call.
pub(in crate::volume) fn time_range(who: &AsServer, dir: &File) -> Result<(i64, i64)> {
    let file = unnamed(who, dir)?;
    let at = |tv_sec| fs::Timespec { tv_sec, tv_nsec: 0 };
    let ends = Timestamps {
        last_access: at(i64::MIN),
        last_modification: at(i64::MAX),
    };
    times(who, &file, &ends)?;
    let had = file.metadata()?;
    Ok((had.atime(), had.mtime()))
}

/// A write a holder logged. CAP_FSETID is effective while it runs, so that the
/// set-ID bits stay: a holder logs, as a change of mode, the ones its
/// program's write takes, and none for a program with CAP_FSETID.
pub(crate) fn write(server: &AsServer, file: &File, data: &[u8], offset: u64) -> io::Result<()> {
    server.run_keeping_setgid(|| file.write_all_at(data, offset))
}

/// A truncation a holder logged, which keeps the bits as [`write`] does.
pub(crate) fn resize(server: &AsServer, file: &File, size: u64) -> io::Result<()> {
    server.run_keeping_setgid(|| file.set_len(size))
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "a test makes its own files")]
mod tests {
    use super::*;
    use crate::identity::act_as_owners;
    use glidenfs_kernels::identity::Window;
    use std::{
        os::unix::fs::MetadataExt, os::unix::fs::PermissionsExt, path::Path, process::Command,
    };

    /// Marks the child process: root, and confined as a server is.
    const CHILD: &str = "GLIDENFS_SETGID_CHILD";
    const NAME: &str = "volume::disk::entry::tests::set_group_id_stays_on_what_a_holder_changes";

    /// The host ids of the volume here, on a directory no mount maps.
    const BASE: u32 = 1 << 30;

    fn made(at: &Path, mode: u32, group: u32) -> io::Result<()> {
        std::os::unix::fs::chown(at, Some(BASE), Some(BASE + group))?;
        std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode))
    }

    fn mode_of(at: &Path) -> io::Result<u32> {
        Ok(std::fs::symlink_metadata(at)?.mode() & 0o7777)
    }

    /// A unit test because only a confined process switches to the server's
    /// identity, without CAP_FSETID: then Linux drops set-group-id on a chmod
    /// or chgrp of anything whose group the server is not in.
    #[test]
    fn set_group_id_stays_on_what_a_holder_changes() -> io::Result<()> {
        if std::env::var_os(CHILD).is_none() {
            // Root, to give files a group and to keep CAP_FSETID to raise.
            let status = Command::new("sudo")
                .args(["-n", "env", &format!("{CHILD}=1")])
                .arg(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture"])
                .status()?;
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!("child: {status}")))
            };
        }
        let dir = std::env::temp_dir().join(format!("glidenfs-setgid-{}", std::process::id()));
        let (folder, file, marked) = (dir.join("folder"), dir.join("file"), dir.join("marked"));
        // Programs that run as another: written, truncated, and written with
        // no CAP_FSETID, which shows the thread had none.
        let programs = ["written", "cut", "plain"].map(|name| dir.join(name));
        std::fs::create_dir_all(&folder)?;
        for program in &programs {
            std::fs::write(program, b"program")?;
            std::os::unix::fs::chown(program, Some(BASE + 1000), Some(BASE + 1000))?;
            std::fs::set_permissions(program, std::fs::Permissions::from_mode(0o6755))?;
        }
        std::fs::write(&file, b"")?;
        std::fs::write(&marked, b"")?;
        made(&folder, 0o755, 50)?;
        made(&file, 0o644, 50)?;
        // Set-group-id without group execute stays over a chgrp by root.
        made(&marked, 0o2644, 0)?;
        act_as_owners(Window::new(BASE, 1 << 16).ok_or(io::ErrorKind::InvalidInput)?)?;
        let paths = [folder.clone(), file.clone(), marked.clone()];
        let held = programs.clone();
        // Not this thread: the main one may not switch.
        std::thread::spawn(move || -> Result<()> {
            let server = AsServer::server();
            let [folder, file, marked] = paths.map(File::open);
            mode(&server, &folder?, 0o2775)?;
            mode(&server, &file?, 0o2755)?;
            owner(&server, &marked?, None, Some(50))?;
            let [written, cut, plain] =
                held.map(|at| std::fs::OpenOptions::new().write(true).open(at));
            write(&server, &written?, b"root's", 0)?;
            resize(&server, &cut?, 1)?;
            let plain = plain?;
            server.run(|| plain.write_all_at(b"x", 0))?;
            Ok(())
        })
        .join()
        .map_err(|_| io::Error::other("panicked"))?
        .map_err(|status| io::Error::other(format!("status {}", status.0)))?;
        let got = (mode_of(&folder)?, mode_of(&file)?, mode_of(&marked)?);
        let [written, cut, plain] = programs.map(|at| mode_of(&at));
        let kept = (written?, cut?, plain?);
        std::fs::remove_dir_all(&dir)?;
        assert_eq!(
            kept,
            (0o6755, 0o6755, 0o755),
            "written {:o}, cut {:o}, plain {:o}",
            kept.0,
            kept.1,
            kept.2
        );
        assert_eq!(
            got,
            (0o2775, 0o2755, 0o2644),
            "got {:o} {:o} {:o}",
            got.0,
            got.1,
            got.2
        );
        Ok(())
    }
}

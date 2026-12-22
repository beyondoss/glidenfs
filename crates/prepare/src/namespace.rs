//! An export's user namespace, owned by the supervisor's user so that it, with
//! no privilege of its own, can enter it and manage what runs inside. A second
//! process holds it while root writes its maps and mounts through it.
use crate::arguments::word;
use nix::sched::{CloneFlags, unshare};
use rustix::thread::{Uid, capabilities, set_capabilities, set_thread_res_uid};
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    process::{Child, Command, Stdio},
};

/// `--hold-namespace UID`: the holder's command line.
pub(crate) const HOLD: &str = "--hold-namespace";
/// The inside id, past every window, that owns the server's private files.
const PRIVATE_ID: u32 = u32::MAX - 1;

/// Make a user namespace `user` owns, say so, and hold it until stdin ends.
pub(crate) fn hold(args: &[OsString]) -> io::Result<()> {
    let [user] = args else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    // The namespace's owner is the effective uid at `unshare`. The capabilities
    // stay, so this works where unprivileged users may make none.
    set_thread_res_uid(Uid::ROOT, Uid::from_raw(word(user)?), Uid::ROOT)?;
    let mut sets = capabilities(None)?;
    sets.effective = sets.permitted;
    set_capabilities(None, sets)?;
    unshare(CloneFlags::CLONE_NEWUSER)?;
    let mut stdout = io::stdout();
    stdout.write_all(b"k")?;
    stdout.flush()?;
    io::stdin().read_to_end(&mut Vec::new()).map(drop)
}

pub(crate) struct Held {
    holder: Child,
    namespace: File,
}

impl Held {
    /// Inside ids `0..window` are host ids `base..base + window`, and
    /// [`PRIVATE_ID`] is `base + window`.
    pub(crate) fn make(user: u32, base: u32, window: u32) -> io::Result<Self> {
        let mut holder = Command::new("/proc/self/exe")
            .arg(HOLD)
            .arg(user.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let made = map(&mut holder, base, window);
        match made {
            Ok(namespace) => Ok(Self { holder, namespace }),
            Err(e) => {
                end(&mut holder)?;
                Err(e)
            }
        }
    }

    /// The path `mount` takes the namespace's maps from.
    pub(crate) fn path(&self) -> String {
        format!("/proc/{}/ns/user", self.holder.id())
    }

    /// End the holder; the descriptor alone keeps the namespace.
    pub(crate) fn finish(mut self) -> io::Result<File> {
        end(&mut self.holder)?;
        Ok(self.namespace)
    }
}

/// Close the holder's stdin and take its status.
fn end(holder: &mut Child) -> io::Result<()> {
    drop(holder.stdin.take());
    holder.wait().map(drop)
}

fn map(holder: &mut Child, base: u32, window: u32) -> io::Result<File> {
    let mut said = [0];
    holder
        .stdout
        .as_mut()
        .ok_or(io::ErrorKind::BrokenPipe)?
        .read_exact(&mut said)?;
    let private = base
        .checked_add(window)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let map = format!("0 {base} {window}\n{PRIVATE_ID} {private} 1\n");
    let process = format!("/proc/{}", holder.id());
    fs::write(format!("{process}/uid_map"), &map)?;
    fs::write(format!("{process}/gid_map"), &map)?;
    File::open(format!("{process}/ns/user"))
}

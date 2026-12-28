//! How long an idle CPU of the guest polls before it halts, longer while any
//! shared volume is mounted: a call to the server is then answered before the
//! CPU has halted. The setting is the whole guest's and several processes may
//! each hold a mount, so they share it through two files: who holds a mount
//! keeps a shared lock of `held`, which the kernel lets go when its process
//! dies however it dies, and `prior` is what the setting was before the first
//! of them. One that died left the setting raised; the next mount keeps its
//! `prior`, and the last unmount puts that back.
use crate::log;
use std::{
    fs::{self, File, TryLockError},
    io,
    path::PathBuf,
};

/// The setting while a volume is mounted, in nanoseconds.
const RAISED: &str = "200000";

/// Where the setting is, and where its holders keep what they share.
#[derive(Clone)]
pub(crate) struct Paths {
    param: PathBuf,
    state: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            param: "/sys/module/haltpoll/parameters/guest_halt_poll_ns".into(),
            state: "/run/glidenfs-haltpoll".into(),
        }
    }
}

/// One mount's claim on the raised setting.
pub(crate) struct Hold {
    paths: Paths,
    held: Option<File>,
}

impl Paths {
    /// Raise the setting until the [`Hold`] is dropped. `None`, and a line:
    /// this guest has no such setting or it cannot be changed, which no mount
    /// fails for.
    pub(crate) fn hold(self) -> Option<Hold> {
        match self.raise() {
            Ok(held) => Some(Hold {
                paths: self,
                held: Some(held),
            }),
            Err(e) => {
                self.stays(&e);
                None
            }
        }
    }

    fn raise(&self) -> io::Result<File> {
        let now = fs::read(&self.param)?;
        fs::create_dir_all(&self.state)?;
        let _turn = self.turn()?;
        let held = self.open("held")?;
        let prior = self.state.join("prior");
        // Who is alone and finds a `prior` follows one that died: `now` is
        // what that one raised.
        let first = alone(&held)? && !prior.try_exists()?;
        if first {
            let new = self.state.join("prior.new");
            fs::write(&new, now)?;
            fs::rename(new, &prior)?;
        }
        held.lock_shared()?;
        if let Err(e) = fs::write(&self.param, RAISED) {
            if first {
                fs::remove_file(prior)?;
            }
            return Err(e);
        }
        Ok(held)
    }

    /// Let `held` go, and put the setting back if nobody else holds it.
    fn release(&self, held: &File) -> io::Result<()> {
        let _turn = self.turn()?;
        held.unlock()?;
        if alone(held)? {
            let prior = self.state.join("prior");
            fs::write(&self.param, fs::read(&prior)?)?;
            fs::remove_file(prior)?;
        }
        Ok(())
    }

    /// The lock under which `held` and `prior` are looked at and changed,
    /// until the file is dropped.
    fn turn(&self) -> io::Result<File> {
        let turn = self.open("turn")?;
        turn.lock()?;
        Ok(turn)
    }

    fn open(&self, name: &str) -> io::Result<File> {
        File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.state.join(name))
    }

    fn stays(&self, why: &io::Error) {
        log(format_args!(
            "{} stays as it is: {why}",
            self.param.display()
        ));
    }
}

/// Whether no other holds `held`, asked under [`Paths::turn`].
fn alone(held: &File) -> io::Result<bool> {
    match held.try_lock() {
        Ok(()) => held.unlock().map(|()| true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        if let Some(held) = self.held.take()
            && let Err(e) = self.paths.release(&held)
        {
            self.paths.stays(&e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A setting of 50000 and an empty folder for its holders.
    fn scratch(name: &str) -> io::Result<Paths> {
        let folder =
            std::env::temp_dir().join(format!("gnfs-haltpoll-{name}-{}", std::process::id()));
        if folder.try_exists()? {
            fs::remove_dir_all(&folder)?;
        }
        fs::create_dir_all(&folder)?;
        let paths = Paths {
            param: folder.join("param"),
            state: folder.join("state"),
        };
        fs::write(&paths.param, "50000\n")?;
        Ok(paths)
    }

    fn value(paths: &Paths) -> io::Result<String> {
        Ok(fs::read_to_string(&paths.param)?.trim().to_owned())
    }

    /// As its process dying: the lock is let go and nothing else is done.
    fn die(mut hold: Hold) {
        drop(hold.held.take());
    }

    fn mounted(paths: &Paths) -> io::Result<Hold> {
        paths
            .clone()
            .hold()
            .ok_or_else(|| io::Error::other("not held"))
    }

    #[test]
    fn the_last_unmount_puts_back_what_was_there() -> io::Result<()> {
        let paths = scratch("last")?;
        let (one, two) = (mounted(&paths)?, mounted(&paths)?);
        assert_eq!(value(&paths)?, RAISED);
        drop(one);
        assert_eq!(value(&paths)?, RAISED);
        drop(two);
        assert_eq!(value(&paths)?, "50000");
        // Read anew each first mount.
        fs::write(&paths.param, "0\n")?;
        drop(mounted(&paths)?);
        assert_eq!(value(&paths)?, "0");
        fs::remove_dir_all(paths.state)
    }

    #[test]
    fn what_a_dead_mount_left_is_put_back_by_the_next() -> io::Result<()> {
        let paths = scratch("dead")?;
        die(mounted(&paths)?);
        assert_eq!(value(&paths)?, RAISED);
        drop(mounted(&paths)?);
        assert_eq!(value(&paths)?, "50000");
        // One dies beside one that lives.
        let lives = mounted(&paths)?;
        die(mounted(&paths)?);
        assert_eq!(value(&paths)?, RAISED);
        drop(lives);
        assert_eq!(value(&paths)?, "50000");
        fs::remove_dir_all(paths.state)
    }

    #[test]
    fn a_guest_without_the_setting_or_with_it_read_only_holds_nothing() -> io::Result<()> {
        let mut paths = scratch("without")?;
        paths.param = paths.state.join("absent");
        assert!(paths.clone().hold().is_none());
        assert!(!paths.state.try_exists()?);
        // Readable, and a write of it fails even for root.
        paths.param = "/proc/version".into();
        assert!(paths.clone().hold().is_none());
        assert!(!paths.state.join("prior").try_exists()?);
        fs::remove_dir_all(paths.state)
    }
}

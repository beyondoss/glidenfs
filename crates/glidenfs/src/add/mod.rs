//! What needs the host's privilege, all of it done for an ADD: the volume
//! root's checks, its reserve, and its two idmapped mounts. One thread does
//! this ([`Host`]), made before the server drops its capabilities; it runs no
//! request and acts as no file's owner.
mod checks;
mod ids;
mod mounts;
mod reserve;

use crate::identity::Window;
use std::{
    io,
    os::fd::OwnedFd,
    path::PathBuf,
    sync::mpsc,
    thread,
};

/// A volume's two directories, as the server serves them.
pub(crate) struct Mounts {
    pub(crate) tree: OwnedFd,
    pub(crate) private: OwnedFd,
}

struct Job {
    root: PathBuf,
    answer: mpsc::SyncSender<io::Result<Mounts>>,
}

/// The way to the privileged thread.
#[derive(Clone)]
pub(crate) struct Host {
    jobs: mpsc::Sender<Job>,
}

impl Host {
    /// Check the host once and start the thread, which keeps the capabilities
    /// of the caller: call this before they are dropped.
    pub(crate) fn start(window: Window) -> io::Result<Self> {
        mounts::require_util_linux()?;
        ids::require_free(window.base(), window.count())?;
        let (jobs, taken) = mpsc::channel::<Job>();
        thread::Builder::new()
            .name("glidenfs-host".into())
            .spawn(move || {
                for job in taken {
                    each(window, job);
                }
            })?;
        Ok(Self { jobs })
    }

    /// The mounts of the volume at `root`. Slow: an ext4 remount and two
    /// runs of `mount`.
    pub(crate) fn mounts(&self, root: PathBuf) -> io::Result<Mounts> {
        let (answer, answered) = mpsc::sync_channel(1);
        let gone = || io::Error::other("the host thread is gone");
        self.jobs
            .send(Job { root, answer })
            .map_err(|_gone| gone())?;
        answered.recv().map_err(|_gone| gone())?
    }
}

/// One job on a thread of its own, so that a slow disk holds up no other ADD.
/// It inherits this thread's capabilities.
fn each(window: Window, job: Job) {
    let answer = job.answer.clone();
    let started = thread::Builder::new()
        .name("glidenfs-add".into())
        .spawn(move || {
            // The asker is gone only with the server.
            job.answer.send(volume(window, &job.root)).ok();
        });
    if let Err(e) = started {
        answer.send(Err(e)).ok();
    }
}

fn volume(window: Window, root: &std::path::Path) -> io::Result<Mounts> {
    checks::volume_root(root)?;
    // The reserve first: a volume refused for it gets no mount.
    reserve::give(root, window.private_host())?;
    let [tree, private] = mounts::idmapped(
        window.base(),
        window.count(),
        [&root.join("v000"), &root.join("private")],
    )?;
    Ok(Mounts { tree, private })
}

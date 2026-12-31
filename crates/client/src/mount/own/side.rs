//! The mount as the link's thread has it. That thread alone gives lent folders
//! back, and the server may put any call off until one is: so it holds no
//! [`Mount`] and no client that can call, only what never waits for the server.
use super::{Asks, Looking, Mount};
use crate::{mount::Served, nfs, owner::Owner, platform::Platform, pool};
use glidenfs_kernels::ownership::GrantId;
use std::{
    collections::HashMap,
    io,
    path::PathBuf,
    sync::{Arc, Mutex, Weak, atomic::AtomicBool},
};

/// What the link holds. It must not keep the mount alive.
pub(super) struct Lent(Weak<Mount>);

impl Lent {
    pub(super) fn new(mount: &Arc<Mount>) -> Self {
        Self(Arc::downgrade(mount))
    }

    /// None: the mount is gone.
    pub(super) fn side(&self) -> Option<Side> {
        self.0.upgrade().map(|mount| Side { mount })
    }
}

/// The mount, as far as it never waits for the server.
pub(super) struct Side {
    mount: Arc<Mount>,
}

impl Side {
    pub(super) fn owner(&self) -> &Arc<Owner> {
        &self.mount.owner
    }

    /// The NFS client's records.
    pub(super) fn client(&self) -> nfs::Books<'_> {
        self.mount.client.books()
    }

    pub(super) fn opens(&self) -> &Mutex<HashMap<u64, Served>> {
        &self.mount.opens
    }

    pub(super) fn making(&self) -> &AtomicBool {
        &self.mount.making
    }

    pub(super) fn looking(&self) -> &Mutex<Option<Looking>> {
        &self.mount.looking
    }

    pub(super) fn asked(&self) -> &Mutex<Asks> {
        &self.mount.asked
    }

    pub(super) fn platform(&self) -> Option<&(Platform, bool, PathBuf)> {
        self.mount.platform.get()
    }

    /// The server says what it told to wait may be asked again.
    pub(super) fn proceed(&self) {
        if let Some(later) = self.mount.later.get() {
            later.proceed();
        }
    }

    /// Say `number` drained once every write of the mount is answered, waited
    /// for on a thread of the pool. None: there are no pages yet.
    pub(super) fn give_after_writes(&self, number: GrantId) -> Option<io::Result<()>> {
        let pages = self.mount.pages.get()?;
        Some(pages.give_after_writes(&self.mount.owner, &self.mount.client, number))
    }

    /// The one way to the whole mount: run `job` on a thread of the pool,
    /// where it may call the server. The link's thread does not wait for it
    /// without a limit.
    pub(super) fn apart(&self, job: impl FnOnce(Arc<Mount>) + Send + 'static) -> io::Result<()> {
        let mount = Arc::clone(&self.mount);
        pool::pool()?.run(move || job(mount));
        Ok(())
    }
}

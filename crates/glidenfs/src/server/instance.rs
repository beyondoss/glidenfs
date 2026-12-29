//! The slow halves of one volume's life, each on a thread of its own so that
//! no volume's disk holds up another's: opening an instance and closing one.
use super::{
    protocol::{Add, Folder},
    setup::{self, Flags, Opening},
};
use crate::{
    export::Export,
    identity::Owned,
    report::report,
    rpc,
    volume::{Shares, Token, VolumeRoot},
};
use glidenfs_kernels::identity::Window;
use std::{ffi::OsString, io, os::fd::OwnedFd, sync::Arc, thread, time::Duration};

/// How long a close waits between looks at what still holds the instance.
const WAIT: Duration = Duration::from_millis(10);
/// How long [`rpc::Served::closed_within`] is asked to wait at a time.
const CLOSING: Duration = Duration::from_secs(1);

/// Where one volume's directories are.
pub(super) enum Source {
    /// The two idmapped mounts `glidenfs add` sent, kept for as long as the
    /// volume is, so that reopening it takes no privilege.
    Mounts {
        tree: OwnedFd,
        private: OwnedFd,
        /// The file system both are on: this volume's alone.
        dev: u64,
        /// The identity settings, as words of the `ADD` line.
        settings: String,
        window: Window,
    },
    /// Its path, unconfined: the fixture alone.
    #[cfg(any(test, feature = "fixture"))]
    Path,
}

impl Source {
    /// The device of the volume's file system, when it came as descriptors.
    pub(super) fn dev(&self) -> Option<u64> {
        match self {
            Self::Mounts { dev, .. } => Some(*dev),
            #[cfg(any(test, feature = "fixture"))]
            Self::Path => None,
        }
    }

    pub(super) fn root(&self, _path: &str) -> io::Result<VolumeRoot> {
        match self {
            Self::Mounts {
                tree,
                private,
                settings,
                window,
                ..
            } => {
                let mut root = VolumeRoot::within(tree, private)?;
                let owned: Owned =
                    super::owned::Settings::parse(settings)?.owned(window.count())?;
                root.owned = Some(owned);
                Ok(root)
            }
            #[cfg(any(test, feature = "fixture"))]
            Self::Path => VolumeRoot::open(std::path::Path::new(_path)),
        }
    }
}

/// What a volume was added with: the same for every instance of it.
pub(super) struct Spec {
    pub(super) root: String,
    pub(super) grant: String,
    pub(super) folder: Folder,
    pub(super) source: Source,
}

impl Spec {
    /// Whether `add` asks for what this volume already is.
    pub(super) fn same(&self, add: &Add) -> bool {
        self.root == add.root && self.grant == add.grant && self.folder == add.folder
    }

    /// The four words of its group.
    pub(super) fn words(&self, (address, port): super::protocol::Name) -> [OsString; 4] {
        [
            address.to_string().into(),
            port.to_string().into(),
            self.root.clone().into(),
            self.grant.clone().into(),
        ]
    }
}

/// An instance that serves nothing yet.
pub(super) struct Opened {
    pub(super) export: Arc<Export>,
    pub(super) access: super::access::Access,
    /// Its server identity, when it recovers.
    pub(super) identity: Option<[u8; 18]>,
}

/// Open an instance of the volume `spec` names.
pub(super) fn open(
    flags: &Flags,
    spec: &Spec,
    words: &[OsString; 4],
    shares: Shares,
    restored: bool,
    saved: Option<Token>,
) -> io::Result<Opened> {
    #[cfg(feature = "fixture")]
    super::fault::at_open(&spec.root)?;
    let group = setup::group(flags, words)?;
    let opening = Opening {
        flags,
        access: &group.access,
        restored,
        saved: saved.as_ref(),
    };
    let (export, identity) = setup::open(&opening, spec.source.root(&spec.root)?, shares)?;
    Ok(Opened {
        export,
        identity,
        access: group.access,
    })
}

/// An instance on the loop.
pub(super) struct Serving {
    pub(super) listening: rpc::Listening,
    pub(super) served: rpc::Served,
    pub(super) export: Arc<Export>,
    /// Who the listener admits, and what it counts.
    pub(super) gate: Arc<super::gate::Gate>,
}

/// What a close left.
pub(super) struct Closed {
    /// Nothing ran and everything it had was written.
    pub(super) drained: bool,
    pub(super) saved: Option<Token>,
}

/// Stop taking connections, end those there are, drain and save, and return
/// once nothing holds the instance, so that its lock on the volume is free.
pub(super) fn close(serving: Serving, port: u16) -> Closed {
    let Serving {
        listening,
        served,
        export,
        gate,
    } = serving;
    drop(gate);
    drop(listening);
    served.close();
    // A disk that does not answer holds this thread, asleep, and the volume's
    // tree lock: its stop is given up elsewhere (`volumes`), which keeps the
    // folder refused until this returns.
    while !served.closed_within(CLOSING) {}
    drop(served);
    let drained = export.drain();
    if let Err(e) = &drained {
        report(format_args!("export {port}: {e}"));
    }
    // A fenced instance drains nothing and says so here, not above.
    let drained = drained.is_ok() && !export.fence.down();
    // Failing to save costs the next instance a grace period.
    let saved = export.save().unwrap_or_else(|e| {
        report(format_args!("export {port}: state not saved: {e}"));
        None
    });
    release(export);
    Closed { drained, saved }
}

/// Wait for whoever else holds `export`, then drop it and its volume here, so
/// that the lock on the tree is free when this returns. A count that reads
/// zero is not enough: the last holder may still be inside the drop.
pub(super) fn release(export: Arc<Export>) {
    let export = sole(export);
    let volume = Arc::clone(&export.volume);
    drop(export);
    drop(sole(volume));
}

/// `held`, once nothing else holds it. A holder that stays is looked for less
/// and less often.
fn sole<T>(mut held: Arc<T>) -> T {
    let mut wait = WAIT;
    loop {
        match Arc::try_unwrap(held) {
            Ok(value) => return value,
            Err(shared) => held = shared,
        }
        thread::sleep(wait);
        wait = wait.saturating_mul(2).min(CLOSING);
    }
}

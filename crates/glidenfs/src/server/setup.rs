//! The command line, checked, and the exports built from it.
#[cfg(feature = "fixture")]
use super::access::Peers;
use super::{
    Export, Serving,
    access::{Access, attested, tenant_path},
    admission, run_listeners, usage,
};
use crate::export::Start;
use crate::volume::Token;
use crate::{rpc, volume::VolumeRoot};
use std::{
    ffi::OsString,
    fs::File,
    io,
    net::{Ipv4Addr, TcpListener},
    os::fd::OwnedFd,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

/// One `ADDRESS PORT VOLUME_ROOT GRANT` group that has passed every check the
/// command line alone allows.
pub(crate) struct Group<'a> {
    /// The four words, as given: what an export's own process is started with.
    pub(crate) words: &'a [OsString],
    pub(crate) port: u16,
    pub(crate) root: &'a Path,
    bind: Ipv4Addr,
    access: Access,
}

impl Group<'_> {
    pub(crate) fn address(&self) -> (Ipv4Addr, u16) {
        (self.bind, self.port)
    }
}

/// Every group of a command line: `least` to 256 of them, each with a grant, a
/// tenant address and a root that neither nests with nor equals another's.
///
/// `handed` names the groups whose volume root another program checked and
/// handed over as descriptors: their paths are not looked at here.
pub(crate) fn groups<'a>(
    flags: &Flags,
    args: &'a [OsString],
    handed: &dyn Fn((Ipv4Addr, u16)) -> bool,
    least: usize,
) -> io::Result<Vec<Group<'a>>> {
    let count = args.len() / 4;
    if !args.len().is_multiple_of(4)
        || !(least..=glidenfs_kernels::descriptors::MAX_EXPORTS).contains(&count)
    {
        return Err(usage());
    }
    let mut groups = Vec::with_capacity(count);
    #[cfg(any(test, feature = "fixture"))]
    let mut roots: Vec<std::path::PathBuf> = Vec::with_capacity(count);
    for words in args.chunks(4) {
        let group = group(flags, words, count)?;
        if handed(group.address()) {
            groups.push(group);
            continue;
        }
        #[cfg(not(any(test, feature = "fixture")))]
        return Err(super::handed_only());
        #[cfg(any(test, feature = "fixture"))]
        {
            if !group.root.join("v000").is_dir() {
                return Err(usage());
            }
            let data = group.root.join("v000").canonicalize()?;
            if roots
                .iter()
                .any(|other| data.starts_with(other) || other.starts_with(&data))
            {
                return Err(usage());
            }
            roots.push(data);
            groups.push(group);
        }
    }
    Ok(groups)
}

/// One group of a command line that names `exports` of them.
pub(crate) fn group<'a>(
    flags: &Flags,
    words: &'a [OsString],
    exports: usize,
) -> io::Result<Group<'a>> {
    let [address, port, root, grant] = words else {
        return Err(usage());
    };
    let address = address.to_str().ok_or_else(usage)?;
    let grant = grant.to_str().ok_or_else(usage)?;
    let (bind, access) = access(flags, exports, address, grant)?;
    let root = Path::new(root);
    let port = port
        .to_str()
        .and_then(|p| p.parse().ok())
        .filter(|&p| p >= 1024)
        .ok_or_else(usage)?;
    Ok(Group {
        words,
        port,
        root,
        bind,
        access,
    })
}

/// The bind address and admission mode of one group of a command line that
/// names `exports` of them.
fn access(
    flags: &Flags,
    #[cfg_attr(not(feature = "fixture"), allow(unused_variables))] exports: usize,
    address: &str,
    grant: &str,
) -> io::Result<(Ipv4Addr, Access)> {
    Ok(match flags.attestation {
        true => {
            let bind = tenant_path(address)?;
            (bind, Access::Attested(attested(bind, grant)?))
        }
        #[cfg(feature = "fixture")]
        false => {
            // Only the disposable, restricted QEMU fixture binds the guest interface.
            let guest = exports == 1 && Path::new("/run/glidenfs-fixture").is_file();
            let local = if guest {
                Ipv4Addr::new(10, 0, 2, 15)
            } else {
                Ipv4Addr::LOCALHOST
            };
            if tenant_path(address)? != local {
                return Err(usage());
            }
            let peers = Peers::fixture(guest, flags.recovery, grant)?;
            (local, Access::Fixture(peers))
        }
        #[cfg(not(feature = "fixture"))]
        false => return Err(usage()),
    })
}

/// The leading flags of the command line, in their fixed order.
pub(crate) struct Flags {
    recovery: bool,
    attestation: bool,
    /// Folders may be lent to owners (`owner`).
    owners: bool,
}

impl Flags {
    /// The flags and the remaining `ADDRESS PORT VOLUME_ROOT GRANT` groups.
    pub(crate) fn parse(args: &[OsString]) -> io::Result<(Self, &[OsString])> {
        let (recovery, args) = match args {
            [flag, rest @ ..] if flag == "--recovery" => (true, rest),
            _ => (false, args),
        };
        let (attestation, args) = match args {
            [flag, rest @ ..] if flag == "--attested" => (true, rest),
            _ => (false, args),
        };
        // Only an export with recovery can lend folders: the table of what is
        // lent must survive a restart.
        let (owners, args) = match args {
            [flag, rest @ ..] if recovery && flag == "--owners" => (true, rest),
            _ => (false, args),
        };
        let flags = Self {
            recovery,
            attestation,
            owners,
        };
        Ok((flags, args))
    }
}

/// The listeners built so far, and the cross-export state each new group is
/// checked against. A process that serves one export of many sizes its shares
/// as one of `exports`, exactly as a process serving all of them would.
pub(crate) struct Setup<'a> {
    flags: &'a Flags,
    exports: usize,
    /// Connections this export and its neighbours share.
    connections: usize,
    pools: crate::volume::Pools,
    listeners: Vec<(TcpListener, Arc<Export>, Access)>,
    /// The folder is a restored copy: its client records go before it is read.
    restored: bool,
    /// Readable once the server is told to stop.
    woken: Option<OwnedFd>,
    identities: std::collections::HashSet<[u8; 18]>,
}

impl<'a> Setup<'a> {
    pub(crate) fn new(flags: &'a Flags, exports: usize) -> io::Result<Self> {
        // The process's own descriptor limit, divided as for `exports`.
        let plan = crate::descriptors::plan(exports)?;
        Ok(Self {
            flags,
            exports,
            connections: plan.connections,
            pools: crate::volume::Pools::new(exports, &plan)?,
            listeners: Vec::new(),
            restored: false,
            woken: None,
            identities: std::collections::HashSet::new(),
        })
    }

    /// The first export, when it is served.
    pub(crate) fn export(&self) -> Option<Arc<Export>> {
        self.listeners.first().map(|l| Arc::clone(&l.1))
    }

    /// The server identity of a recovering export, when this process has one.
    pub(crate) fn identity(&self) -> Option<[u8; 18]> {
        self.identities.iter().next().copied()
    }

    /// Have the listeners wake on `told` instead of at their next turn.
    pub(crate) fn wake_on(&mut self, told: OwnedFd) {
        self.woken = Some(told);
    }

    /// Every folder added from now on is a restored copy.
    pub(crate) fn restored(&mut self) {
        self.restored = true;
    }

    /// Attach one group's export and take its listener from `listen`.
    pub(crate) fn add(
        &mut self,
        group: Group<'_>,
        root: VolumeRoot,
        saved: Option<&Token>,
        listen: impl FnOnce() -> io::Result<TcpListener>,
    ) -> io::Result<()> {
        let locked = crate::volume::LockedRoot::lock(root.tree)?;
        if self.restored {
            // Under the lock: no other server is writing them.
            crate::volume::discard_records(&root.private)?;
        }
        let settings = (root.opener, root.owned);
        let export = self.attach(locked, settings, &root.private, &group, saved)?;
        self.listeners.push((listen()?, export, group.access));
        Ok(())
    }

    /// Serve every listener until `stop`. `ready` is called once all of them
    /// run, and `beat` by each accept loop on every turn.
    pub(crate) fn run(
        self,
        stop: &AtomicBool,
        ready: &dyn Fn() -> io::Result<()>,
        beat: &(dyn Fn() + Sync),
    ) -> io::Result<()> {
        let shape = crate::pool::Shape {
            total: self.connections,
            ..admission::CONNECTIONS
        };
        let pool = crate::pool::Pool::new(shape, self.exports)?;
        let Setup {
            exports,
            listeners,
            woken,
            ..
        } = self;
        let serving = Serving {
            stop,
            pool: &pool,
            threads: rpc::workers::per_export(exports),
            beat,
            woken: woken.as_ref(),
        };
        run_listeners(listeners, &serving, ready)
    }

    /// Attach the volume and its sessions for the next listener.
    fn attach(
        &mut self,
        locked: crate::volume::LockedRoot,
        (opener, owned): (
            Option<crate::volume::Opener>,
            Option<crate::identity::Owned>,
        ),
        private: &File,
        group: &Group<'_>,
        saved: Option<&Token>,
    ) -> io::Result<Arc<Export>> {
        let shares = self.pools.share(self.listeners.len())?;
        let mut volume = crate::volume::Volume::attach(
            locked,
            private,
            self.exports,
            self.flags.recovery,
            shares,
        )?;
        if let Some(opener) = opener {
            volume.use_opener(opener);
        }
        // Before the recovery records, which are compared under the policy.
        if let Some(owned) = owned {
            volume.serve_as(owned);
        }
        // A saved state and the client records are compared under the flavors
        // the export takes: AUTH_SYS alone.
        let security = "None";
        let members = group.access.members();
        let owner = if self.flags.recovery {
            let owner = volume.configure_recovery(security.as_bytes())?;
            if !self.identities.insert(owner) {
                return Err(io::Error::other("duplicate export identity"));
            }
            Some(owner)
        } else {
            None
        };
        let start = Start {
            // A restored copy takes up nothing its original saved.
            token: saved.filter(|_| !self.restored),
            security: security.as_bytes(),
            members: &members,
        };
        let mut export = Export::new(volume, Export::replay_bytes(self.exports), start)?;
        export.owner = owner.unwrap_or(export.owner);
        if self.flags.owners {
            export.lend()?;
        }
        Ok(Arc::new(export))
    }
}

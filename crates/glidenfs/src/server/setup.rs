//! The command line, checked, and the exports built from it.
#[cfg(feature = "fixture")]
use super::access::Peers;
#[cfg(feature = "krb5i")]
use super::control;
use super::{
    Caller, Export, Serving,
    access::{Access, attested, tenant_path},
    admission, revocation, run_listeners, usage,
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
    scope: Vec<u8>,
    grant: &'a str,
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
    flags: &Flags<'_>,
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
    flags: &Flags<'_>,
    words: &'a [OsString],
    exports: usize,
) -> io::Result<Group<'a>> {
    let [address, port, root, grant] = words else {
        return Err(usage());
    };
    let address = address.to_str().ok_or_else(usage)?;
    let grant = grant.to_str().ok_or_else(usage)?;
    let (bind, access, scope) = access(flags, exports, address, grant)?;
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
        scope,
        grant,
    })
}

/// The bind address, admission mode and recovery scope of one group of a
/// command line that names `exports` of them.
fn access(
    flags: &Flags<'_>,
    #[cfg_attr(not(feature = "fixture"), allow(unused_variables))] exports: usize,
    address: &str,
    grant: &str,
) -> io::Result<(Ipv4Addr, Access, Vec<u8>)> {
    Ok(match flags.service {
        Some(name) => (
            tenant_path(address)?,
            Access::Principals,
            [b"krb5i\0", name.as_bytes(), b"\0", grant.as_bytes()].concat(),
        ),
        None if flags.attestation => {
            let bind = tenant_path(address)?;
            let access = Access::Attested(attested(bind, grant)?);
            (bind, access, [b"attested\0", grant.as_bytes()].concat())
        }
        #[cfg(feature = "fixture")]
        None => {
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
            (local, Access::Fixture(peers), b"trusted fixture".to_vec())
        }
        #[cfg(not(feature = "fixture"))]
        None => return Err(usage()),
    })
}

/// The leading flags of the command line, in their fixed order.
pub(crate) struct Flags<'a> {
    recovery: bool,
    service: Option<&'a str>,
    attestation: bool,
    /// Folders may be lent to owners (`owner`).
    owners: bool,
    #[cfg(feature = "krb5i")]
    services: glidenfs_kernels::admission::Services,
    #[cfg(feature = "krb5i")]
    controlled: bool,
}

impl<'a> Flags<'a> {
    pub(crate) fn kerberos(&self) -> bool {
        self.service.is_some()
    }

    /// A launcher owns a pipe on stdin that can revoke exports.
    pub(crate) fn controlled(&self) -> bool {
        #[cfg(feature = "krb5i")]
        return self.controlled;
        #[cfg(not(feature = "krb5i"))]
        false
    }

    /// The flags and the remaining `ADDRESS PORT VOLUME_ROOT GRANT` groups.
    pub(crate) fn parse(args: &'a [OsString]) -> io::Result<(Self, &'a [OsString])> {
        let (recovery, args) = match args {
            [flag, rest @ ..] if flag == "--recovery" => (true, rest),
            _ => (false, args),
        };
        #[cfg(feature = "krb5i")]
        let (service, args) = match args {
            [flag, service, rest @ ..] if flag == "--krb5i" => {
                (Some(service.to_str().ok_or_else(usage)?), rest)
            }
            _ => (None, args),
        };
        #[cfg(not(feature = "krb5i"))]
        let service: Option<&str> = None;
        let (attestation, args) = match args {
            [flag, rest @ ..] if service.is_none() && flag == "--attested" => (true, rest),
            _ => (false, args),
        };
        // Only an AUTH_SYS export with recovery can lend folders: the table of
        // what is lent must survive a restart.
        let (owners, args) = match args {
            [flag, rest @ ..] if recovery && service.is_none() && flag == "--owners" => {
                (true, rest)
            }
            _ => (false, args),
        };
        // Optional: which Kerberos services every export accepts. Default
        // krb5i and krb5p (RFC 2203 §5; krb5 answers WRONGSEC).
        #[cfg(feature = "krb5i")]
        let (services, args) = match args {
            [flag, list, rest @ ..] if service.is_some() && flag == "--krb5-services" => {
                (parse_services(list.to_str().ok_or_else(usage)?)?, rest)
            }
            _ => (glidenfs_kernels::admission::Services::standard(), args),
        };
        #[cfg(feature = "krb5i")]
        let (controlled, args) = match args {
            [control, rest @ ..] if service.is_some() && control == "--control-stdin" => {
                (true, rest)
            }
            _ => (false, args),
        };
        let flags = Self {
            recovery,
            service,
            attestation,
            owners,
            #[cfg(feature = "krb5i")]
            services,
            #[cfg(feature = "krb5i")]
            controlled,
        };
        Ok((flags, args))
    }
}

/// The listeners built so far, and the cross-export state each new group is
/// checked against. A process that serves one export of many sizes its shares
/// as one of `exports`, exactly as a process serving all of them would.
pub(crate) struct Setup<'a> {
    flags: &'a Flags<'a>,
    exports: usize,
    /// Connections this export and its neighbours share.
    connections: usize,
    pools: crate::volume::Pools,
    listeners: Vec<(TcpListener, Option<Arc<Export>>, Access)>,
    #[cfg(feature = "krb5i")]
    grants: Vec<control::Target>,
    retired: Vec<crate::volume::LockedRoot>,
    /// The folder is a restored copy: its client records go before it is read.
    restored: bool,
    /// Readable once the server is told to stop.
    woken: Option<OwnedFd>,
    identities: std::collections::HashSet<[u8; 18]>,
}

impl<'a> Setup<'a> {
    pub(crate) fn new(flags: &'a Flags<'a>, exports: usize) -> io::Result<Self> {
        // The process's own descriptor limit, divided as for `exports`.
        let plan = crate::descriptors::plan(exports)?;
        Ok(Self {
            flags,
            exports,
            connections: plan.connections,
            pools: crate::volume::Pools::new(exports, &plan)?,
            listeners: Vec::new(),
            #[cfg(feature = "krb5i")]
            grants: Vec::new(),
            retired: Vec::new(),
            restored: false,
            woken: None,
            identities: std::collections::HashSet::new(),
        })
    }

    /// The first export, when it is served and not revoked.
    pub(crate) fn export(&self) -> Option<Arc<Export>> {
        self.listeners.first()?.1.clone()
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
        let state = revocation::Directory::of(&root.private)?;
        // Check under the export lock, including unsigned restarts. Retired
        // volumes never consume keys, GSS contexts or sessions.
        let export = if state.revoked()? {
            self.retired.push(locked);
            None
        } else {
            Some(self.attach(locked, root.opener, &root.private, &group, saved)?)
        };
        #[cfg(feature = "krb5i")]
        if self.flags.controlled() {
            // A controller gets the same durable cutoff regardless of
            // whether the server also supports reclaiming open files.
            if root.confined {
                state.require_private()?;
            } else {
                state.require_local_volume()?;
            }
            self.grants.push(control::Target {
                port: group.port,
                export: export.clone(),
                directory: state,
            });
        }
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
        // Retired volumes keep their export lock until every listener has ended.
        let Setup {
            #[cfg(feature = "krb5i")]
            flags,
            exports,
            listeners,
            #[cfg(feature = "krb5i")]
            grants,
            retired,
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
        #[cfg(feature = "krb5i")]
        let caller = if flags.controlled() {
            Caller::Kept
        } else {
            Caller::Serves
        };
        #[cfg(not(feature = "krb5i"))]
        let caller = Caller::Serves;
        let served = run_listeners(listeners, &serving, caller, &|| {
            ready()?;
            #[cfg(feature = "krb5i")]
            if flags.controlled() {
                control::run(&grants, stop)?;
            }
            Ok(())
        });
        // A revoked export is drained too: its stop promises synced data.
        let result = retired.iter().try_for_each(crate::volume::LockedRoot::sync);
        served.and(result)
    }

    /// Attach the volume and its sessions for the next listener.
    fn attach(
        &mut self,
        locked: crate::volume::LockedRoot,
        opener: Option<crate::volume::Opener>,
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
        #[cfg(feature = "krb5i")]
        if self.flags.service.is_some() {
            volume.advertise_protected();
        }
        let owner = if self.flags.recovery {
            let owner = volume.configure_recovery(&group.scope)?;
            if !self.identities.insert(owner) {
                return Err(io::Error::other("duplicate export identity"));
            }
            Some(owner)
        } else {
            None
        };
        #[cfg_attr(not(feature = "krb5i"), allow(unused_mut))]
        // A saved state is compared under the flavors the export takes.
        #[cfg(feature = "krb5i")]
        let security = format!("{:?} {:?}", self.flags.service, self.flags.services);
        #[cfg(not(feature = "krb5i"))]
        let security = format!("{:?}", self.flags.service);
        let start = Start {
            // A restored copy takes up nothing its original saved.
            token: saved.filter(|_| !self.restored),
            security: security.as_bytes(),
            admitted: &|who| group.access.still_admits(who),
        };
        let mut export = Export::new(volume, Export::replay_bytes(self.exports), start)?;
        export.owner = owner.unwrap_or(export.owner);
        #[cfg(feature = "krb5i")]
        if let Some(name) = self.flags.service {
            // The GSS library reads the keytab itself, and this thread may
            // still be the private files' owner.
            export.integrity = Some(crate::identity::as_server(|| {
                rpc::krb5i::Acceptor::new(name, group.grant)?.accept(self.flags.services)
            })?);
        }
        #[cfg(not(feature = "krb5i"))]
        let _ = group.grant;
        if self.flags.owners {
            export.lend()?;
        }
        Ok(Arc::new(export))
    }
}

/// `krb5`, `krb5i` and `krb5p`, comma separated, each at most once.
#[cfg(feature = "krb5i")]
fn parse_services(list: &str) -> io::Result<glidenfs_kernels::admission::Services> {
    let mut services = glidenfs_kernels::admission::Services {
        none: false,
        integrity: false,
        privacy: false,
    };
    for name in list.split(',') {
        let slot = match name {
            "krb5" => &mut services.none,
            "krb5i" => &mut services.integrity,
            "krb5p" => &mut services.privacy,
            _ => return Err(usage()),
        };
        if std::mem::replace(slot, true) {
            return Err(usage());
        }
    }
    Ok(services)
}

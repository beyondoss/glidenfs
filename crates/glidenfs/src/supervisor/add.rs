//! Making an export: from the command line at start, or from a launcher's
//! `ADD` while the server runs.
use super::{
    Supervisor,
    cgroup::Limits,
    handed::{Handed, Volume},
    launcher::{Add, Folder, Refusal},
    tenant::{Identity, Tenant},
};
#[cfg(any(test, feature = "fixture"))]
use crate::server::revocation::Directory;
use crate::{
    report::report,
    server::{self, Flags, owned::Settings, say},
};
use std::{
    ffi::OsString,
    io,
    net::{Ipv4Addr, TcpListener},
    os::fd::OwnedFd,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

/// How long a listener address may stay taken by the processes of a
/// supervisor that just died.
const BIND_WAIT: Duration = Duration::from_secs(5);

/// What every export of this server is started with.
pub(super) struct Terms {
    /// The server's flags, as given.
    pub(super) flags: Vec<OsString>,
    pub(super) limits: Option<Limits>,
    /// The exports each process is sized as one of.
    pub(super) slots: usize,
    /// A launcher drives the server.
    pub(super) launched: bool,
}

impl Terms {
    /// One checked group on its bound `listener`. `handed` is what was passed
    /// in for its folder; without it only a fixture build serves.
    pub(super) fn tenant(
        &self,
        flags: &Flags<'_>,
        group: &server::Group<'_>,
        handed: Option<Handed>,
        restored: bool,
        listener: TcpListener,
    ) -> io::Result<Tenant> {
        let mut asked_with = vec![
            group.root.into(),
            group.words.last().cloned().unwrap_or_default(),
        ];
        let (mut volume, data) = match handed {
            Some(handed) => {
                let settings = handed.settings.to_str().ok_or_else(server::usage)?;
                if flags.kerberos() && !Settings::parse(settings)?.forces_identity() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "a Kerberos export needs identity=UID:GID[:GID,...]",
                    ));
                }
                asked_with.push(handed.settings.clone());
                (Volume::Handed(handed), group.root.join("v000"))
            }
            #[cfg(any(test, feature = "fixture"))]
            None => (
                Volume::Path(Directory::open(group.root)?),
                group.root.join("v000").canonicalize()?,
            ),
            #[cfg(not(any(test, feature = "fixture")))]
            None => return Err(server::handed_only()),
        };
        let mut argv = vec![OsString::from(self.slots.to_string())];
        argv.extend_from_slice(&self.flags);
        argv.extend_from_slice(group.words);
        let cell = self
            .limits
            .as_ref()
            .map(|limits| match volume.handed() {
                Some(handed) => limits.claimed(&handed.cgroup),
                None => limits.cell(group.address()),
            })
            .transpose()?;
        if let Some(handed) = volume.handed_mut() {
            // Each export's process is set up for `slots` exports.
            let lanes = glidenfs_kernels::handle::lanes_of(self.slots);
            if let Some(limits) = &self.limits {
                limits.opener(&handed.cgroup, lanes)?;
            }
            handed.start_lanes(lanes)?;
        }
        let identity = Identity {
            name: group.address(),
            asked_with,
            data,
            restored,
        };
        Tenant::new(identity, self.launched, argv, listener, volume, cell)
    }
}

/// Bind, waiting out an address the last supervisor's processes still hold.
pub(super) fn bind_at_start(address: (Ipv4Addr, u16)) -> io::Result<TcpListener> {
    let end = Instant::now() + BIND_WAIT;
    loop {
        match TcpListener::bind(address) {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && Instant::now() < end => {
                thread::sleep(super::TURN);
            }
            bound => return bound,
        }
    }
}

impl Supervisor {
    /// `ADD`: start one more export, or say why not. Repeating one that runs
    /// repeats its `READY`. An `Err` is the launcher's pipe.
    pub(super) fn add(&mut self, add: Add, fds: Vec<OwnedFd>) -> io::Result<()> {
        let name = add.name;
        let settings = match &add.folder {
            Folder::Handed(settings) => Some(OsString::from(settings)),
            #[cfg(any(test, feature = "fixture"))]
            Folder::Direct => None,
        };
        let mut asked_with: Vec<OsString> = vec![add.root.clone().into(), add.grant.clone().into()];
        asked_with.extend(settings.clone());
        if let Some(tenant) = self.tenants.iter().find(|t| t.name == name) {
            return if tenant.state.stopping {
                Refusal::Stopping.say(name)
            } else if tenant.asked_with != asked_with {
                Refusal::Exists.say(name)
            } else if tenant.state.served {
                say(format_args!("READY {} {}", name.0, name.1))
            } else {
                Ok(())
            };
        }
        if self.tenants.len() >= self.terms.slots {
            return Refusal::Full.say(name);
        }
        match self.admit(&add, settings, fds) {
            Ok(tenant) => {
                self.tenants.push(tenant);
                Ok(())
            }
            Err((refusal, e)) => {
                report(format_args!("export {}: not added: {e}", name.1));
                refusal.say(name)
            }
        }
    }

    /// The checks of the command line, for one export among those that run.
    fn admit(
        &self,
        add: &Add,
        settings: Option<OsString>,
        fds: Vec<OwnedFd>,
    ) -> Result<Tenant, (Refusal, io::Error)> {
        let invalid = |e| (Refusal::Invalid, e);
        let handed = settings
            .map(|settings| Handed::of(fds, settings).map_err(invalid))
            .transpose()?;
        let (flags, _) = Flags::parse(&self.terms.flags).map_err(invalid)?;
        let (address, port) = add.name;
        let words = [
            OsString::from(address.to_string()),
            OsString::from(port.to_string()),
            add.root.clone().into(),
            add.grant.clone().into(),
        ];
        let group = server::group(&flags, &words, self.terms.slots).map_err(invalid)?;
        let root = PathBuf::from(&add.root);
        let data = match handed {
            Some(_) => root.join("v000"),
            #[cfg(any(test, feature = "fixture"))]
            None => root.join("v000").canonicalize().map_err(invalid)?,
            #[cfg(not(any(test, feature = "fixture")))]
            None => return Err(invalid(server::handed_only())),
        };
        if self
            .tenants
            .iter()
            .any(|t| data.starts_with(&t.data) || t.data.starts_with(&data))
        {
            return Err((
                Refusal::Exists,
                crate::invalid("another export serves this folder"),
            ));
        }
        #[cfg(any(test, feature = "fixture"))]
        if handed.is_none() {
            let marker = Directory::open(&root).map_err(invalid)?;
            if marker.revoked().map_err(invalid)? {
                return Err((Refusal::Revoked, io::Error::other("it is revoked")));
            }
        }
        // The address is free or it is not: a running server does not wait.
        let listener = TcpListener::bind(add.name).map_err(|e| (Refusal::Listen, e))?;
        self.terms
            .tenant(&flags, &group, handed, add.restored, listener)
            .map_err(invalid)
    }
}

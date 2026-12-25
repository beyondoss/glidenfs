//! Making an export: from the command line at start, or from a launcher's
//! `ADD` while the server runs.
use super::{
    Supervisor,
    cgroup::Limits,
    handed::{Handed, Volume},
    launcher::{Add, Folder, Name, Refusal},
    tenant::{Identity, Tenant},
};
use crate::server::child::RESUME;
#[cfg(any(test, feature = "fixture"))]
use crate::server::revocation::Directory;
use crate::{
    report::report,
    server::{self, Flags, owned::Settings, say},
};
use glidenfs_kernels::supervise::Phase;
use std::{
    ffi::OsString,
    io,
    net::{Ipv4Addr, SocketAddr, TcpListener},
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
    /// The most exports at once.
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
        resume: Option<blake3::Hash>,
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
        // Only a first process can take it up: it removes the file.
        let mut argv: Vec<OsString> = resume
            .iter()
            .flat_map(|token| [RESUME.into(), token.to_string().into()])
            .collect();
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
            // Each export has a helper of its own, with every lane.
            let lanes = glidenfs_kernels::handle::lanes_of(1);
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

/// The launcher's socket is this export's only if it listens on exactly its
/// address: any other would serve the folder to another tenant's clients.
fn owned_listener(name: (Ipv4Addr, u16), fds: Vec<OwnedFd>) -> io::Result<TcpListener> {
    let [fd]: [OwnedFd; 1] = fds
        .try_into()
        .map_err(|_: Vec<OwnedFd>| crate::invalid("LISTEN takes one descriptor"))?;
    let listening = rustix::net::sockopt::socket_acceptconn(&fd)?;
    let listener = TcpListener::from(fd);
    if listening && listener.local_addr()? == SocketAddr::from(name) {
        Ok(listener)
    } else {
        Err(crate::invalid("not a socket listening on that address"))
    }
}

impl Supervisor {
    /// `LISTEN`: keep the launcher's socket for the `ADD` that follows. The
    /// launcher keeps its own copy, so connections made while no server runs
    /// wait in the backlog. An `Err` is the launcher's pipe.
    pub(super) fn listen(&mut self, name: Name, fds: Vec<OwnedFd>) -> io::Result<()> {
        self.waiting.retain(|(other, _)| *other != name);
        let held = owned_listener(name, fds).and_then(|listener| {
            if self.waiting.len() < self.terms.slots {
                Ok(listener)
            } else {
                Err(crate::invalid("more listeners than slots"))
            }
        });
        match held {
            Ok(listener) => {
                self.waiting.push((name, listener));
                Ok(())
            }
            Err(e) => {
                report(format_args!("export {}: listener not taken: {e}", name.1));
                say(format_args!("REFUSED LISTEN {} {}", name.0, name.1))
            }
        }
    }

    /// The listener `LISTEN` left for `name`, if any.
    pub(super) fn waiting_listener(&mut self, name: Name) -> Option<TcpListener> {
        let at = self.waiting.iter().position(|(other, _)| *other == name)?;
        Some(self.waiting.swap_remove(at).1)
    }

    /// `ADD`: start one more export, or say why not. Repeating one that runs
    /// repeats its `READY`, and one given up its `DOWN`. An `Err` is the launcher's pipe.
    pub(super) fn add(&mut self, add: Add, fds: Vec<OwnedFd>) -> io::Result<()> {
        let name = add.name;
        // Taken whatever becomes of this ADD: a refused one is sent again, in
        // full.
        let listener = self.waiting_listener(name);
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
            } else if tenant.state.phase == Phase::GaveUp {
                // Given up is not served, whatever it was before.
                say(format_args!("DOWN {} {}", name.0, name.1))
            } else if tenant.state.served {
                say(format_args!("READY {} {}", name.0, name.1))
            } else {
                Ok(())
            };
        }
        if self.tenants.len() >= self.terms.slots {
            return Refusal::Full.say(name);
        }
        match self.admit(&add, settings, fds, listener) {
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
        listener: Option<TcpListener>,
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
        let listener = match listener {
            Some(listener) => listener,
            // The address is free or it is not: a running server does not wait.
            None => TcpListener::bind(add.name).map_err(|e| (Refusal::Listen, e))?,
        };
        self.terms
            .tenant(&flags, &group, handed, add.restored, add.resume, listener)
            .map_err(invalid)
    }
}

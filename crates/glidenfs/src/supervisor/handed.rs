//! Every export's volume root is out of this process's reach: a preparation program,
//! run by root before it, hands over each one's user namespace and two
//! idmapped mounts on stdin, then the launcher's own stdin.
#[cfg(any(test, feature = "fixture"))]
use crate::server::revocation::Directory;
use crate::server::usage;
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
use std::{
    collections::HashMap,
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read},
    net::Ipv4Addr,
    os::{
        fd::{AsFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::PathBuf,
};

/// The first words of a supervisor started by the preparation program:
/// `--handed-over N`, the number of exports waiting on stdin.
const FLAG: &str = "--handed-over";
/// `ADDRESS PORT SETTINGS`, at its longest: a forced identity names up to 16
/// groups.
const NAME_MAX: usize = 512;

/// What one export's process is confined to.
pub(super) struct Handed {
    pub(super) namespace: OwnedFd,
    pub(super) tree: OwnedFd,
    pub(super) private: OwnedFd,
    /// The export's identity settings ([`crate::server::owned::Settings`]).
    pub(super) settings: OsString,
    /// The cgroup the claim on the export's host ids records: its processes
    /// run there.
    pub(super) cgroup: PathBuf,
    /// The locked claim. It holds the range while this process lives, and no
    /// export's process is ever given it.
    _claim: File,
    /// The open helper's control socket, until its lanes are made.
    opener: Option<OwnedFd>,
    /// This end of each lane, which every process of the export is given. The
    /// helper ends when the last copy of one goes.
    pub(super) lanes: Vec<OwnedFd>,
}

impl Handed {
    /// A folder handed over later, with the line that adds it.
    pub(super) fn of(fds: Vec<OwnedFd>, settings: OsString) -> io::Result<Self> {
        let fds: [OwnedFd; 5] = fds.try_into().map_err(|_: Vec<OwnedFd>| usage())?;
        Self::new(fds, settings)
    }

    fn new(
        [namespace, tree, private, claim, opener]: [OwnedFd; 5],
        settings: OsString,
    ) -> io::Result<Self> {
        let mut claim = File::from(claim);
        let mut bytes = Vec::new();
        claim.read_to_end(&mut bytes)?;
        let (_, cgroup, _) = crate::handover::claim_fields(&bytes)
            .ok_or_else(|| crate::invalid("a claim on host ids"))?;
        Ok(Self {
            namespace,
            tree,
            private,
            settings,
            cgroup: OsStr::from_bytes(cgroup).into(),
            _claim: claim,
            opener: Some(opener),
            lanes: Vec::new(),
        })
    }

    /// Give the open helper `count` lanes.
    pub(super) fn start_lanes(&mut self, count: usize) -> io::Result<()> {
        let control = self
            .opener
            .take()
            .ok_or_else(|| crate::invalid("lanes made twice"))?;
        let said = u8::try_from(count).map_err(io::Error::other)?;
        let errors = io::stderr();
        for lane in 0..count {
            let (ours, theirs) = socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )?;
            // The first brings the helper where to report to.
            let mut fds = vec![theirs.as_fd()];
            fds.extend((lane == 0).then(|| errors.as_fd()));
            crate::handover::send(&control, &[said], &fds)?;
            self.lanes.push(ours);
        }
        Ok(())
    }
}

/// Where the supervisor writes an export's revocation marker.
pub(super) enum Volume {
    /// Its own process can reach the volume root: the unconfined fixture.
    #[cfg(any(test, feature = "fixture"))]
    Path(Directory),
    Handed(Handed),
}

impl Volume {
    pub(super) fn handed(&self) -> Option<&Handed> {
        match self {
            #[cfg(any(test, feature = "fixture"))]
            Self::Path(_) => None,
            Self::Handed(handed) => Some(handed),
        }
    }

    pub(super) fn handed_mut(&mut self) -> Option<&mut Handed> {
        match self {
            #[cfg(any(test, feature = "fixture"))]
            Self::Path(_) => None,
            Self::Handed(handed) => Some(handed),
        }
    }
}

/// What arrived, until each export has taken its own.
pub(super) struct Handover {
    exports: HashMap<(Ipv4Addr, u16), Handed>,
    controller: Option<OwnedFd>,
}

impl Handover {
    /// Take what the words say is on stdin, and the words after them.
    pub(super) fn take(args: &[OsString]) -> io::Result<(Self, &[OsString])> {
        let mut handover = Self {
            exports: HashMap::new(),
            controller: None,
        };
        let [flag, count, rest @ ..] = args else {
            return Ok((handover, args));
        };
        if flag != FLAG {
            return Ok((handover, args));
        }
        let count: usize = count
            .to_str()
            .and_then(|n| n.parse().ok())
            .ok_or_else(usage)?;
        let stdin = io::stdin();
        for _ in 0..count {
            let mut name = [0; NAME_MAX];
            let (length, fds) = crate::handover::receive(&stdin, &mut name)?;
            let (address, settings) = export(name.get(..length).unwrap_or_default())
                .ok_or_else(|| crate::invalid("a handed-over export's address"))?;
            let handed = Handed::new(fds, settings)?;
            if handover.exports.insert(address, handed).is_some() {
                return Err(crate::invalid("an export handed over twice"));
            }
        }
        let (_, [controller]) = crate::handover::receive(&stdin, &mut [0])?;
        handover.controller = Some(controller);
        Ok((handover, rest))
    }

    pub(super) fn has(&self, address: (Ipv4Addr, u16)) -> bool {
        self.exports.contains_key(&address)
    }

    pub(super) fn claim(&mut self, address: (Ipv4Addr, u16)) -> Option<Handed> {
        self.exports.remove(&address)
    }

    /// The launcher's pipe: what was handed over, else stdin.
    pub(super) fn controller(&mut self) -> io::Result<OwnedFd> {
        match self.controller.take() {
            Some(pipe) => Ok(pipe),
            None => io::stdin().as_fd().try_clone_to_owned(),
        }
    }

    /// Every export handed over must be one the command line serves.
    pub(super) fn finish(self) -> io::Result<()> {
        if self.exports.is_empty() {
            Ok(())
        } else {
            Err(usage())
        }
    }
}

fn export(name: &[u8]) -> Option<((Ipv4Addr, u16), OsString)> {
    let text = std::str::from_utf8(name).ok()?;
    let mut words = text.splitn(3, ' ');
    let address = (words.next()?.parse().ok()?, words.next()?.parse().ok()?);
    Some((address, words.next().unwrap_or_default().into()))
}

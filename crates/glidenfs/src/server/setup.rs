//! A volume's words, checked, and the volume built from them.
#[cfg(feature = "fixture")]
use super::access::Peers;
use super::{
    access::{Access, attested, tenant_path},
    usage,
};
use crate::export::{CarriedExport, Export, Start};
use crate::volume::{CarriedDescriptor, Token, Volume, VolumeRoot};
use std::{ffi::OsString, io, net::Ipv4Addr, os::fd::OwnedFd, path::Path, sync::Arc};

/// One `ADDRESS PORT VOLUME_ROOT GRANT` group that has passed every check the
/// words alone allow.
pub(super) struct Group<'a> {
    /// Where its volume is, which a fixture opens by path.
    #[cfg_attr(not(any(test, feature = "fixture")), allow(dead_code))]
    pub(super) root: &'a Path,
    pub(super) access: Access,
}

/// The groups of a fixture's command line: each with a grant, a tenant
/// address and a root that neither nests with nor equals another's.
#[cfg(any(test, feature = "fixture"))]
#[allow(
    clippy::disallowed_methods,
    reason = "a fixture's command line, read before any identity is switched"
)]
pub(super) fn groups<'a>(flags: &Flags, args: &'a [OsString]) -> io::Result<Vec<&'a [OsString]>> {
    if args.is_empty() || !args.len().is_multiple_of(4) {
        return Err(usage());
    }
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    for words in args.chunks(4) {
        let group = group(flags, words)?;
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
    }
    Ok(args.chunks(4).collect())
}

/// One group of four words.
pub(super) fn group<'a>(flags: &Flags, words: &'a [OsString]) -> io::Result<Group<'a>> {
    let [address, port, root, grant] = words else {
        return Err(usage());
    };
    let address = address.to_str().ok_or_else(usage)?;
    let grant = grant.to_str().ok_or_else(usage)?;
    let (bind, access) = access(flags, address, grant)?;
    let root = Path::new(root);
    // A port only root may bind is no tenant's own.
    port.to_str()
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|&p| p >= 1024)
        .ok_or_else(usage)?;
    if bind.is_unspecified() {
        return Err(usage());
    }
    Ok(Group { root, access })
}

/// The bind address and admission mode of one group.
fn access(flags: &Flags, address: &str, grant: &str) -> io::Result<(Ipv4Addr, Access)> {
    Ok(match flags.attestation {
        true => {
            let bind = tenant_path(address)?;
            (bind, Access::Attested(attested(bind, grant)?))
        }
        #[cfg(feature = "fixture")]
        false => {
            // Only the disposable, restricted QEMU fixture binds the guest interface.
            #[allow(
                clippy::disallowed_methods,
                reason = "the fixture's own marker, no tenant's path"
            )]
            let guest = Path::new("/run/glidenfs-fixture").is_file();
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
    pub(super) recovery: bool,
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

/// An export whose instance goes on in this process, from what its
/// predecessor carried: `tree` holds the volume's lock already.
pub(super) fn adopt(
    flags: &Flags,
    root: VolumeRoot,
    tree: OwnedFd,
    shares: crate::volume::Shares,
    carried: CarriedExport,
    descriptors: Vec<(OwnedFd, CarriedDescriptor)>,
    written: Vec<OwnedFd>,
) -> io::Result<(Arc<Export>, Option<[u8; 18]>)> {
    let mut volume =
        Volume::adopt_instance(tree, &root.private, flags.recovery, shares, &carried.volume)?;
    if let Some(owned) = root.owned {
        volume.serve_as(owned);
    }
    let security = "None";
    let owner = if flags.recovery {
        Some(volume.adopt_records(security.as_bytes())?)
    } else {
        None
    };
    let records = volume.take_records();
    let descriptors = descriptors
        .into_iter()
        .map(|(file, held)| volume.adopt_descriptor(file, held))
        .collect::<io::Result<Vec<_>>>()?;
    volume
        .adopt_shared(&carried.shared, &descriptors)
        .map_err(|status| io::Error::other(format!("shared descriptors: {}", status.0)))?;
    let kept = owner.unwrap_or(carried.owner);
    let export = Export::adopted(
        volume,
        records,
        kept,
        security.as_bytes(),
        carried,
        &descriptors,
        written.into_iter().map(Into::into).collect(),
    )?;
    Ok((Arc::new(export), owner))
}

/// What one instance of a volume is opened with.
pub(super) struct Opening<'a> {
    pub(super) flags: &'a Flags,
    pub(super) access: &'a Access,
    /// A restored copy: its client records go before it is read, and it takes
    /// up nothing its original saved.
    pub(super) restored: bool,
    /// What the last clean stop saved.
    pub(super) saved: Option<&'a Token>,
}

/// One instance of a volume: its export and, when it recovers, its server
/// identity.
pub(super) fn open(
    opening: &Opening<'_>,
    root: VolumeRoot,
    shares: crate::volume::Shares,
) -> io::Result<(Arc<Export>, Option<[u8; 18]>)> {
    let locked = crate::volume::LockedRoot::lock(root.tree)?;
    if opening.restored {
        // Under the lock: no other instance is writing them.
        crate::volume::discard_records(&root.private)?;
    }
    let mut volume =
        crate::volume::Volume::attach(locked, &root.private, 1, opening.flags.recovery, shares)?;
    // Before the recovery records, which are compared under the policy.
    if let Some(owned) = root.owned {
        volume.serve_as(owned);
    }
    // A saved state and the client records are compared under the flavors the
    // export takes: AUTH_SYS alone.
    let security = "None";
    let members = opening.access.members();
    let owner = if opening.flags.recovery {
        Some(volume.configure_recovery(security.as_bytes())?)
    } else {
        None
    };
    let start = Start {
        token: opening.saved.filter(|_| !opening.restored),
        security: security.as_bytes(),
        members: &members,
    };
    let mut export = Export::new(volume, crate::export::REPLAY_BYTES, start)?;
    export.owner = owner.unwrap_or(export.owner);
    if opening.flags.owners {
        export.lend()?;
    }
    Ok((Arc::new(export), owner))
}

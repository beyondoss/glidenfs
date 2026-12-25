//! Who may use one listener, and the addresses a listener and its peers may
//! have.
use super::usage;
use glidenfs_kernels::admission::{Decision, Evidence, Flavor, Grant, Principal, admit};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    sync::Arc,
};

/// The trusted loopback fixture: one fixed address, or the two guests of the
/// disposable restart test. Test builds only.
#[cfg(feature = "fixture")]
#[derive(Clone, Copy)]
pub(super) enum Peers {
    Single(Ipv4Addr),
    RestartGuests,
}

#[cfg(feature = "fixture")]
impl Peers {
    pub(super) fn fixture(guest: bool, recovery: bool, peer: &str) -> io::Result<Self> {
        match (guest, recovery, peer) {
            (true, true, "10.0.2.2,10.0.2.3") => Ok(Self::RestartGuests),
            (true, _, "10.0.2.2") => Ok(Self::Single(Ipv4Addr::new(10, 0, 2, 2))),
            (false, _, "127.0.0.1") => Ok(Self::Single(Ipv4Addr::LOCALHOST)),
            _ => Err(usage()),
        }
    }

    fn addresses(self) -> &'static [Ipv4Addr] {
        const GUESTS: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 0, 2, 2), Ipv4Addr::new(10, 0, 2, 3)];
        match self {
            Self::Single(Ipv4Addr::LOCALHOST) => &[Ipv4Addr::LOCALHOST],
            // The only other single peer [`Self::fixture`] makes.
            Self::Single(_) => GUESTS.split_at(1).0,
            Self::RestartGuests => &GUESTS,
        }
    }

    pub(super) fn contains(self, addr: Ipv4Addr) -> bool {
        match self {
            Self::Single(allowed) => allowed == addr,
            Self::RestartGuests => matches!(addr.octets(), [10, 0, 2, 2 | 3]),
        }
    }
}

/// Who may use one listener (verify/isolation-design.md section 3.1). Only
/// [`glidenfs_kernels::admission`] turns evidence into a principal.
pub(super) enum Access {
    /// RPCSEC_GSS. Each context completes under a principal in the grant
    /// ([`rpc::krb5i`]); a connection alone proves nothing.
    Principals,
    /// AUTH_SYS from peers the host attests on this listener's own path.
    /// The server receives the address the connection arrived on and the
    /// transport peer address. The host guarantees that the listener
    /// address is reachable only from one tenant's network path and that
    /// source addresses on that path cannot be spoofed (reverse-path
    /// filtering on the tap or bridge). The grant is exactly as strong as
    /// that guarantee.
    Attested(Grant),
    #[cfg(feature = "fixture")]
    Fixture(Peers),
}

/// The exported names of a Kerberos grant, as a context's source name is
/// compared with them.
#[cfg(feature = "krb5i")]
fn principals(grant: &str) -> io::Result<Vec<Principal>> {
    Ok(crate::rpc::krb5i::names(grant)?
        .into_iter()
        .map(Principal::Gss)
        .collect())
}

#[cfg(not(feature = "krb5i"))]
fn principals(_grant: &str) -> io::Result<Vec<Principal>> {
    Err(usage())
}

/// The outcome of admission at accept.
pub(super) enum Admitted {
    /// No reply bytes, connection closed.
    Refused,
    /// RPCSEC_GSS: the principal arrives with the first signed RPC.
    Pending,
    /// The transport peer, attested by the grant.
    As(Arc<Principal>),
}

impl Access {
    /// The one flavor this listener's calls may carry: an RPCSEC_GSS listener
    /// answers every AUTH_SYS call AUTH_TOOWEAK, and the others know no GSS.
    pub(super) fn flavor(&self) -> Flavor {
        match self {
            Self::Principals => Flavor::Gss,
            Self::Attested(_) => Flavor::Sys,
            #[cfg(feature = "fixture")]
            Self::Fixture(_) => Flavor::Sys,
        }
    }

    /// The principals `grant`, the listener's, admits.
    pub(super) fn members(&self, grant: &str) -> io::Result<Vec<Principal>> {
        match self {
            Self::Principals => principals(grant),
            Self::Attested(Grant::Attested { peers, .. }) => {
                Ok(peers.iter().map(|&p| Principal::Peer(p)).collect())
            }
            Self::Attested(Grant::Krb5i { .. }) => Err(usage()),
            #[cfg(feature = "fixture")]
            Self::Fixture(peers) => Ok(peers
                .addresses()
                .iter()
                .map(|&a| Principal::Peer(a.into()))
                .collect()),
        }
    }

    /// Admission before any byte is read. A refused peer gets no reply.
    pub(super) fn admit(&self, stream: &TcpStream, peer: SocketAddr) -> Admitted {
        let grant = match self {
            Self::Principals => return Admitted::Pending,
            Self::Attested(grant) => grant,
            #[cfg(feature = "fixture")]
            Self::Fixture(peers) => {
                return match peer.ip() {
                    IpAddr::V4(a) if peers.contains(a) => fixture_principal(a),
                    _ => Admitted::Refused,
                };
            }
        };
        let (Ok(local), IpAddr::V4(peer)) = (stream.local_addr(), peer.ip()) else {
            return Admitted::Refused;
        };
        let IpAddr::V4(local) = local.ip() else {
            return Admitted::Refused;
        };
        let evidence = Evidence::Path {
            local: local.into(),
            peer: peer.into(),
        };
        match admit(grant, evidence, Flavor::Sys) {
            Decision::Admit(who) => Admitted::As(Arc::new(who)),
            Decision::Deny => Admitted::Refused,
        }
    }
}

/// The fixture's addresses were checked by [`Peers`]. The kernel still
/// issues its principal, from a one-peer grant on a path of its own.
#[cfg(feature = "fixture")]
fn fixture_principal(peer: Ipv4Addr) -> Admitted {
    let grant = Grant::Attested {
        path: 0,
        peers: vec![peer.into()],
    };
    let evidence = Evidence::Path {
        local: 0,
        peer: peer.into(),
    };
    match admit(&grant, evidence, Flavor::Sys) {
        Decision::Admit(who) => Admitted::As(Arc::new(who)),
        Decision::Deny => Admitted::Refused,
    }
}

/// A listener address is one tenant's own path: never a wildcard or
/// broadcast, and, outside the fixture, never loopback (every local
/// process reaches loopback).
pub(super) fn tenant_path(addr: &str) -> io::Result<Ipv4Addr> {
    // discard: the usage error names the grammar, not the parse failure
    let addr: Ipv4Addr = addr.parse().map_err(|_| usage())?;
    if addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast() {
        return Err(usage());
    }
    Ok(addr)
}

/// The most peers a grant attests: as many clients as an export records.
pub(crate) const MOST_PEERS: usize = glidenfs_state::RECORDS;

/// The peers the host attests on `path`, 1 to [`MOST_PEERS`] addresses.
pub(super) fn attested(path: Ipv4Addr, peers: &str) -> io::Result<Grant> {
    #[cfg(not(feature = "fixture"))]
    if path.is_loopback() {
        return Err(usage());
    }
    let peers = peers
        .split(',')
        .map(|p| p.parse::<Ipv4Addr>().map(u32::from))
        .collect::<Result<Vec<_>, _>>()
        // discard: the usage error names the grammar, not the parse failure
        .map_err(|_| usage())?;
    if !(1..=MOST_PEERS).contains(&peers.len()) {
        return Err(usage());
    }
    Ok(Grant::Attested {
        path: path.into(),
        peers,
    })
}

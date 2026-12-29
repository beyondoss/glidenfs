//! The admission of one volume's connections: its grant, the source port, its
//! bound, its peers and the machine's pool, in that order. What is admitted is
//! served by the event loop ([`rpc::Loop`]).
use super::access::{Access, Admitted};
use crate::{
    admission::{self, PreAuthSlot},
    report::{Counter, report},
    rpc::{self, stream::socket::Socket},
};
use glidenfs_kernels::{
    admission::{Flavor, Principal},
    claim::{PortPolicy, port_admission},
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    sync::Arc,
};

/// Connections one listener refused, by why.
#[derive(Default)]
struct Refusals {
    /// The export's socket table was full.
    sockets: Counter,
    /// Their source port.
    unprivileged: Counter,
}

/// The admission state of one listener. The checks run in a fixed order. A
/// refusal closes the connection without a reply, except a source port's,
/// whose calls are answered with the reason.
pub(super) struct Gate {
    access: Access,
    /// The source ports the export's callers may use.
    ports: PortPolicy,
    sources: admission::Sources,
    pool: crate::pool::Share,
    /// Peers being told their source port is not taken: a small pool of
    /// their own, so they use none of the export's connections.
    denials: admission::PreAuth,
    refused: Refusals,
}

/// What becomes of an accepted connection.
enum Entry {
    Serve(Admission),
    /// Answer its calls with the refusal (a NULL probe without a credential
    /// is answered as usual), then close.
    Deny(PreAuthSlot, crate::pool::Permit),
    Close,
}

/// What an admitted connection holds until its handler ends.
struct Admission {
    principal: Option<Arc<Principal>>,
    source: admission::Slot<IpAddr>,
    permit: crate::pool::Permit,
}

impl Gate {
    fn admit(&self, stream: &TcpStream, peer: SocketAddr, connections: usize) -> Entry {
        let principal = match self.access.admit(stream, peer) {
            Admitted::Refused => return Entry::Close,
            Admitted::As(who) => Some(who),
        };
        // AUTH_SYS calls are taken only from a source port below
        // 1024, which only a privileged process on the peer can bind, unless
        // the export switches it off. Asked after the grant: a stranger is
        // told nothing. Every call is AUTH_SYS, so once per connection
        // is once per call.
        if !port_admission(self.ports, Flavor::Sys, peer.port()) {
            self.refused.unprivileged.bump(
                "unprivileged_source_ports_refused",
                &format_args!("port {}", peer.port()),
            );
            // It holds a descriptor, so it is one of the machine's
            // connections too.
            return self
                .denials
                .acquire(peer.ip())
                .and_then(|slot| Some(Entry::Deny(slot, self.pool.acquire()?)))
                .unwrap_or(Entry::Close);
        }
        self.take(peer, principal, connections)
            .map_or(Entry::Close, Entry::Serve)
    }

    /// The connection's places, if the listener has them.
    fn take(
        &self,
        peer: SocketAddr,
        principal: Option<Arc<Principal>>,
        connections: usize,
    ) -> Option<Admission> {
        if connections >= admission::PER_EXPORT {
            self.refused.sockets.bump(
                "export_sockets_refused",
                &format_args!("{} live", admission::PER_EXPORT),
            );
            return None;
        }
        // One address cannot take the whole listener (Linux nconnect
        // stays legal): a grant names up to 1,024 of them.
        let source = self.sources.acquire(&peer.ip())?;
        let permit = self.pool.acquire()?;
        Some(Admission {
            principal,
            source,
            permit,
        })
    }
}

/// The admission state of a volume's listener.
pub(super) fn gate(access: Access, ports: PortPolicy, pool: crate::pool::Share) -> Arc<Gate> {
    Arc::new(Gate {
        access,
        ports,
        sources: admission::sources(),
        pool,
        denials: admission::PreAuth::named("port_denial_pool_full", "port_denial_source_full"),
        refused: Refusals::default(),
    })
}

/// Take a connection the instance before admitted and served: it counts here
/// as it did there.
pub(super) fn adopt(
    gate: &Gate,
    served: &rpc::Served,
    stream: TcpStream,
    carried: rpc::CarriedConn,
) -> io::Result<()> {
    let principal = carried
        .peer()
        .ok_or_else(|| io::Error::other("a carried connection has no peer"))?;
    let Principal::Peer(address) = principal;
    let admitted = gate
        .take(
            SocketAddr::from((Ipv4Addr::from(address), 0)),
            Some(Arc::new(principal)),
            served.connections(),
        )
        .ok_or_else(|| io::Error::other("no place for a carried connection"))?;
    let socket = Arc::new(Socket::new(stream, false));
    rpc::configure(&socket)?;
    let Admission {
        permit,
        source,
        principal: _,
    } = admitted;
    served.adopt(socket, Box::new((source, permit)), carried)
}

/// What [`rpc::Loop::listen`] does with each connection of one volume.
pub(super) fn accept(
    gate: Arc<Gate>,
    served: rpc::Served,
) -> impl FnMut(TcpStream, SocketAddr) + Send + 'static {
    move |stream, peer| {
        // A panic here would leave the listener deaf: it fences the volume.
        served.fenced("accept", || {
            take(&gate, &served, stream, peer);
        });
    }
}

/// Admit one accepted connection and serve it.
fn take(gate: &Gate, served: &rpc::Served, stream: TcpStream, peer: SocketAddr) {
    let added = match gate.admit(&stream, peer, served.connections()) {
        Entry::Serve(admitted) => {
            let socket = Arc::new(Socket::new(stream, false));
            let Admission {
                principal,
                permit,
                source,
            } = admitted;
            rpc::configure(&socket)
                .and_then(|()| served.add(socket, principal, Box::new((source, permit))))
        }
        Entry::Deny(slot, permit) => {
            let socket = Arc::new(Socket::new(stream, true));
            socket
                .configure(rpc::stream::socket::PRE_AUTH)
                .and_then(|()| served.deny(socket, Box::new((slot, permit))))
        }
        Entry::Close => return,
    };
    // A connection that could not be served has given back its places.
    if let Err(e) = added {
        report(format_args!("connection: {e}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bound on a listener's connections, apart from the permit pool: at
    /// 1,088 the next is refused even where the pool has a free permit. Kept
    /// as a unit test: the state cannot be held open by a wire client.
    #[test]
    fn a_listener_refuses_the_connection_past_its_bound() -> io::Result<()> {
        let pool = crate::pool::Pool::new(admission::connections(16_384));
        let gate = Gate {
            access: Access::Attested(glidenfs_kernels::admission::Grant::Attested {
                path: 0,
                peers: Vec::new(),
            }),
            ports: PortPolicy::Any,
            sources: admission::sources(),
            pool: pool.share(),
            denials: admission::PreAuth::default(),
            refused: Refusals::default(),
        };
        let peer: SocketAddr = ([10, 9, 9, 9], 4000).into();
        assert!(gate.take(peer, None, admission::PER_EXPORT).is_none());
        assert!(gate.take(peer, None, admission::PER_EXPORT - 1).is_some());
        Ok(())
    }
}

//! Mount a folder of a server with this crate's client, for measuring
//! (`verify/client-speed`). Not part of the product.
//!   br_mount TARGET RING SERVER:PORT FOLDER
//! It runs until the mount at TARGET is unmounted.
use glidenfs_client::{mount, mounts, nfs::Route};
use std::{io, net::SocketAddr, path::PathBuf, time::Duration};

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [target, ring, server, folder] = args.as_slice() else {
        return Err(io::Error::other("br_mount TARGET RING SERVER:PORT FOLDER"));
    };
    let server: SocketAddr = server.parse().map_err(io::Error::other)?;
    mounts::serve(vec![mounts::Spec {
        target: target.into(),
        settings: mount::Settings {
            route: Route {
                server,
                privileged_port: true,
                stall: Duration::from_secs(20),
            },
            folder: vec![folder.as_bytes().to_vec()],
            ring: PathBuf::from(ring),
            patience: Duration::from_secs(120),
            boot_id: mount::BOOT_ID.into(),
            // A measuring rig on a plain machine.
            snapshots: mount::Snapshots::Never,
        },
    }])
}

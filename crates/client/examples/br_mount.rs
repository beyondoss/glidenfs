//! Mount a folder of a server with this crate's client, for measuring
//! (`verify/client-speed`). Not part of the product.
//!   br_mount TARGET RING SERVER:PORT FOLDER
//! It runs until the mount at TARGET is unmounted.
use glidenfs_client::{fuse, mount, nfs::Route, supervisor};
use std::{io, net::SocketAddr, path::PathBuf, process::Command, time::Duration};

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [target, ring, server, folder] = args.as_slice() else {
        return Err(io::Error::other("br_mount TARGET RING SERVER:PORT FOLDER"));
    };
    let server: SocketAddr = server.parse().map_err(io::Error::other)?;
    if std::env::var_os("BR_WORKER").is_some() {
        return mount::work(
            fuse::Device::inherited()?,
            &mount::Settings {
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
        );
    }
    let device = mount::attach(&PathBuf::from(target))?;
    let next = || {
        let mut command = Command::new(std::env::current_exe()?);
        command.args(&args).env("BR_WORKER", "1");
        Ok(command)
    };
    supervisor::supervise(device, mount::FUSE, next, |event| {
        eprintln!("br_mount: {event:?}");
    })
}

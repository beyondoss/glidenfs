//! The in-sandbox client. Its service manager runs `serve`; the rest ask that
//! process over its control socket.
//!
//!   glidenfs-client serve SOCKET [--take-over]
//!   glidenfs-client add SOCKET TARGET SERVER:PORT FOLDER RING
//!   glidenfs-client remove SOCKET TARGET
//!   glidenfs-client unmount SOCKET
use glidenfs_client::{
    control::{self, Command},
    mount, mounts,
    nfs::Route,
    platform,
};
use std::{io, net::SocketAddr, path::Path, path::PathBuf, time::Duration};

/// How long the server may say nothing before its connection is made again.
const STALL: Duration = Duration::from_secs(20);
/// How long a request waits for a server that cannot be had.
const PATIENCE: Duration = Duration::from_secs(120);

fn spec(target: &str, server: &str, folder: &str, ring: &str) -> io::Result<mounts::Spec> {
    let server: SocketAddr = server.parse().map_err(io::Error::other)?;
    let names = folder.split('/').filter(|name| !name.is_empty());
    Ok(mounts::Spec {
        target: std::path::absolute(target)?,
        settings: mount::Settings {
            route: Route {
                server,
                privileged_port: true,
                stall: STALL,
            },
            folder: names.map(|name| name.as_bytes().to_vec()).collect(),
            ring: PathBuf::from(ring),
            patience: PATIENCE,
            boot_id: mount::BOOT_ID.into(),
            // A machine with no such page borrows no folder.
            snapshots: mount::Snapshots::Told(platform::VMCLOCK.into()),
        },
    })
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["serve", socket] => control::serve(Path::new(socket), false),
        ["serve", socket, "--take-over"] => control::serve(Path::new(socket), true),
        ["add", socket, target, server, folder, ring] => {
            let add = Command::Add(Box::new(spec(target, server, folder, ring)?));
            control::ask(Path::new(socket), &add)
        }
        ["remove", socket, target] => {
            let remove = Command::Remove(std::path::absolute(target)?);
            control::ask(Path::new(socket), &remove)
        }
        ["metrics", socket] => {
            let text = control::metrics(Path::new(socket))?;
            io::Write::write_all(&mut io::stdout().lock(), text.as_bytes())
        }
        ["unmount", socket] => control::ask(Path::new(socket), &Command::Unmount),
        _ => Err(io::Error::other(
            "glidenfs-client serve SOCKET [--take-over] | add SOCKET TARGET SERVER:PORT FOLDER RING \
             | remove SOCKET TARGET | unmount SOCKET | metrics SOCKET",
        )),
    }
}

//! The in-sandbox client. Its service manager runs `serve`; the rest ask that
//! process over its control socket.
//!
//!   glidenfs-client serve SOCKET [--take-over]
//!   glidenfs-client add SOCKET TARGET SERVER:PORT FOLDER RING
//!   glidenfs-client remove SOCKET TARGET
//!   glidenfs-client unmount SOCKET
//!   glidenfs-client prepare-sleep SOCKET SECONDS
//!   glidenfs-client woke SOCKET same|copy
//!
//! The last two are the platform's word to every mount of the process. They
//! exit 0 when every mount said yes; 1 when some did not, whose targets are
//! written to standard output, one to a line; and 2 when nothing can be said
//! of any mount: a command that cannot be read, no process at the socket, or
//! none of its answer in time.
use glidenfs_client::{
    control::{self, Command},
    mount, mounts,
    nfs::Route,
    platform,
};
use std::{
    io::{self, Write},
    net::SocketAddr,
    os::unix::ffi::OsStrExt,
    path::Path,
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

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

/// The platform's word, said to the client at `socket`.
fn word(socket: &str, command: &Command) -> io::Result<ExitCode> {
    let refused = control::tell(Path::new(socket), command)?;
    let mut out = io::stdout().lock();
    for target in &refused {
        out.write_all(target.as_os_str().as_bytes())?;
        out.write_all(b"\n")?;
    }
    out.flush()?;
    Ok(ExitCode::from(u8::from(!refused.is_empty())))
}

/// The command, if `args` is a sleep or a wake.
fn said(args: &[&str]) -> Option<io::Result<ExitCode>> {
    match args {
        ["prepare-sleep", socket, seconds] => Some(
            seconds
                .parse()
                .map_err(io::Error::other)
                .and_then(|s| word(socket, &Command::Sleep(Duration::from_secs(s)))),
        ),
        ["woke", socket, "same"] => Some(word(socket, &Command::Woke { copy: false })),
        ["woke", socket, "copy"] => Some(word(socket, &Command::Woke { copy: true })),
        ["prepare-sleep" | "woke", ..] => Some(Err(io::Error::other(
            "glidenfs-client prepare-sleep SOCKET SECONDS | woke SOCKET same|copy",
        ))),
        _ => None,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (done, failed) = match said(&args) {
        Some(said) => (said, 2),
        None => (run(&args).map(|()| ExitCode::SUCCESS), 1),
    };
    done.unwrap_or_else(|e| {
        // Nothing to do if nobody reads it.
        drop(writeln!(io::stderr(), "glidenfs-client: {e}"));
        ExitCode::from(failed)
    })
}

fn run(args: &[&str]) -> io::Result<()> {
    match args {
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
             | remove SOCKET TARGET | unmount SOCKET | metrics SOCKET \
             | prepare-sleep SOCKET SECONDS | woke SOCKET same|copy",
        )),
    }
}

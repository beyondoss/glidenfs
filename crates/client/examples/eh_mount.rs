//! `br_mount` with its own counters printed, for running the standard suites on
//! this client's mount (`verify/client-suites`). Not part of the product.
//!   eh_mount TARGET RING SERVER:PORT FOLDER
//! The supervisor reads the holder's record from the memory file five times a
//! second and prints it when it changed: `applied` is the changes that were
//! answered here and that the server has applied.
use glidenfs_client::{
    fuse,
    kept::{Geometry, Kept, Medium},
    mount,
    nfs::Route,
    supervisor,
};
use std::{
    fs::File, io, net::SocketAddr, os::unix::fs::FileExt, path::PathBuf, process::Command,
    sync::Arc, thread, time::Duration,
};

// `mount::worker::GEOMETRY`: `Kept::open` refuses any other.
const GEOMETRY: Geometry = Geometry {
    slots: 32,
    opens: 1 << 16,
    locks: 1 << 14,
    nodes: 1 << 20,
};

struct Reserved {
    file: File,
    base: u64,
}

impl Medium for Reserved {
    fn read_at(&self, into: &mut [u8], at: u64) -> io::Result<()> {
        self.file.read_exact_at(into, self.base.saturating_add(at))
    }

    fn write_at(&self, _from: &[u8], _at: u64) -> io::Result<()> {
        Err(io::Error::other("the counter only reads"))
    }
}

fn counters(medium: &Arc<dyn Medium>) -> io::Result<String> {
    let (_, live) = Kept::open(Arc::clone(medium), GEOMETRY)?.holder()?;
    let Some((_, held)) = live.into_iter().next() else {
        return Ok("none".into());
    };
    let h = held.0;
    Ok(format!(
        "applied={} base={} grants_held={} grant_seen={} opens_room={} other_room={} own_outside_call={} server_recall={}",
        h.applied.0,
        h.base.0,
        h.grants.len(),
        h.seen.0,
        h.given.opens_room,
        h.given.other_room,
        h.given.own_call,
        h.given.server,
    ))
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [target, ring, server, folder] = args.as_slice() else {
        return Err(io::Error::other("eh_mount TARGET RING SERVER:PORT FOLDER"));
    };
    let server: SocketAddr = server.parse().map_err(io::Error::other)?;
    if std::env::var_os("EH_WORKER").is_some() {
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
            },
        );
    }
    let device = mount::attach(&PathBuf::from(target))?;
    let (file, base) = device.reserved(mount::FUSE)?;
    let medium: Arc<dyn Medium> = Arc::new(Reserved { file, base });
    let watched = Arc::clone(&medium);
    thread::Builder::new().spawn(move || {
        let mut last = String::new();
        loop {
            let now = counters(&watched).unwrap_or_else(|e| format!("unreadable: {e}"));
            if now != last {
                eprintln!("EH-COUNT {now}");
                last = now;
            }
            thread::sleep(Duration::from_millis(200));
        }
    })?;
    let next = || {
        let mut command = Command::new(std::env::current_exe()?);
        command.args(&args).env("EH_WORKER", "1");
        Ok(command)
    };
    let ended = supervisor::supervise(device, mount::FUSE, next, |event| {
        eprintln!("eh_mount: {event:?}");
    });
    eprintln!("EH-COUNT {}", counters(&medium)?);
    eprintln!("eh_mount: ended {ended:?}");
    ended
}

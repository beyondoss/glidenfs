//! One story in a world: the real server in simos and a client speaking NFS to it over the simulated loopback. `sim-world SEED DIR`.

#[allow(dead_code, unused_imports)]
#[path = "../../../crates/glidenfs/tests/properties/wire.rs"]
mod wire;

mod server;

use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;
use wire::{Client, Enc, How, Res, nfs};

/// The libraries are loaded after start, and some of their thread-local storage must be static: room glibc only sets aside when told as the
/// program starts.
const STATIC_TLS: (&str, &str) = ("GLIBC_TUNABLES", "glibc.rtld.optional_static_tls=1048576");
const PORT: u16 = 2049;

fn main() {
    if std::env::var_os(STATIC_TLS.0).is_none() {
        let again = std::process::Command::new("/proc/self/exe").args(std::env::args_os().skip(1)).env(STATIC_TLS.0, STATIC_TLS.1).exec();
        panic!("this program could not run itself again: {again}");
    }
    simos::fix_layout();
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        report(panic);
        std::process::abort();
    }));
    let mut args = std::env::args().skip(1);
    let seed: u64 = args.next().and_then(|s| s.parse().ok()).expect("a seed");
    let lib = PathBuf::from(args.next().expect("the server's library"));
    let config = simos::Config {
        seed,
        schedule: match seed % 2 {
            0 => simos::Schedule::Random { one_in: 2 },
            _ => simos::Schedule::Pct { depth: 3 },
        },
        trace: std::env::var_os("SIM_TRACE").map(Into::into),
        limit: Duration::from_secs(7200),
    };
    let images = server::load(&lib, 1).expect("the server");
    let (told, report) = simos::run(config, || story(images));
    match told {
        Ok(seen) => println!("{seen}"),
        Err(why) => println!("the story failed: {why}"),
    }
    println!("{{\"fingerprint\":{}}}", report.fingerprint);
    // SAFETY: no pointers. Threads of the story stay parked.
    unsafe {
        libc::fflush(std::ptr::null_mut());
        libc::_exit(0)
    }
}

/// The machine's own files the server reads before it takes a volume: the volume is on an ext4 mounted with its journal in order.
fn machine(root: &Path) -> Res<()> {
    let dev = std::fs::metadata(root).map_err(|e| e.to_string())?.dev();
    let id = format!("{}:{}", libc::major(dev), libc::minor(dev));
    simos::machine_file("/proc/self/mountinfo", format!("1 0 {id} / / rw - ext4 /dev/sim rw\n"));
    simos::machine_link(&format!("/sys/dev/block/{id}"), "../../block/sim".to_string());
    simos::machine_file("/proc/fs/ext4/sim/options", "rw\nbarrier\ndata=ordered\n".to_string());
    Ok(())
}

fn story(mut images: Vec<server::Image>) -> Res<String> {
    let root = PathBuf::from("volume");
    server::fresh_volume(&root).map_err(|e| format!("the volume: {e}"))?;
    machine(&root)?;
    let port = PORT.to_string();
    let args = ["--recovery", "127.0.0.1", &port, "volume", "127.0.0.1"];
    let server = server::Server::start(images.pop().expect("an image"), simos::Proc(1000), &args);
    server::wait_until_serving(PORT)?;
    let seen = client();
    server.stop()?;
    seen
}

fn client() -> Res<String> {
    let mut c = Client::on(PORT, PathBuf::from("volume"), 2, b"a")?;
    let open = c.open(3, 0, b"owner", How::Create(b"f"))?;
    let mut ops = Enc::default();
    ops.word(nfs::PUTFH).opaque(&open.fh);
    ops.word(nfs::WRITE).stateid(open.id).quad(0).word(0).opaque(b"hello");
    ops.word(nfs::COMMIT).quad(0).word(0);
    ops.word(nfs::READ).stateid(open.id).quad(0).word(16);
    let reply = c.run(&ops, 4)?;
    if reply.compound.status != nfs::OK {
        return Err(format!("write, commit, read: status {}", reply.compound.status));
    }
    let closed = c.close(&open)?;
    Ok(format!("close {closed}, {} bytes of results, handle {:02x?}", reply.rest.len(), open.fh))
}

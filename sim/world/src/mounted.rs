//! Programs on a mount of the real client, over the real server. The client is killed while a program writes, and another process takes the
//! mount up: no call fails or waits for ever, and what was written is there.

use crate::kernel::{Kernel, ROOT};
use crate::server;
use crate::story::{PORT, machine, start};
use std::ffi::c_void;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

type LayOut = unsafe extern "C" fn(i32) -> i32;
type Run = unsafe extern "C" fn(i32, i32, u16) -> i32;

/// The process of the client's first start; each later one is the next.
const CLIENT: u32 = 2001;
const LEASE_S: u32 = 10;

struct Image(LayOut, Run);

fn load(lib: &Path, n: usize) -> Result<Image, String> {
    let found = server::own_copy(lib, &format!("client-{n}"), &[c"sim_client_lay_out", c"sim_client_run"])?;
    // SAFETY: those symbols have these signatures.
    Ok(unsafe { Image(std::mem::transmute::<*mut c_void, LayOut>(found[0]), std::mem::transmute::<*mut c_void, Run>(found[1])) })
}

/// The client's side of a mount, which outlives its processes.
struct Mount {
    device: OwnedFd,
    memory: i32,
}

impl Mount {
    fn serve(&self, image: &Image, proc: u32) {
        let (run, device, memory) = (image.1, self.device.as_raw_fd(), self.memory);
        simos::spawn_in(simos::Proc(proc), move || {
            // SAFETY: the mount outlives the story.
            let ended = unsafe { run(device, memory, PORT) };
            panic!("the client ended with {ended}");
        });
    }
}

fn tell(server: Vec<server::Image>, clients: &[Image], seed: u64) -> Result<(), String> {
    let root = PathBuf::from("volume");
    server::fresh_volume(&root).map_err(|e| format!("the volume: {e}"))?;
    machine(&root)?;
    let _server = start(server.into_iter().next().ok_or("no image")?, 0, LEASE_S);
    server::wait_until_serving(PORT)?;
    let (kernel, device) = Kernel::new("fuse.sock").map_err(|e| format!("the device: {e}"))?;
    // SAFETY: the device is open.
    let memory = unsafe { clients[0].0(device.as_raw_fd()) };
    if memory < 0 {
        return Err("no mount".into());
    }
    let mount = Mount { device, memory };
    mount.serve(&clients[0], CLIENT);
    let ok = |what: &str, e: i32| format!("BROKEN: {what} failed with {e}");
    let file = kernel.create(ROOT, "a").map_err(|e| ok("create", e))?;
    let value = |n: u8| vec![n; 4096];
    let writer = std::sync::Arc::clone(&kernel);
    let written = std::thread::spawn(move || (0..8_u8).try_for_each(|n| writer.write(file, u64::from(n) * 4096, &value(n + 1)).map(drop)));
    if seed != 0 {
        std::thread::sleep(Duration::from_micros(seed * 7919 % 20_000));
        simos::kill(simos::Proc(CLIENT));
        eprintln!("REACHED: killed with {} unanswered, {}", kernel.unanswered(), if written.is_finished() { "all written" } else { "still writing" });
        std::thread::sleep(Duration::from_millis(5));
        mount.serve(&clients[1], CLIENT + 1);
    }
    written.join().map_err(|_| "the writer panicked")?.map_err(|e| ok("write", e))?;
    kernel.fsync(file).map_err(|e| ok("fsync", e))?;
    kernel.close(file).map_err(|e| ok("close", e))?;
    let node = kernel.lookup(ROOT, "a").map_err(|e| ok("lookup", e))?;
    let again = kernel.open(node).map_err(|e| ok("open", e))?;
    for n in 0..8_u8 {
        let read = kernel.read(again, u64::from(n) * 4096, 4096).map_err(|e| ok("read", e))?;
        if read != value(n + 1) {
            return Err(format!("BROKEN: block {n} holds {:?} of {} bytes", read.first(), read.len()));
        }
    }
    kernel.close(again).map_err(|e| ok("close", e))
}

pub(crate) fn play(lib: &Path, client: &Path, seed: u64) -> ! {
    let server = server::load(lib, 1).expect("the server");
    let clients: Vec<_> = (0..2).map(|n| load(client, n).expect("the client")).collect();
    let (told, report) = simos::run(crate::schedule(seed), move || tell(server, &clients, seed));
    crate::end(told, report.fingerprint)
}

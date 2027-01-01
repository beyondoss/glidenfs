//! One story in a world: the plan as JSON on stdin, one event a line on stdout, then `{"fingerprint": n}`. The server is the real
//! one, in simos; clients speak NFS to it, each over a link of its own. `sim-world SERVER_LIBRARY`. With a CLIENT_LIBRARY after it, the plan is
//! of programs on mounts of the real client.

#[allow(dead_code, unused_imports)]
#[path = "../../../crates/glidenfs/tests/properties/wire.rs"]
mod wire;

mod aim;
mod client;
mod history;
mod kernel;
mod mounted;
mod replay;
mod server;
mod story;

use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::time::Duration;

/// The libraries are loaded after start, and some of their thread-local storage must be static: room glibc only sets aside when told as the
/// program starts.
const STATIC_TLS: (&str, &str) = ("GLIBC_TUNABLES", "glibc.rtld.optional_static_tls=1048576");

fn main() {
    // Before stdin is read: both of these may run the program again.
    if std::env::var_os(STATIC_TLS.0).is_none() {
        let again = std::process::Command::new("/proc/self/exe").args(std::env::args_os().skip(1)).env(STATIC_TLS.0, STATIC_TLS.1).exec();
        panic!("this program could not run itself again: {again}");
    }
    simos::fix_layout();
    // A panic on any thread leaves a history nobody may judge.
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        report(panic);
        std::process::abort();
    }));
    let lib = PathBuf::from(std::env::args().nth(1).expect("the server's library"));
    let stdin = std::io::stdin().lock();
    if let Some(client) = std::env::args().nth(2) {
        mounted::play(&lib, &PathBuf::from(client), serde_json::from_reader(stdin).expect("a plan on stdin"));
    }
    let plan: sim_story::plan::Plan = serde_json::from_reader(stdin).expect("a plan on stdin");
    // One start, and one more for each kill and stop.
    let starts = 1 + plan.steps.iter().filter(|s| matches!(s.what, sim_story::plan::What::Kill { .. } | sim_story::plan::What::Stop { .. })).count();
    let images = server::load(&lib, starts).expect("the server");
    let config = schedule(plan.seed);
    let (told, report) = simos::run(config, || story::tell(&plan, images));
    server::covered(plan.seed);
    end(told, report.fingerprint)
}

fn schedule(seed: u64) -> simos::Config {
    let config = simos::Config {
        seed,
        schedule: match seed % 2 {
            0 => simos::Schedule::Random { one_in: 2 },
            _ => simos::Schedule::Pct { depth: 3 },
        },
        trace: std::env::var_os("SIM_TRACE").map(Into::into),
        limit: Duration::from_secs(3600),
    };
    // In half the stories threads are taken off the processor in the middle of things, as on a busy machine.
    simos::set_descheduled(if seed / 2 % 2 == 1 { 100 } else { 0 });
    config
}

fn end(told: Result<(), String>, fingerprint: u64) -> ! {
    if let Err(why) = told {
        eprintln!("sim: the world fell short: {why}");
        std::process::exit(9);
    }
    replay::told();
    println!("{{\"fingerprint\":{}}}", fingerprint);
    // Not `exit`: threads of the story stay parked.
    // SAFETY: no pointers.
    unsafe {
        libc::fflush(std::ptr::null_mut());
        libc::_exit(0)
    }
}

//! Unprivileged local fixture entry point.
use std::{io::Write, process::ExitCode};

fn main() -> ExitCode {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    // RLIMIT_FSIZE must fail the write with EFBIG, not kill every export.
    let ignored = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if let Err(e) = signal_hook::flag::register(signal_hook::consts::SIGXFSZ, ignored) {
        let _ = writeln!(std::io::stderr(), "register signal: {e}");
        return ExitCode::FAILURE;
    }
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        if let Err(e) = signal_hook::flag::register(sig, stop.clone()) {
            let _ = writeln!(std::io::stderr(), "register signal: {e}");
            return ExitCode::FAILURE;
        }
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match glidenfs::serve_until(&args, &stop) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "{e}");
            ExitCode::FAILURE
        }
    }
}

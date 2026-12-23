//! The port a fixture hands a server is nobody's until the server binds it,
//! whatever other tests are spawning meanwhile.
use crate::wire::{Res, free_ports};
use std::{
    net::{TcpListener, TcpStream},
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
};

/// Unit: the hazard is between two tests of one binary, and no server is
/// involved. A probe copied into a forked child must neither answer a
/// connection (a fixture would take that for its server, which then closes
/// it) nor keep the server from binding.
#[test]
fn a_released_port_neither_answers_nor_stays_taken_while_processes_spawn() -> Res<()> {
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                while !done.load(Ordering::Acquire) {
                    // A failed spawn only makes this round weaker.
                    let _ = Command::new("true").status();
                }
            });
        }
        let checked = (|| {
            for round in 0..2000 {
                let port = free_ports(1).map_err(|e| e.to_string())?[0];
                if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    return Err(format!("round {round}: released port {port} still answers"));
                }
                TcpListener::bind(("127.0.0.1", port))
                    .map_err(|e| format!("round {round}: port {port}: {e}"))?;
            }
            Ok(())
        })();
        done.store(true, Ordering::Release);
        checked
    })
}

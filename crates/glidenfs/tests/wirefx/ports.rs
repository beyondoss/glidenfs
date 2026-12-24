//! The port a fixture hands a server is nobody's until the server binds it,
//! whatever other tests are spawning meanwhile.
use crate::{
    server::Server,
    wire::{Res, free_ports},
};
use std::{
    collections::VecDeque,
    net::{TcpListener, TcpStream},
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

/// Picks made against a busy loopback.
const ROUNDS: usize = 5000;

/// Unit: the hazard is between two tests of one binary, and no server is
/// involved. A port picked for a server stays the test's until the server has
/// bound it: the kernel gives it to no other test's listener (bind to 0) and
/// to no connection's source port, however busy the host is.
#[test]
fn a_port_picked_for_a_server_is_given_to_nobody_else() -> Res<()> {
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let mut taken = VecDeque::new();
                while !done.load(Ordering::Acquire) {
                    // A refused round (no port or descriptor left) only makes
                    // this one weaker.
                    if let Ok(listener) = TcpListener::bind(("127.0.0.1", 0))
                        && let Ok(at) = listener.local_addr()
                        && let Ok(stream) = TcpStream::connect(at)
                    {
                        taken.push_back((listener, stream));
                    }
                    if taken.len() > 32 {
                        taken.pop_front();
                    }
                }
            });
        }
        let lost = (0..ROUNDS)
            .filter(|_| {
                let Ok(ports) = free_ports(1) else {
                    return true;
                };
                // What a fixture does before its server binds: start a thread.
                std::thread::sleep(Duration::from_millis(2));
                TcpListener::bind(("127.0.0.1", ports[0])).is_err()
            })
            .count();
        done.store(true, Ordering::Release);
        if lost == 0 {
            Ok(())
        } else {
            Err(format!(
                "{lost} of {ROUNDS} picked ports were taken before the bind"
            ))
        }
    })
}

/// Unit: the hazard is between two tests of one binary, and no server is
/// involved. A probe copied into a forked child must neither answer a
/// connection (a fixture would take that for its server, which then closes
/// it) nor keep the server from binding.
#[test]
fn a_picked_port_neither_answers_nor_refuses_the_bind_while_processes_spawn() -> Res<()> {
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
                    return Err(format!("round {round}: picked port {port} answers"));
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

/// ARCHITECTURE, "A volume": one server at a time has a tree, by `flock`. A
/// server that has stopped has let it go, though a process another thread is
/// starting still holds a copy of every descriptor until it execs.
#[test]
fn a_stopped_server_has_let_its_tree_go_while_processes_spawn() -> Res<()> {
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while !done.load(Ordering::Acquire) {
                    // A failed spawn only makes this round weaker.
                    let _ = Command::new("true").status();
                }
            });
        }
        let restarted = (|| {
            let mut server = Server::single("wirefx-relock", false)?;
            for round in 0..300 {
                server = server
                    .restart()
                    .map_err(|e| format!("round {round}: {e}"))?;
            }
            Ok(())
        })();
        done.store(true, Ordering::Release);
        restarted
    })
}

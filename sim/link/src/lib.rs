//! A client's own way to the server: TCP forwarded both ways, broken and healed on demand, with blocking sockets and threads.
//!
//! A held link loses nothing: on heal the bytes arrive in order. A cut resets every connection, so what was held is lost with it.

use std::io::{self, Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

const HEALTHY: u8 = 0;
/// Nothing passes either way.
const SILENT: u8 = 1;
/// Nothing comes back from the server.
const LOSE_REPLIES: u8 = 2;

#[derive(Default)]
struct Net {
    state: AtomicU8,
    cuts: AtomicU64,
}

/// The handle of one link. Every clone switches the same one.
#[derive(Clone, Default)]
pub struct Link(Arc<Net>);

impl Link {
    /// Reset every connection now open.
    pub fn cut(&self) {
        self.0.cuts.fetch_add(1, Ordering::SeqCst);
    }

    pub fn silence(&self) {
        self.0.state.store(SILENT, Ordering::SeqCst);
    }

    pub fn lose_replies(&self) {
        self.0.state.store(LOSE_REPLIES, Ordering::SeqCst);
    }

    /// Heal. Replies held by [`Self::lose_replies`] are lost, with their connections.
    pub fn heal(&self) {
        if self.0.state.swap(HEALTHY, Ordering::SeqCst) == LOSE_REPLIES {
            self.cut();
        }
    }

    /// Forward what comes to `port` to `upstream`, on threads of the caller's process.
    pub fn serve(&self, port: u16, upstream: u16) -> io::Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", port))?;
        let link = self.clone();
        std::thread::spawn(move || {
            while let Ok((client, _)) = listener.accept() {
                // Refused: the client sees its connection end, as it would a reset.
                let Ok(server) = TcpStream::connect(("127.0.0.1", upstream)) else { continue };
                let cuts = link.0.cuts.load(Ordering::SeqCst);
                for (from, to, reply) in [(&client, &server, false), (&server, &client, true)] {
                    let (Ok(from), Ok(to)) = (from.try_clone(), to.try_clone()) else { continue };
                    let net = Arc::clone(&link.0);
                    std::thread::spawn(move || pump(&net, cuts, from, to, reply));
                }
            }
        });
        Ok(())
    }
}

fn pump(net: &Net, cuts: u64, mut from: TcpStream, mut to: TcpStream, reply: bool) {
    let mut held = Vec::new();
    let mut chunk = [0; 16 << 10];
    let mut over = false;
    if from.set_read_timeout(Some(Duration::from_millis(20))).is_err() {
        return;
    }
    while net.cuts.load(Ordering::SeqCst) == cuts {
        let state = net.state.load(Ordering::SeqCst);
        if state == SILENT || state == LOSE_REPLIES && reply {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        if !held.is_empty() {
            if to.write_all(&held).is_err() {
                break;
            }
            held.clear();
        }
        if over {
            break;
        }
        match from.read(&mut chunk) {
            Ok(0) => over = true,
            // Sent on only if the link still passes it.
            Ok(n) => held.extend_from_slice(&chunk[..n]),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
    }
    // Either way ends both.
    drop(from.shutdown(Shutdown::Both));
    drop(to.shutdown(Shutdown::Both));
}

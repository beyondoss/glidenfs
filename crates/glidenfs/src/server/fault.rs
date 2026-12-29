//! Fixture builds only: a fault a test asks of one volume, by writing its name
//! into `ROOT/.glidenfs-fault`.
#![allow(clippy::disallowed_methods, reason = "a fixture's own trigger files")]
use crate::fence::Fence;
use std::{io, path::Path};

const FILE: &str = ".glidenfs-fault";

/// `start` fails every opening while the file says so.
pub(super) fn at_open(root: &str) -> io::Result<()> {
    match std::fs::read_to_string(Path::new(root).join(FILE)) {
        Ok(name) if name == "start" => Err(io::Error::other("fixture fault at start")),
        _ => Ok(()),
    }
}

/// `panic` panics one request of the volume, once.
pub(super) fn at_beat(fence: &Fence, root: &str) {
    let file = Path::new(root).join(FILE);
    let asked = std::fs::read_to_string(&file).is_ok_and(|name| name == "panic");
    if asked && std::fs::remove_file(&file).is_ok() {
        fence.run("fixture", || {
            std::panic::resume_unwind(Box::new("fixture fault: panic"))
        });
    }
}

/// `stuck` holds the volume's close, as a disk that does not answer would,
/// while the file says so.
pub(super) fn at_close(root: &str) {
    let file = Path::new(root).join(FILE);
    while std::fs::read_to_string(&file).is_ok_and(|name| name == "stuck") {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

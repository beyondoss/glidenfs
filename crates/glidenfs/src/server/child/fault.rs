//! Fixture builds only: a fault a test asks of one export's process, by
//! writing its name into `ROOT/.glidenfs-fault`. It is how the isolation tests
//! make one tenant panic, exhaust memory, spin or hang.
#![allow(clippy::disallowed_methods, reason = "a fixture's own trigger files")]
use std::{
    io,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

/// The most the memory fault takes where no cgroup stops it.
const MEMORY_STOP: usize = 2 << 30;
/// Threads the spin fault starts.
const SPINNERS: usize = 64;

pub(super) struct Faults(PathBuf);

impl Faults {
    pub(super) fn new(root: &Path) -> Self {
        Self(root.join(".glidenfs-fault"))
    }

    /// `start` fails every start while the file says so: a crash loop.
    pub(super) fn at_start(&self) -> io::Result<()> {
        match std::fs::read_to_string(&self.0) {
            Ok(name) if name == "start" => Err(io::Error::other("fixture fault at start")),
            _ => Ok(()),
        }
    }

    /// The others run once: the file is removed first, so the process that
    /// replaces this one serves.
    pub(super) fn at_beat(&self) {
        let Ok(name) = std::fs::read_to_string(&self.0) else {
            return;
        };
        if name == "start" || std::fs::remove_file(&self.0).is_err() {
            return;
        }
        match name.as_str() {
            "panic" => std::panic::resume_unwind(Box::new("fixture fault: panic")),
            "memory" => exhaust_memory(),
            "spin" => (0..SPINNERS).for_each(|_| {
                thread::spawn(|| {
                    loop {
                        std::hint::spin_loop();
                    }
                });
            }),
            "hang" => loop {
                thread::sleep(Duration::from_secs(1));
            },
            _ => {}
        }
    }
}

fn exhaust_memory() {
    let mut held = Vec::new();
    while held.len() * (16 << 20) < MEMORY_STOP {
        held.push(std::hint::black_box(vec![1_u8; 16 << 20]));
    }
    std::process::abort();
}

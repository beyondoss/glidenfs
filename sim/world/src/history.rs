//! The history as it is written: one event a line on stdout, as it happens, so a world that dies has told what it saw.

use sim_story::history::Object;
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Default)]
struct Seen {
    ids: u64,
    objects: Vec<Vec<u8>>,
    /// How often the volume went back to a copy.
    returns: u32,
}

#[derive(Clone)]
pub(crate) struct History {
    begun: Instant,
    seen: Arc<Mutex<Seen>>,
}

impl History {
    pub(crate) fn new() -> Self {
        Self { begun: Instant::now(), seen: Arc::default() }
    }

    pub(crate) fn now(&self) -> u64 {
        self.begun.elapsed().as_micros() as u64
    }

    pub(crate) fn id(&self) -> u64 {
        let mut seen = self.seen.lock().expect("no panic");
        seen.ids += 1;
        seen.ids
    }

    pub(crate) fn restored(&self) {
        self.seen.lock().expect("no panic").returns += 1;
    }

    pub(crate) fn returns(&self) -> u32 {
        self.seen.lock().expect("no panic").returns
    }

    pub(crate) fn object(&self, fh: &[u8]) -> Object {
        let mut seen = self.seen.lock().expect("no panic");
        let at = seen.objects.iter().position(|o| o == fh).unwrap_or_else(|| {
            seen.objects.push(fh.to_vec());
            seen.objects.len() - 1
        });
        at as Object
    }

    pub(crate) fn tell(&self, event: impl serde::Serialize) {
        let mut line = serde_json::to_vec(&event).expect("an event is data");
        line.push(b'\n');
        std::io::stdout().write_all(&line).and_then(|()| std::io::stdout().flush()).expect("stdout");
    }
}

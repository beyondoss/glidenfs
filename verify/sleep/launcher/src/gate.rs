//! Where the exam holds the launcher, by files alone: while `gates/POINT`
//! exists and is empty or names the volume, the launcher does not pass POINT
//! and says it arrived with `gates/POINT.at.VOLUME`. Points: `stop` (a `STOP`
//! not sent), `rest` (a resting volume's clock), `start` (an `ADD` not sent),
//! `added` (sent), `umounted`, `drained` (inside a release), `attached`.
//! `gates/update` asks for the server to be replaced, once. A real launcher
//! has none of this.

use std::{fs, path::PathBuf, thread, time::Duration};

#[derive(Clone)]
pub(crate) struct Gates(PathBuf);

impl Gates {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self(directory)
    }

    /// Whether `point` holds `name` back; if so, say that it arrived.
    pub(crate) fn held(&self, point: &str, name: &str) -> bool {
        let gate = self.0.join(point);
        let Ok(only) = fs::read_to_string(&gate) else {
            return false;
        };
        let held = only.is_empty() || only.lines().any(|l| l == name);
        if held {
            // The exam waits for this file; a write that fails hangs it, which
            // it reports.
            let _lost = fs::write(self.0.join(format!("{point}.at.{name}")), []);
        }
        held
    }

    /// Wait on a thread of a disk or an `ADD` while `point` holds `name`.
    pub(crate) fn pass(&self, point: &str, name: &str) {
        while self.held(point, name) {
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub(crate) fn asked_to_update(&self) -> bool {
        fs::remove_file(self.0.join("update")).is_ok()
    }
}

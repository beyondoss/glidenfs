#!/usr/bin/env python3
"""m3.py SRC: count, in a copy of the source built for measuring only, how often
a lent folder is listed again because a node below it was forgotten (audit M3).
Each listing says so in the client's log, with its names and its time."""
import pathlib
import sys

src = pathlib.Path(sys.argv[1]) / "crates/client/src"


def sub(path, old, new):
    text = (src / path).read_text()
    if text.count(old) != 1:
        sys.exit(f"m3.py: {path}: {text.count(old)} times: {old!r}")
    (src / path).write_text(text.replace(old, new))


sub("lib.rs", "/// One line for whoever watches the process.", """pub(crate) mod m3 {
    static LOST: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    pub fn dropped(folder: String) {
        let mut lost = LOST.lock().unwrap();
        if !lost.contains(&folder) {
            lost.push(folder);
        }
    }
    pub fn taken(folder: &str) -> bool {
        let mut lost = LOST.lock().unwrap();
        let before = lost.len();
        lost.retain(|f| f != folder);
        lost.len() < before
    }
}

/// One line for whoever watches the process.""")
sub("tree/mod.rs", """        for folder in record.parents.into_iter().chain(folders) {
            if let Some(folder) = self.nodes.get_mut(&folder) {""", """        for folder in record.parents.into_iter().chain(folders) {
            let m3 = format!("{folder:?}");
            if let Some(folder) = self.nodes.get_mut(&folder) {
                if folder.names.complete && folder.filled.is_some() {
                    crate::m3::dropped(m3);
                    crate::log(format_args!("M3 dropped"));
                }""")
sub("mount/own/fill.rs", """        let found = match self.everything(asked.caller.cred(), &handle.0) {""", """        let m3_again = crate::m3::taken(&format!("{folder:?}"));
        let m3_began = Instant::now();
        let found = match self.everything(asked.caller.cred(), &handle.0) {""")
sub("mount/own/fill.rs", """        let mut state = self.owner.state();
        // A name was made, moved or taken here since""", """        crate::log(format_args!(
            "M3 listed again={} names={} us={}",
            u8::from(m3_again),
            found.len(),
            m3_began.elapsed().as_micros()
        ));
        let mut state = self.owner.state();
        // A name was made, moved or taken here since""")

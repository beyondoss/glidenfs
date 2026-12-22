//! R2's negative control: `no_std` only drops the implicit import, so asking
//! for std back is legal on the host. `check.sh` shows the std-less target
//! refuses it.

extern crate std;

/// Opens a file.
pub fn file() {
    let _ = std::fs::File::open("x");
}

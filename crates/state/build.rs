//! `glidenfs-state`'s `mut_*` features are faults too: the one release guard
//! (crates/kernels/build.rs) covers them.
#[path = "../kernels/build.rs"]
mod guard;

fn main() {
    println!("cargo::rerun-if-changed=../kernels/build.rs");
    guard::main();
}

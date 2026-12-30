fn main() {
    // The libraries the world loads must bind their libc calls to simos's, which are in this program.
    println!("cargo:rustc-link-arg-bins=-rdynamic");
    // The wire client of the repo's tests asks Cargo where tests may write. A world writes in its run's directory.
    println!("cargo:rustc-env=CARGO_TARGET_TMPDIR=.");
}

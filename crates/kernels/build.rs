//! The `mut_*` features are deliberate faults: negative controls that the
//! proofs and tests must catch. `--all-features` turns them all on, so a
//! release build with any of them fails here instead of producing a server
//! that, for one, admits any principal.
/// The build script of this crate and of `glidenfs-state`, which includes it.
pub(crate) fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let release = std::env::var("PROFILE").is_ok_and(|profile| profile == "release");
    let faults: Vec<String> = std::env::vars_os()
        .filter_map(|(name, _)| name.into_string().ok())
        .filter_map(|name| name.strip_prefix("CARGO_FEATURE_").map(str::to_lowercase))
        .filter(|feature| feature.starts_with("mut_"))
        .collect();
    assert!(
        !release || faults.is_empty(),
        "faulty kernel variants cannot be built for release: {faults:?}"
    );
}

# GlideNFS

GlideNFS is a Rust project for serving shared filesystems over NFSv4.1. The first intended backend is a filesystem on a GlideFS block device.

This workspace contains the initial library and development checks. It does not yet accept connections or serve mounts. Publishing is disabled pending a license and release review.

## Development

Use Rust 1.92.0 with Clippy and rustfmt. From this directory, run

```sh
mise run check
```

Mise runs the Cargo commands in [mise.toml](mise.toml) directly. Rustup reads the toolchain pin from `rust-toolchain.toml`. The workspace has its own lockfile and builds independently with `cargo build --locked`.

The task checks formatting, runs Clippy across all targets, tests documentation examples alongside the test suite, generates API documentation and builds in release mode. Warnings fail the check. Release builds keep integer overflow checks enabled.

## Contributing

* Add crates under `crates/`. Inherit the workspace edition, Rust version and publishing policy. Every member must set `workspace = true` under `[lints]`.
* All project Rust code must compile with `unsafe_code = "forbid"`. This includes build scripts, tests, examples and binaries. Copy the `doc(test(...))` attribute from the library root into each new library so rustdoc applies the policy to its examples. Review dependencies separately because Cargo applies project lints only to workspace members.
* Treat wire lengths, offsets and file handles as untrusted. Check bounds and use fallible conversions. Return a typed error for invalid input. Clippy rejects unchecked indexing, lossy integer casts and explicit panic shortcuts.
* For a protocol change, identify the relevant specification section, add a failing case and check the result against an independent implementation. Keep benchmark shortcuts out of the server.

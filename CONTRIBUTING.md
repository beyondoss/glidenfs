# Contributing to GlideNFS

## Testing

Use Rust 1.92.0 with Clippy and rustfmt. From this directory, run

```sh
mise run check
```

Rustup reads the pin in `rust-toolchain.toml`. To reuse Rust compilations
across worktrees, install [Mr Boxington](https://mr-boxington.jdx.dev/setup)
and run `mbx setup` once. Mise picks up its Cargo shim. Use
`mise exec -- cargo build --locked` or an activated Mise shell.
Without the shim the same commands use ordinary Cargo.

In a fresh worktree `target` links to an mbx-managed directory. The
compiler cache is shared. Final binaries stay separate for each checkout.
Explicit `CARGO_TARGET_DIR` values take precedence. An existing
`target/duvet` directory disables automatic adoption so private results
stay in place. Use a checkout with a real `target` directory for retained
evidence. A managed link leads to disposable cache storage. The build
recorder disables mbx and uses fresh Cargo targets.

Avoid
`--all-features` for workspace builds because it activates a
[deliberate replay fault](verify/replay.md#negative-controls).

The task checks formatting, runs Clippy across all targets, tests documentation examples alongside the test suite, generates API documentation and builds in release mode. Warnings fail the check. Release builds keep integer overflow checks enabled.

Run `mise run verify:requirements` once to enable the [NFS verification
worklist](verify/duvet/README.md#automatic-worklist). After setup, each
`mise run check` refreshes `target/duvet/worklist.md` from cached standards.

Use `mise run verify:evidence` to [record a fresh release build](verify/duvet/README.md#recording-a-build)
with its test results, kernel proofs, Linux comparisons and upstream cases.

To compare with Linux nfsd, see the [verification loop](verify/README.md) for local setup, the [first measurements](verify/results.md) and the [qualification criteria](ARCHITECTURE.md#what-would-qualify-a-release). With the Linux fixtures and pinned upstream client installed, run `mise run verify:control` to calibrate against Linux alone. After `mise run check`, run `CANDIDATE=target/release/glidenfs mise run verify` for an actual comparison. The candidate runs locally with your permissions. Use a trusted development binary.

## Code guidelines

* Add crates under `crates/`. Inherit the workspace edition, Rust version and publishing policy. Every member must set `workspace = true` under `[lints]`.
* All project Rust code must compile with `unsafe_code = "forbid"`, but for two crates that deny it and allow one audited module: the client's request buffers and `writeout`, the one call (`sync_file_range`) with no safe binding. This includes build scripts, tests, examples and binaries. Copy the `doc(test(...))` attribute from the library root into each new library so rustdoc applies the policy to its examples. Review dependencies separately because Cargo applies project lints only to workspace members.
* Treat wire lengths, offsets and file handles as untrusted. Check bounds and use fallible conversions. Return a typed error for invalid input. Clippy rejects unchecked indexing, lossy integer casts and explicit panic shortcuts.
* For a protocol change, identify the relevant specification section, add a failing case and check the result against an independent implementation. Keep benchmark shortcuts out of the server.

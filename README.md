# GlideNFS

GlideNFS is an experimental Rust NFSv4.1 server. One process can serve multiple
volumes, and multiple Linux clients can share a volume. The [local tests](verify/results.md)
exercise ext4 on both a raw image and a GlideFS NBD export.

**Use disposable data on a trusted machine.** The current server implements a
subset of NFSv4.1. Anyone who can reach a default listener has access to
its export. The optional [Kerberos integrity test](verify/kerberos.md)
restricts each listener to one principal and exercises live revocation
and restart with a revoked export.
The [restart tests](verify/restart.md) exercise opt-in recovery of file
handles, opens and byte-range locks on ext4. Production authentication,
delegations and recovery after storage loss remain unfinished.
See [architecture and limits](ARCHITECTURE.md).

The server is started through `glidenfs-prepare`, run once as root, and serves
each volume in a process confined to it, with real file owners.
[Starting it](ARCHITECTURE.md#starting-it) has the command and how to make
[a volume](ARCHITECTURE.md#a-volume).

**Do not share a live SQLite database across ordinary NFS mounts.**
After a writer died, another client read an uncommitted row on both
GlideNFS and Linux nfsd. SQLite's integrity check passed in that state.
See the [writer crash results](verify/results.md#sqlite-writer-crash).

## Development

Use Rust 1.92.0 with Clippy and rustfmt. The local check also needs
MIT Kerberos development headers, pkg-config and libclang. The default
`cargo build --locked` has no Kerberos dependency. From this directory, run

```sh
mise run check
```

A server to release is built one way, `mise run release`
(`verify/release.sh`): static-pie, then each built file is checked to be that.
See [the release build](ARCHITECTURE.md#the-release-build).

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

The check enables Kerberos on the server and verifier. Avoid
`--all-features` for workspace builds because it activates a
[deliberate replay fault](verify/replay.md#negative-control).

The task checks formatting, runs Clippy across all targets, tests documentation examples alongside the test suite, generates API documentation and builds in release mode. Warnings fail the check. Release builds keep integer overflow checks enabled.

Run `mise run verify:requirements` once to enable the [NFS verification
worklist](verify/duvet/README.md#automatic-worklist). After setup, each
`mise run check` refreshes `target/duvet/worklist.md` from cached standards.

Use `mise run verify:evidence` to [record a fresh release build](verify/duvet/README.md#recording-a-build)
with its test results, kernel proofs, Linux comparisons and upstream cases.

## Comparing with Linux nfsd

See the [verification loop](verify/README.md) for local setup, the [first measurements](verify/results.md) and the [qualification criteria](ARCHITECTURE.md#what-would-qualify-a-release). With the Linux fixtures and pinned upstream client installed, run `mise run verify:control` to calibrate against Linux alone. After `mise run check`, run `CANDIDATE=target/release/glidenfs mise run verify` for an actual comparison. The candidate runs locally with your permissions. Use a trusted development binary.

## Contributing

* Add crates under `crates/`. Inherit the workspace edition, Rust version and publishing policy. Every member must set `workspace = true` under `[lints]`.
* All project Rust code must compile with `unsafe_code = "forbid"`, but for two crates that deny it and allow one audited module: the client's request buffers and `writeout`, the one call (`sync_file_range`) with no safe binding. This includes build scripts, tests, examples and binaries. Copy the `doc(test(...))` attribute from the library root into each new library so rustdoc applies the policy to its examples. Review dependencies separately because Cargo applies project lints only to workspace members.
* Treat wire lengths, offsets and file handles as untrusted. Check bounds and use fallible conversions. Return a typed error for invalid input. Clippy rejects unchecked indexing, lossy integer casts and explicit panic shortcuts.
* For a protocol change, identify the relevant specification section, add a failing case and check the result against an independent implementation. Keep benchmark shortcuts out of the server.

## License

GlideNFS is licensed under the [GNU Affero General Public License, version 3](LICENSE).

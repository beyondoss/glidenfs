# GlideNFS

Shared volumes for sandboxes that you can snapshot and fork. Many on one machine, cheap while idle, each walled off from the rest.

GlideNFS is an NFSv4.1 server written in Rust. Stock Linux clients mount it. It is experimental.

## The big idea

A volume is its own ext4 file system, served by its own process. That process can be stopped, restarted or put to sleep without touching its neighbours.

- Snapshots and forks. Put a volume on [GlideFS](https://github.com/beyondoss/glidefs#core-properties) and you can snapshot it and fork it, from its current state or from a snapshot. Both are copy-on-write: no data is copied. A copy holds what had reached the block device: fsynced writes, not everything a client or server still has in memory. [Start it as an older copy](ARCHITECTURE.md#starting-from-an-older-copy).
- Small when idle. An idle volume costs 887 KiB of server memory, [measured at 96 idle volumes](ARCHITECTURE.md#what-an-idle-volume-costs). The ext4 mount and the storage under it are extra.
- Dense. One server takes up to [256 volumes](crates/kernels/src/descriptors.rs) and [1,088 connections](ARCHITECTURE.md#what-one-tenant-can-make-the-server-hold).
- Walled off. Each volume's process is [confined](ARCHITECTURE.md#real-file-owners) to its own user namespace, two mounts, a seccomp filter and a cgroup. One tenant's crash or memory blowout [stays its own](ARCHITECTURE.md#one-process-per-export).
- Real file owners. Requests act as the calling user and the Linux kernel decides what that user may do. `chown` works. Root squash is a flag.
- Sleeps. A launcher can stop an idle volume, release its disk and [wake it on the next connection](ARCHITECTURE.md#sleeping-volumes). The decisions are in the server's code; the only launcher in this repo is a test one.
- Quiet restarts. 30 planned whole-server restarts under load [failed no calls](ARCHITECTURE.md#what-happens-when-something-fails), the same as Linux nfsd.

## Checked, not hoped

- Decisions such as who may connect, when a process restarts and when a volume sleeps are pure functions [proved with Verus](crates/kernels/src), with no bound.
- [Stateright models](crates/kernels/tests) run those same functions, not copies of them.
- 324 [planted bugs](verify/faults.sh). Each must turn a check red.
- A [power-cut harness](verify/powercut/powercut.py) rebuilds the disk a cut would leave and checks what the client was promised.
- Real clients and upstream suites are [compared with Linux nfsd](verify/README.md): pynfs, xfstests and Connectathon. [Results](verify/results.md), including where GlideNFS differs.

## Before you use it

Use disposable data on a trusted machine.

- The server implements a subset of NFSv4.1. Production authentication, delegations and recovery after storage loss are unfinished. See [limits](ARCHITECTURE.md#limits-of-this-implementation).
- A release build [admits only granted peers](ARCHITECTURE.md#who-can-access-a-volume): Kerberos principals, or addresses the host vouches for (`--attested`). `--attested` is only as strong as the host's anti-spoofing, and root inside a client can claim any user.
- After a server crash, an `unlink` or `rename` that happened can [report "no such file"](ARCHITECTURE.md#what-happens-when-something-fails).
- `fsync` is durable on the server's disk. On a GlideFS volume (a block device backed by object storage), [upload to object storage happens afterwards](verify/linux/persistent.md), so it is not durable off the machine when `fsync` returns. See [what is durable when](ARCHITECTURE.md#what-is-durable-when).
- Do not share a live SQLite database across ordinary NFS mounts. After a writer died, another client read an uncommitted row on both GlideNFS and Linux nfsd. SQLite's integrity check passed in that state. See the [writer crash results](verify/results.md#sqlite-writer-crash).

## Jobs

### Decide whether it fits

You want shared volumes for many tenants on one machine.

- Isolation: [one process per volume](ARCHITECTURE.md#one-process-per-export), [who can access it](ARCHITECTURE.md#who-can-access-a-volume).
- Cost: [idle memory](ARCHITECTURE.md#what-an-idle-volume-costs), [per-tenant limits](ARCHITECTURE.md#what-one-tenant-can-make-the-server-hold).
- What is missing: [limits](ARCHITECTURE.md#limits-of-this-implementation) and [what would qualify a release](ARCHITECTURE.md#what-would-qualify-a-release).

Speed is not yet a reason to choose it. A faster guest client is in progress and [not wired in](ARCHITECTURE.md#client-fuse-transport-not-wired).

### Start a server and make a volume

Build:

```sh
cargo build --locked --release -p glidenfs -p glidenfs-prepare
```

As root, [make a volume](ARCHITECTURE.md#a-volume) on an empty block device:

```sh
ROOT=/srv/volumes/a
mkdir -p $ROOT && mkfs.ext4 DEVICE && mount DEVICE $ROOT
mkdir -p $ROOT/v000 $ROOT/private && chmod 700 $ROOT $ROOT/private && chmod 755 $ROOT/v000
head -c 32 /dev/urandom >$ROOT/private/.glidenfs-key
printf GNFSNEW1 >$ROOT/private/.glidenfs-epoch
chmod 600 $ROOT/private/.glidenfs-key $ROOT/private/.glidenfs-epoch
chown -R 4294967294:4294967294 $ROOT/private
```

Copy `glidenfs` and `glidenfs-prepare` from `target/release` to `/usr/local/bin`, and save this there as `gnfs-start`, executable. `SERVER_IP` is the address clients dial, `CLIENT_IP` the one client allowed in, `5000` an ordinary user, and `268435456` the first of a free range of host ids.

```sh
#!/bin/sh
cg=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
exec /usr/local/bin/glidenfs-prepare --user 5000:5000 --cgroup "$cg" \
  --export SERVER_IP 2049 /srv/volumes/a CLIENT_IP 268435456 \
  -- /usr/local/bin/glidenfs --cgroup "$cg" 536870912 1280 --recovery --attested
```

Run it in a delegated cgroup, then mount from the client:

```sh
sudo systemd-run --unit=gnfs -p Delegate=yes -p KillMode=control-group /usr/local/bin/gnfs-start
sudo mount -t nfs4 -o vers=4.1,port=2049,proto=tcp,sec=sys,hard SERVER_IP:/v000 /mnt
```

Every flag, the launcher protocol and failure handling: [starting it](ARCHITECTURE.md#starting-it). The idmapped mounts need util-linux 2.39 or later.

### Snapshot or fork a volume

GlideFS does this on the block device under the volume, through its [API](https://github.com/beyondoss/glidefs#api). Mount the copy as its own `VOLUME_ROOT`.

A copy carries the source's client records. Before its first start, remove them so no client of the source can reclaim locks on the copy:

```sh
rm -f $ROOT/private/.glidenfs-clients
```

A launcher passes `--restored` to `glidenfs-prepare --add` instead. See [starting from an older copy](ARCHITECTURE.md#starting-from-an-older-copy).

### Run the checks

Use Rust 1.92.0 with Clippy and rustfmt. The local check also needs
MIT Kerberos development headers, pkg-config and libclang. The default
`cargo build --locked` has no Kerberos dependency. From this directory, run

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

The check enables Kerberos on the server and verifier. Avoid
`--all-features` for workspace builds because it activates a
[deliberate replay fault](verify/replay.md#negative-controls).

The task checks formatting, runs Clippy across all targets, tests documentation examples alongside the test suite, generates API documentation and builds in release mode. Warnings fail the check. Release builds keep integer overflow checks enabled.

Run `mise run verify:requirements` once to enable the [NFS verification
worklist](verify/duvet/README.md#automatic-worklist). After setup, each
`mise run check` refreshes `target/duvet/worklist.md` from cached standards.

Use `mise run verify:evidence` to [record a fresh release build](verify/duvet/README.md#recording-a-build)
with its test results, kernel proofs, Linux comparisons and upstream cases.

### Compare with Linux nfsd

See the [verification loop](verify/README.md) for local setup, the [first measurements](verify/results.md) and the [qualification criteria](ARCHITECTURE.md#what-would-qualify-a-release). With the Linux fixtures and pinned upstream client installed, run `mise run verify:control` to calibrate against Linux alone. After `mise run check`, run `CANDIDATE=target/release/glidenfs mise run verify` for an actual comparison. The candidate runs locally with your permissions. Use a trusted development binary.

### Contribute

* Add crates under `crates/`. Inherit the workspace edition, Rust version and publishing policy. Every member must set `workspace = true` under `[lints]`.
* All project Rust code must compile with `unsafe_code = "forbid"`, but for two crates that deny it and allow one audited module: the client's request buffers and `writeout`, the one call (`sync_file_range`) with no safe binding. This includes build scripts, tests, examples and binaries. Copy the `doc(test(...))` attribute from the library root into each new library so rustdoc applies the policy to its examples. Review dependencies separately because Cargo applies project lints only to workspace members.
* Treat wire lengths, offsets and file handles as untrusted. Check bounds and use fallible conversions. Return a typed error for invalid input. Clippy rejects unchecked indexing, lossy integer casts and explicit panic shortcuts.
* For a protocol change, identify the relevant specification section, add a failing case and check the result against an independent implementation. Keep benchmark shortcuts out of the server.

## License

GlideNFS is licensed under the [GNU Affero General Public License, version 3](LICENSE).

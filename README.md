# GlideNFS

Shared volumes for sandboxes: mount one volume in many at once, fork it without copying its data, and keep it for some tens of KiB of server memory while it is idle.

GlideNFS is an NFSv4.1 server written in Rust. Stock Linux clients mount it.

- **Snapshots and forks.** Put a volume on [GlideFS](https://github.com/beyondoss/glidefs#core-properties), a copy-on-write block device, then snapshot it or fork it. No data is copied. The copy holds fsynced writes, not what a client or server still has in memory.
- **Idle cost.** 1,000 idle volumes on one 16-CPU server (c8i.4xlarge) hold [20 MiB](ARCHITECTURE.md#what-an-idle-volume-costs), not counting their ext4 mounts and storage. A launcher can also [put a volume to sleep](ARCHITECTURE.md#sleeping-volumes): stop it, release its disk and wake it on the next connection.
- **One process.** One server serves every volume, [confined](ARCHITECTURE.md#what-hostile-code-in-the-server-can-do) to the volumes' own mounts with no `CAP_SYS_ADMIN` and a seccomp filter. A panic ends one volume. Each volume is sure of a floor of memory, descriptors and buffers and draws the rest from [shared pools](ARCHITECTURE.md#requests-and-replay), so one volume cannot take another's. A crash or memory exhaustion ends all of them, and code that takes over the server reaches every volume it has open.
- **File ownership.** Requests act as the calling user, the Linux kernel decides what that user may do, and `chown` works.
- **Restarts.** 30 planned whole-server restarts under load [failed no calls](ARCHITECTURE.md#what-happens-when-something-fails), the same as Linux nfsd.
- **Verification.** [Verus proofs](crates/kernels/src) of the server's decisions, [models that run the same code](crates/kernels/tests), [499 planted bugs](verify/faults.sh) that must each turn a check red, a [power-cut harness](verify/powercut/powercut.py), and [comparison with Linux nfsd](verify/README.md#real-client-filesystem-suites) on pynfs, xfstests and Connectathon.

## Status

Version 0.1. It passed its whole test suite and thousands of simulated power cuts. What it does not do:

- The server implements a subset of NFSv4.1: AUTH_SYS only, and no delegations. See [limits](ARCHITECTURE.md#limits-of-this-implementation) and [what would qualify a release](ARCHITECTURE.md#what-would-qualify-a-release).
- A release build [admits only granted peers](ARCHITECTURE.md#who-can-access-a-volume): addresses the host vouches for (`--attested`). `--attested` is only as strong as the host's anti-spoofing, and root inside a client can claim any user.
- Kerberos (RPCSEC_GSS) is not supported, as with EFS; RFC 8881 requires it, so GlideNFS does not meet that MUST.
- After a server crash, an `unlink` or `rename` that happened can [report "no such file"](ARCHITECTURE.md#what-happens-when-something-fails).
- `fsync` is durable on the server's disk. On GlideFS, [upload to object storage happens afterwards](verify/linux/persistent.md), so it is not durable off the machine when `fsync` returns. See [what is durable when](ARCHITECTURE.md#what-is-durable-when).
- Do not share a live SQLite database across ordinary NFS mounts. After a writer died, another client read an uncommitted row on both GlideNFS and Linux nfsd. SQLite's integrity check passed in that state. See the [writer crash results](verify/results.md#sqlite-writer-crash).
- The only sleeping-volume launcher in this repository is a [test one](verify/sleep/launcher/src/main.rs).
- The guest client of our own, [`glidenfs-client`](ARCHITECTURE.md#client-fuse-transport), which can borrow a folder and answer for it locally, is optional and new. No launcher here starts it yet; stock Linux clients do not need it.

## Install

Linux only. Starting the server needs util-linux 2.39 or later.

```sh
cargo build --locked --release -p glidenfs
```

## Usage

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

Copy `glidenfs` from `target/release` to `/usr/local/bin`. Start the server, then add the volume. `SERVER_IP` is the address clients dial, `CLIENT_IP` the one client allowed in, and `268435456` the first of a free range of host ids. If Linux's own NFS server runs on the machine, it holds port 2049: stop it or use another port.

```sh
sudo systemd-run --unit=gnfs -p TimeoutStopSec=90 \
  -p MemoryHigh=75% -p MemoryMax=85% /usr/local/bin/glidenfs \
  --control /run/glidenfs.sock --ids 268435456 --recovery --attested
sudo glidenfs add --control /run/glidenfs.sock --ids 268435456 SERVER_IP 2049 /srv/volumes/a CLIENT_IP
```

Then mount from the client:

```sh
sudo mount -t nfs4 -o vers=4.1,port=2049,proto=tcp,sec=sys,hard SERVER_IP:/v000 /mnt
```

To run it as a service that upgrades with no client noticing, install [`deploy/glidenfs.service`](deploy/glidenfs.service): after installing a new binary, `sudo systemctl reload glidenfs` [hands everything over](ARCHITECTURE.md#handing-over-to-a-new-server).

Every flag, the launcher protocol and failure handling: [starting it](ARCHITECTURE.md#starting-it). A launcher of your own talks to the [control socket](ARCHITECTURE.md#the-control-socket): `SOCK_SEQPACKET`, one command a message.

## Snapshots and forks

GlideFS does this on the block device under the volume, through its [API](https://github.com/beyondoss/glidefs#api). Mount the copy as its own `VOLUME_ROOT`.

A copy carries the source's client records. Before its first start, remove them so no client of the source can reclaim locks on the copy:

```sh
rm -f $ROOT/private/.glidenfs-clients
```

A launcher passes `restored` to `glidenfs add` instead. See [starting from an older copy](ARCHITECTURE.md#starting-from-an-older-copy).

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

## Contributing

* Add crates under `crates/`. Inherit the workspace edition, Rust version and publishing policy. Every member must set `workspace = true` under `[lints]`.
* All project Rust code must compile with `unsafe_code = "forbid"`, but for two crates that deny it and allow one audited module: the client's request buffers and `writeout`, the one call (`sync_file_range`) with no safe binding. This includes build scripts, tests, examples and binaries. Copy the `doc(test(...))` attribute from the library root into each new library so rustdoc applies the policy to its examples. Review dependencies separately because Cargo applies project lints only to workspace members.
* Treat wire lengths, offsets and file handles as untrusted. Check bounds and use fallible conversions. Return a typed error for invalid input. Clippy rejects unchecked indexing, lossy integer casts and explicit panic shortcuts.
* For a protocol change, identify the relevant specification section, add a failing case and check the result against an independent implementation. Keep benchmark shortcuts out of the server.

## License

GlideNFS is licensed under the [GNU Affero General Public License, version 3](LICENSE).

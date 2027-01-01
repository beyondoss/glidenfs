# GlideNFS

**Work locally on a shared filesystem.**

Give AI agents one persistent workspace across sandboxes. Build in one,
test in another, or [fork the workspace with GlideFS](#fork-a-workspace)
to try a change in isolation.

The GlideNFS client handles file operations locally in directories that
only one sandbox is using. It streams changes to the server and hands each
directory back when another agent needs it.

In [one AWS benchmark](verify/client-speed/RESULTS.md#what-crossed-the-network),
`npm ci` for Express sent **7,179 lookup requests** with the Linux NFS client
and **zero** with the GlideNFS client. The install took **2.73 seconds** on
GlideNFS, **1.91 seconds** on local ext4 and **29.57 seconds** on Amazon EFS.

[Try it locally](#quickstart) · [Deploy](DEPLOYMENT.md) · [Benchmarks](verify/client-speed/RESULTS.md) · [Architecture](ARCHITECTURE.md) · [Status](#status-and-limits)

## Developer workloads

| Workload | Local ext4 | GlideNFS client | Linux client on GlideNFS | Linux nfsd | AWS EFS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Git clone | 0.56 s | 0.94 s | 1.34 s | 1.46 s | 6.35 s |
| Git status, warm | 5 ms | 40 ms | 77 ms | 52 ms | 609 ms |
| Git status, cold | 36 ms | 201 ms | 141 ms | 200 ms | 1,052 ms |
| `npm ci` | 1.91 s | 2.73 s | 6.28 s | 6.16 s | 29.57 s |
| Cargo build | 6.40 s | 8.47 s | 9.41 s | 9.22 s | 29.08 s |

We ran each command once per configuration on [`0bc987cc`](https://github.com/beyondoss/glidenfs/commit/0bc987ccebc2ee4d7b23694781aca64fd965cab8).
Both hosts were in the same AWS availability zone. Git cloned from a local
repository. npm and Cargo used cached dependencies. The timings measure
command completion. Durability guarantees differ across systems.
GlideNFS used local NVMe storage without GlideFS.

[See the test setup, timings through sync, and results for small files, large files and SQLite.](verify/client-speed/RESULTS.md)

## How agents share a workspace

GlideNFS pairs a filesystem client inside each sandbox with a multi-tenant
NFSv4.1 server. Both are written in Rust. Programs use ordinary files and
directories. You can also mount the same volume with the standard Linux
NFS client.

**Work in parallel.** One agent installs packages in `frontend/` while
another compiles code in `backend/`. The server can grant each sandbox
[ownership of its directory](ARCHITECTURE.md#ownership). The client
handles lookups, creates, renames, reads and writes locally. It logs
changes on the guest and sends them to the server in the background. An `fsync` waits for the server's disk.

**Share the result.** When a second agent opens a file in a directory
the first owns, the server recalls the directory. The first client sends
pending changes and lets cached names and attributes expire. Both agents
keep using the same paths throughout.

**Keep mounts alive across upgrades.** One client process serves all
the mounts in a sandbox. With the [service manager holding the mount
descriptors](ARCHITECTURE.md#the-clients-mount), a replacement process
can pick up open files, locks and pending requests after an upgrade or
a crash.

### What a handoff costs

In the AWS comparison, reading a file through a second mount in the same
guest immediately after a write took **507 ms** with the GlideNFS client
and **1.12 ms** with the Linux client on GlideNFS. Frequent handoffs are
where the stock client has an advantage.

The GlideNFS client now counts the cache expiry interval from the last
time it handed a name or attribute to the kernel. In a [separate test](verify/client-speed/RESULTS.md#directory-handoff),
the read took **506 ms** immediately after a write and **7.58 ms** when
the first mount had already been idle for 1.2 seconds. Each figure is the
upper median of 20 reads.

## Fork a workspace

When two agents need to edit the same files independently, prepare a
workspace once, sync it and give each agent a writable fork. With
[GlideFS](https://github.com/beyondoss/glidefs) underneath ext4, forks
share the original data until it changes.

```text
   Builder         Tester              Experiment
      |               |                     |
      +-------+-------+                     |
              | NFSv4.1                     | NFSv4.1
   +----------+-----------------------------+---------+
   |                     GlideNFS                     |
   +----------+-----------------------------+---------+
              |                             |
       Shared ext4 volume           Forked ext4 volume
              |                             |
              +---------- GlideFS ----------+
                            |
                       Async upload
                            |
                      Object storage
```

Sharing works on ext4 alone. GlideFS provides [snapshots and forks](DEPLOYMENT.md#snapshots-and-forks).
Flush pending writes before taking a snapshot. Upload to object storage
continues after `fsync` returns.

## Idle volumes

One process serves all volumes. An idle volume needs no thread of its own.

| In a [1,000-volume idle test](ARCHITECTURE.md#what-an-idle-volume-costs) | Server total |
| --- | ---: |
| Resident memory | 20 MiB |
| Threads | 4 |
| Open file descriptors | 11,014 |

Measured on a 16-vCPU c8i.4xlarge running Linux 6.12. The memory figure
excludes ext4 mounts, kernel objects, loop devices and underlying storage.

## Quickstart

**Try a local write while the server is paused.** The demo gives the GlideNFS client
a directory, pauses the server and checks that the client can create,
rename and read a file. It then resumes the server and verifies that a
second client can read the result and write back over standard Linux NFS.

Run as an ordinary user on x86-64 Linux with KVM access. See the
[demo prerequisites](DEPLOYMENT.md#demo-prerequisites).

```sh
git clone https://github.com/beyondoss/glidenfs
cd glidenfs
mise run demo
```

Look for these lines in the output.

```text
GlideNFS client acquired the directory.
Created, renamed and read a file locally with the server paused.
Linux NFS client read: build complete
GlideNFS client read: tests passed
Shared volume verified.
```

Both clients run in one disposable VM with separate network namespaces.
The demo uses the [benchmark entry point](crates/client/examples/br_mount.rs)
for a guest that is never snapshotted. For separate sandboxes, follow the
[GlideNFS client setup](DEPLOYMENT.md#mount-with-the-glidenfs-client).

## Status and limits

Version 0.1 implements a [subset of NFSv4.1](ARCHITECTURE.md#limits-of-this-implementation).
[Release qualification](ARCHITECTURE.md#what-would-qualify-a-release) remains open.

| Area | What to expect |
| --- | --- |
| Access | AUTH_SYS only. With [`--attested`](ARCHITECTURE.md#who-can-access-a-volume), the host must isolate tenant networks and prevent address spoofing. Client root can claim any user ID. The server lacks Kerberos (required by RFC 8881) and NFS delegations. |
| Durability | [`fsync`](ARCHITECTURE.md#what-is-durable-when) commits to the server's disk. GlideFS uploads later. If the host is lost, writes awaiting upload can be lost too. |
| Failures | A panic can stop one volume. A process crash or memory exhaustion affects all volumes. Compromise of the server exposes every open volume. |
| Retries | After a crash, a retried [`unlink` or `rename`](ARCHITECTURE.md#what-happens-when-something-fails) can report “no such file” even when the first attempt succeeded. |
| Applications | GlideNFS client mounts [can share a SQLite database](verify/owners/real/RESULTS.md#sqlite-shared-between-machines) in its default journal mode (tested with three mounts on one machine). Commits are slow, about 8 a second in all, and writers do not take turns. Do not share one between plain NFS clients with default mount options, or in WAL mode. Use polling for file watchers because `inotify` misses remote changes. |
| Sleep and wake | The [launcher protocol](ARCHITECTURE.md#sleeping-volumes) supports releasing a disk and waking on connection. This repo ships a [test launcher](verify/sleep/launcher/src/main.rs) only. |

## How we check correctness

An [earlier eight-volume test](ARCHITECTURE.md#what-happens-when-something-fails)
recorded zero failed calls across 30 planned restarts under load. That
test predates the current single-process design.

| Method | What it checks |
| --- | --- |
| [Verus proofs](crates/kernels/src) | Invariants of individual decisions, such as preventing overlapping directory grants |
| [Executable models](crates/kernels/tests) | How the same Rust decisions interact across different event orders |
| [Fault injection](verify/faults.sh) | Whether the expected checks fail when a deliberate bug is introduced |
| [Simulated power cuts](verify/powercut/powercut.py) | What survives an abrupt interruption |
| [Linux comparisons](verify/README.md#real-client-filesystem-suites) | Protocol and filesystem behavior against Linux nfsd using pynfs, xfstests and Connectathon |

See the [verification method](verify/methodology.md), [recorded results](verify/results.md)
and [ownership model exclusions](crates/kernels/src/ownership/mod.rs).

## Contributing

Run `mise run check` for formatting, Clippy, tests, documentation and a
release build. See [CONTRIBUTING.md](CONTRIBUTING.md) for toolchain setup,
build caching, verification and code guidelines.

## License

[GNU Affero General Public License, version 3](LICENSE)

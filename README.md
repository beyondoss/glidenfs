# GlideNFS

**Share a workspace across sandboxes. Let each AI agent work locally.**

GlideNFS is a multi-tenant NFSv4.1 server written in Rust. Mount the same
volume in several sandboxes with the standard Linux NFS client. The files
stay on the server when the sandboxes shut down.

An [experimental client](#how-directory-ownership-works) lets an agent
look up names, create files and record writes locally while it has a
directory to itself. When another sandbox needs that directory, GlideNFS
coordinates the handoff. For independent copies, [fork the workspace](#fork-a-workspace)
with GlideFS.

[Run the demo](#quickstart) · [Deploy on Linux](DEPLOYMENT.md) · [Status and limits](#status-and-limits) · [Architecture](ARCHITECTURE.md)

## How close to local disk?

In an AWS trial, installing dependencies for Express took **2.73 s**
with directory ownership, down from **6.28 s** with the stock Linux client
on GlideNFS. Local ext4 took **1.91 s**.

| Workload | Local ext4 | GlideNFS + ownership | GlideNFS + Linux client | Linux nfsd | AWS EFS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Git clone | 0.56 s | 0.94 s | 1.34 s | 1.46 s | 6.35 s |
| Git status, warm | 5 ms | 40 ms | 77 ms | 52 ms | 609 ms |
| Git status, cold | 36 ms | 201 ms | 141 ms | 200 ms | 1,052 ms |
| `npm ci` | 1.91 s | 2.73 s | 6.28 s | 6.16 s | 29.57 s |
| Cargo build | 6.40 s | 8.47 s | 9.41 s | 9.22 s | 29.08 s |

We ran each configuration once at [`0bc987cc`](https://github.com/beyondoss/glidenfs/commit/0bc987ccebc2ee4d7b23694781aca64fd965cab8),
before the switch to a single server process. Both hosts were in one AWS
availability zone. Git cloned from a local repository. npm and Cargo used
cached dependencies. Times end when the command exits. Durability guarantees
differ across systems. GlideNFS used local NVMe storage without GlideFS.

**Handing off a directory takes time.** Reading a newly written file immediately
from a second mount in the same guest took **507 ms** with ownership and
**1.12 ms** with the stock client on GlideNFS (upper median of 20 reads).
For frequent back-and-forth access to the same files, start with the stock
client.

[Measurements and methodology](verify/client-speed/RESULTS.md) · [Application compatibility](verify/owners/real/RESULTS.md)

## How directory ownership works

Suppose two agents share a repository. One installs packages in
`frontend/` while the other builds in `backend/`. The server can lend
each directory to the agent using it. The client answers many requests
locally, logs changes on the guest and sends them to the server in the
background. An `fsync` waits for the server's disk.

When a request from another client conflicts, the server recalls the
directory. The holder must send pending changes and let cached names and
attributes expire. In a [later test](verify/client-speed/RESULTS.md#directory-handoff),
the same read took **506 ms** immediately after a write and **7.58 ms**
when the first mount had already been idle for 1.2 seconds.

[Directory ownership](ARCHITECTURE.md#ownership) requires `--owners` and
the optional `glidenfs-client`. No launcher in this repository starts it yet.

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

Try shared access with two stock Linux NFS clients in one disposable VM.
Each client runs in a separate network namespace and writes a file for the
other to read. The demo uses a temporary ext4 image, leaves the host's mounts
and network alone, and runs without GlideFS or directory ownership.

Run as an ordinary user on x86-64 Linux with KVM access, a readable running
kernel and matching modules. See [demo prerequisites](DEPLOYMENT.md#demo-prerequisites).

```sh
git clone https://github.com/beyondoss/glidenfs
cd glidenfs
mise run demo
```

Look for these lines before the VM shuts down.

```text
Client B read: Hello from A
Client A read: Hello from B
Shared volume verified.
```

For separate machines, follow the [deployment guide](DEPLOYMENT.md).

## Status and limits

Version 0.1 implements a [subset of NFSv4.1](ARCHITECTURE.md#limits-of-this-implementation).
[Release qualification](ARCHITECTURE.md#what-would-qualify-a-release) remains open.

| Area | What to expect |
| --- | --- |
| Access | AUTH_SYS only. With [`--attested`](ARCHITECTURE.md#who-can-access-a-volume), the host must isolate tenant networks and prevent address spoofing. Client root can claim any user ID. The server lacks Kerberos (required by RFC 8881) and NFS delegations. |
| Durability | [`fsync`](ARCHITECTURE.md#what-is-durable-when) commits to the server's disk. GlideFS uploads later. If the host is lost, writes awaiting upload can be lost too. |
| Failures | A panic can stop one volume. A process crash or memory exhaustion affects all volumes. Compromise of the server exposes every open volume. |
| Retries | After a crash, a retried [`unlink` or `rename`](ARCHITECTURE.md#what-happens-when-something-fails) can report “no such file” even when the first attempt succeeded. |
| Applications | [Avoid sharing live SQLite databases across machines](verify/owners/real/RESULTS.md#do-not-do-these). Use polling for file watchers because `inotify` misses remote changes. |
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

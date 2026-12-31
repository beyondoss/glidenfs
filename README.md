# GlideNFS

**Shared filesystems for sandboxes and AI agents.**

Mount one workspace in several Linux sandboxes at once. Keep the files when
the sandboxes shut down. When agents need to work independently, put the
volume on [GlideFS](https://github.com/beyondoss/glidefs) and give each agent
a writable fork without copying the workspace data.

GlideNFS is a multi-tenant NFSv4.1 server written in Rust. It serves many
ext4 volumes from one process. Clients use the standard Linux NFS driver.

| In a [1,000-volume idle test](ARCHITECTURE.md#what-an-idle-volume-costs) | Server total |
| --- | ---: |
| Resident memory | 20 MiB |
| Threads | 4 |
| Open file descriptors | 11,014 |

Measured on a 16-vCPU c8i.4xlarge running Linux 6.12. The memory figure
excludes ext4 mounts, kernel objects, loop devices and underlying storage.

[Run the demo](#quickstart) · [Deploy on Linux](DEPLOYMENT.md) · [Architecture](ARCHITECTURE.md) · [Test results](verify/results.md)

## Share a workspace or fork it

For a shared build, mount the same volume in a sandbox that produces
artifacts and another that tests them. For parallel experiments, prepare a
repository and its dependencies once, sync the files, then fork the volume
so each agent can change its own copy.

```text
  Builder          Tester           Experiment
     |                |                  |
     +-------+--------+                  |
             | NFSv4.1                   | NFSv4.1
  +----------+---------------------------+---------+
  |                    GlideNFS                    |
  +----------+---------------------------+---------+
             |                           |
      Shared ext4 volume          Forked ext4 volume
             |                           |
             +--------- GlideFS ---------+
                           |
                    Async upload
                           |
                     Object storage
```

Ordinary sharing works on ext4 alone. In the example above, GlideFS provides
[copy-on-write snapshots and forks](DEPLOYMENT.md#snapshots-and-forks).
A snapshot includes synced writes. Flush pending changes before taking it.

### Local directory access (experimental)

A build can look up thousands of paths in a directory that only one agent
is using. The optional `glidenfs-client` can borrow that directory, answer
requests locally and send changes back to the server. When a conflicting
request arrives, the server recalls the directory. A handoff can take longer
if the client has changes left to send.

The [ownership protocol](ARCHITECTURE.md#ownership) requires `--owners` and
the custom client. No launcher here starts that client yet.

## Status and limits

Version 0.1 implements a [subset of NFSv4.1](ARCHITECTURE.md#limits-of-this-implementation).
[Release qualification](ARCHITECTURE.md#what-would-qualify-a-release) remains open.

| Area | What to expect |
| --- | --- |
| Access | AUTH_SYS only. With [`--attested`](ARCHITECTURE.md#who-can-access-a-volume), the host must isolate tenant networks and prevent address spoofing. Client root can claim any user ID. The server lacks Kerberos (required by RFC 8881) and NFS delegations. |
| Durability | [`fsync`](ARCHITECTURE.md#what-is-durable-when) commits to the server's disk. GlideFS uploads later. Losing the host can lose writes that have yet to reach object storage. |
| Failures | A panic can stop one volume. A process crash or memory exhaustion affects all volumes. Compromise of the server exposes every open volume. |
| Retries | After a crash, a retried [`unlink` or `rename`](ARCHITECTURE.md#what-happens-when-something-fails) can report “no such file” even when the first attempt succeeded. |
| Applications | [Avoid sharing live SQLite databases across machines](verify/owners/real/RESULTS.md#do-not-do-these). Use polling for file watchers because `inotify` misses remote changes. |
| Sleep and wake | The [launcher protocol](ARCHITECTURE.md#sleeping-volumes) supports releasing a disk and waking on connection. This repo ships a [test launcher](verify/sleep/launcher/src/main.rs) only. |

## Quickstart

Run two Linux NFS clients in separate network namespaces inside one
disposable VM. Each writes a file for the other to read. The demo uses a
temporary ext4 image and leaves the host's mounts and network alone.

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

## Performance and compatibility

The [Linux application trials](verify/owners/real/RESULTS.md) cover Git,
npm, Python, Rust builds, databases and file ownership. They include
failures and cases where network round trips dominate runtime.

An [earlier eight-volume test](ARCHITECTURE.md#what-happens-when-something-fails)
recorded zero failed calls across 30 planned server restarts under load.
That test predates the current single-process design. See the
[benchmark plan](ARCHITECTURE.md#what-would-qualify-a-release) for the
workloads and comparison criteria used for release qualification.

## How we check correctness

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

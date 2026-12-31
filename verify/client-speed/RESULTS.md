# Local disk, GlideNFS and other NFS servers

On December 27, 2026, we compared five ways to run the same workloads in
a Linux guest on AWS. The question was how much time a sandbox could save
by handling file operations locally while it had a directory to itself.

The client and server were built from [`0bc987cc`](https://github.com/beyondoss/glidenfs/commit/0bc987ccebc2ee4d7b23694781aca64fd965cab8).
These are historical measurements from one complete comparison. They
predate the current single-process server. We used instance storage for
GlideNFS, so these results exclude GlideFS and object storage. See the
[release criteria](../../ARCHITECTURE.md#what-would-qualify-a-release)
for the separate performance qualification plan.

## Development workloads

Elapsed seconds, lower is better. Each cell is **one command invocation**.
The timer stops when the command returns, before the harness requests a sync.

| Workload | Local ext4 | GlideNFS client | Linux client on GlideNFS | Linux nfsd | AWS EFS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Git clone | 0.556 | 0.937 | 1.342 | 1.459 | 6.348 |
| Git status, warm | 0.005 | 0.040 | 0.077 | 0.052 | 0.609 |
| Git status, cold | 0.036 | 0.201 | 0.141 | 0.200 | 1.052 |
| `npm ci` | 1.906 | 2.729 | 6.283 | 6.160 | 29.568 |
| Cargo build | 6.396 | 8.465 | 9.414 | 9.215 | 29.077 |
| Extract archive | 0.530 | 9.345 | 53.871 | 57.081 | 441.766 |

Git cloned Express from a local bare repository with `--no-local`. The guest
checked out Express v5.1.0 before running `git status --porcelain` and
`npm ci --offline`. Cargo built ripgrep 14.1.1 with `--offline -j 4`.
Both package caches were on the guest's local disk. The archive contained
15,611 regular files.

The GlideNFS client saved time on installs and extraction. A cold Git
status was faster with the stock client. Even with ownership, extracting
the archive took over 17 times as long as local ext4.

### What crossed the network

During the Express `npm ci` run, the Linux client sent 7,179 `LOOKUP`
requests and 6,725 `GETATTR` requests to the GlideNFS server. The GlideNFS
client handled directory lookups locally. Its traffic consisted of 17,785
`APPLY` calls to send changes, 29 `READ` calls and four `SYNC` calls.
It sent zero `LOOKUP` or `GETATTR` requests.

The [packet counter](wire.py) classifies each NFS compound request by
the first operation after session and filehandle setup. It counts calls
to the ownership protocol by procedure. Neither capture reported gaps or
dropped packets. These counts describe network requests during the test,
including the final sync. A single request can contain several operations.

### Including the final sync

Elapsed seconds from command start through the subsequent sync, for the
same invocations. The GlideNFS client can acknowledge a change from its
guest log before the server has it. The harness ran `sync` on that mount's
root directory and `sync -f` on the other filesystems. These calls wait
for different storage guarantees. A successful GlideNFS `fsync` in this
test reached one server disk. EFS used regional storage.

| Workload | Local ext4 | GlideNFS client | Linux client on GlideNFS | Linux nfsd | AWS EFS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Git clone | 0.562 | 0.941 | 1.343 | 1.460 | 6.351 |
| `npm ci` | 2.013 | 2.753 | 6.288 | 6.166 | 29.574 |
| Cargo build | 6.717 | 8.485 | 9.417 | 9.217 | 29.080 |
| Extract archive | 0.804 | 9.374 | 53.877 | 57.087 | 441.769 |

## Directory handoff

The first mount wrote and closed a 4 KiB file. A second mount in the
**same guest** then opened, read and closed it. A separate test timed
creating a file in that directory through the second mount. Each test
used 20 fresh directories. The [driver](hand.py) reports the 11th fastest
time out of 20 (upper median), in milliseconds. The stock client used
`nosharecache` for the second mount.

| Second mount, immediate access | GlideNFS client | Linux client on GlideNFS | Linux nfsd | AWS EFS |
| --- | ---: | ---: | ---: | ---: |
| Read the new file | 507.08 | 1.12 | 1.10 | 8.64 |
| Create another file | 508.23 | 2.23 | 1.69 | 13.86 |

The [current ownership protocol](../../ARCHITECTURE.md#ownership) lets the
guest kernel cache names and attributes. Before returning a directory,
the holder waits until 500 ms have passed since the grant or the last
time it supplied a cacheable name or attribute, whichever came later.
Pending changes can add more time.

A **separate run** of [`5dff4d7f`](https://github.com/beyondoss/glidenfs/commit/5dff4d7f22cac5a85eb9df3e0ed68172c629e726)
compared immediate access with access after the holder had been idle.
It used an r8id.2xlarge client host and an m8id.2xlarge server in
`us-west-2b`. The same 20-directory method timed only the second mount's
operation. The 1.2-second pause preceded the timer.

| GlideNFS client, upper median in ms | Immediate | After 1.2 s idle |
| --- | ---: | ---: |
| Read the new file | 506.47 | 7.58 |
| Create another file | 507.74 | 8.58 |

## Sequential I/O

Elapsed seconds for 1 GiB. Writes include `fsync`. The guest read the
file after dropping caches, then immediately read it again. The GlideNFS client
and EFS columns show medians of three trials. Other columns show one trial.

| Operation | Local ext4 | GlideNFS client | Linux client on GlideNFS | Linux nfsd | AWS EFS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Write and sync | 1.392 | 1.663 | 1.579 | 1.520 | 2.267 |
| Cold read | 0.351 | 0.973 | 0.946 | 1.155 | 6.338 |
| Warm read | 0.130 | 0.130 | 0.131 | 0.128 | 0.133 |

## Small files and SQLite

Operations per second for 4,000 empty files, split across the indicated
number of processes. The [metadata test](meta.py) timed creation, lookup
and removal separately. Higher is better.

| Operation | Local ext4 | GlideNFS client | Linux client on GlideNFS | Linux nfsd | AWS EFS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Create, 1 process | 106,045 | 4,600 | 1,223 | 1,488 | 155 |
| Stat, 1 process | 328,677 | 27,554 | 4,784 | 6,319 | 398 |
| Remove, 1 process | 164,513 | 10,200 | 1,951 | 2,204 | 212 |
| Create, 16 processes | 193,996 | 12,087 | 10,947 | 12,239 | 2,499 |
| Stat, 16 processes | 687,312 | 86,184 | 29,019 | 26,595 | 5,992 |
| Remove, 16 processes | 442,468 | 28,582 | 16,731 | 19,830 | 3,520 |

[SQLite](sqlite_load.py) ran for 30 seconds with WAL and `synchronous=FULL`.
All writers ran in one guest. [Do not share a live SQLite database across
machines](../owners/real/RESULTS.md#do-not-do-these).

| Commits per second | Local ext4 | GlideNFS client | Linux client on GlideNFS | Linux nfsd | AWS EFS |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 writer | 4,472 | 352 | 188 | 710 | 17 |
| 16 writers | 4,564 | 257 | 121 | 385 | 6 |

## How the comparison ran

- **Hosts.** Two c8id.2xlarge instances in `us-west-2c`, one for the
  Firecracker guest (4 vCPUs, 8 GiB RAM) and one for the NFS servers.
  The EFS mount target was in the server's subnet. EFS used General
  Purpose performance and Elastic throughput.
- **Order.** The guest booted fresh for each column, in table order.
  The two GlideNFS columns used the same server build. One used the
  GlideNFS client with a directory grant and the other used Linux
  NFSv4.1. Linux nfsd used a synchronous export.
- **Cold reads.** The harness dropped guest and server page caches and
  remounted the network filesystems, including the GlideNFS client.
  It could not clear EFS's internal caches.
- **Coverage.** The EFS run completed on retry with a longer timeout and
  parallel file verification outside the timed commands. The second
  five-way comparison stopped early and is excluded. Only the 1 GiB
  tests received two additional paired trials, EFS first and then
  GlideNFS first. A single run cannot establish a repeatable speedup.
- **Harness.** The [benchmark scripts](README.md) document the workloads.
  The measured run used a local harness revision with changes to client
  remounts, warm reads, EFS setup and file verification. The linked scripts
  have evolved since the run.

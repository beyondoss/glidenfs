# Directory ownership benchmarks

[December 2026 measurements and methodology](RESULTS.md) cover development
workloads, directory handoff, sequential I/O, small files and SQLite.

## Test configurations

| ID | Client and storage |
| --- | --- |
| A | Local ext4 in the guest |
| B | [GlideNFS client](../../crates/client) with directory ownership, mounted by [br_mount](../../crates/client/examples/br_mount.rs) |
| C | Linux NFS client on GlideNFS |
| D | Linux NFS client on Linux nfsd with delegations |
| E | Linux NFS client on AWS EFS |

## Harness

[`table.sh`](table.sh) reads [`table.conf`](table.conf), runs one trial,
then continues to the configured count and runs the optional M3
instrumentation pass. [`m3.py`](m3.py) adds counters for measurement.

The harness uses private provisioning helpers and creates billable AWS
resources. [`rig.sh`](rig.sh) starts two spot instances, [`image.sh`](image.sh)
prepares the guest disk and [`run.sh`](run.sh) boots the guest for each
configuration. EFS creation in [`efs.sh`](efs.sh) requires `EFS_GO=yes`.

See [`guest.sh`](guest.sh) for the timed commands and [`table.py`](table.py)
for the summary calculations. To try ordinary shared access locally, use
the [disposable VM demo](../../README.md#quickstart).

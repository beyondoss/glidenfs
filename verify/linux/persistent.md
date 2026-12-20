# GlideFS recovery probe

For a signed two-client run with simultaneous storage and NFS guest
loss, see [Kerberos recovery](../kerberos.md#signed-recovery-after-loss-of-both-vms).
When the unmounted filesystem's last write time is ahead of the host
by up to two seconds, the fixture logs the skew and waits for the host
clock before running the read-only filesystem check. Larger differences
and unexpected checker output still fail the run.

Run [persistent.sh](persistent.sh) from the repository root as an unprivileged Linux user. It needs Bash, Bubblewrap with user namespaces enabled, coreutils, awk, grep, cmp, jq, qemu-io with NBD tracing and qemu-img. The S3 case also needs MinIO, OpenSSL, curl with AWS SigV4 and ss. Use installed executables on PATH or supply absolute binary paths in GLIDEFS and MINIO.

```bash
bash verify/linux/persistent.sh minio
bash verify/linux/persistent.sh minio crash-same
bash verify/linux/persistent.sh minio crash-fresh
bash verify/linux/persistent.sh file
```

Run each command separately. A byte mismatch or drain failure yields a nonzero status even when that failure is expected. Each run prints a private evidence directory under `target/`. The probe creates a synthetic export on a Unix NBD socket with private device and runtime directories. The S3 cases use a fresh loopback MinIO instance with generated authentication. The daemon processes inherit no configured cloud environment. The test data, listings and logs remain available for inspection.

The four commands above send a random 4 KiB write at offset 1 MiB in a 64 MiB volume followed by NBD FLUSH. It separately constructs a sparse reference image. Each readback covers all 64 MiB.

| Mode | After FLUSH | Observed recovery |
| --- | --- | --- |
| minio | Close the client, read back, drain with SIGUSR1, stop both daemons with SIGTERM. Restart MinIO on the same object directory and GlideFS on an empty cache. | Bucket listings and both reads matched. |
| minio crash-same | Keep the NBD connection open, kill GlideFS and restart it with the same local cache and WAL. | One WAL entry replayed, one dirty block recovered. All bytes matched. |
| minio crash-fresh | Same kill, leave the old cache inaccessible and restart with an empty cache. | The read returned all zeros. The probe failed at byte offset 1048576. |
| file | Run the graceful procedure with a local directory in place of MinIO. | The first read matched. Drain reported `ObjectStore(NotImplemented)` and shutdown retried until the 10 second deadline. |

The crash modes use qemu-io's `sigraise 19` immediately after FLUSH. Once the client is stopped, the probe sends SIGKILL to GlideFS before disposing of the client. A disconnect can trigger its own drain. The probe requires successful write and flush replies in `first/io.trace` and rejects a disconnect or drain in the first daemon log. MinIO stays up. In both observed crash cases `first.list.xml` contained only the export record. A background upload could race the kill in another run. Inspect the listing before inferring a recovery path. The same-cache case moves the original cache directory to the second daemon's private state directory.

From a run's evidence directory, `sha256sum -c hashes` checks that the saved evidence is intact. Run `cmp expected.img second/read.img` to test recovery. Compare `first.list.xml` and `second.list.xml` on the clean MinIO path. Inspect `first/glide.log` and `second/glide.log` for replay, drain and shutdown. A logged ERROR on graceful shutdown fails the check, even if it appears during clean-cache teardown after the export drain succeeded.

## Scope and recovery contract

The observed binary was GlideFS 1.0.1 with SHA-256 `2a0e29aa02c723ca47e2b4d78a97ffe829254bf105e6caf41aed4e282cac8d22`, using MinIO RELEASE.2025-09-07T16-13-09Z. Pin the executable hash when comparing runs.

GlideFS source revision `457387d7` handles NBD FLUSH in `glidefs/src/block/server.rs`, `handler.rs` and `write_cache/flush.rs`. It waits for prior writes and syncs the local data file and write-ahead log. Object publication runs asynchronously. Preserve the same export's cache and WAL for crash recovery and ensure the previous writer has stopped. Before discarding the cache or moving recovery to another host that can only access object storage, stop writes and confirm that a full drain succeeded. Treat a missing cache after an unconfirmed drain as a recovery failure.

In that source revision, `glidefs/src/parse_object_store.rs` maps file URLs to `LocalFileSystem`. Conditional manifest publication in `glidefs/src/block/content_store.rs` requires `PutMode::Update`. The pinned object_store 0.12.5 implementation in `src/local.rs` returns `NotImplemented` for that operation. A pack file can appear on disk before the corresponding manifest update succeeds. Revision `457387d7` has additional startup probes in `glidefs/src/storage_compatibility.rs`. Its `glidefs/tests/handoff_durability.rs` documents a conditional DELETE limitation of MinIO. The default probe uses native storage semantics.

These tests cover one NBD writer. The host kernel and page cache survive a daemon kill. Power loss, writer fencing, NFS stable writes and other builds or object stores require separate evidence.

## Mounted restart and clean reopen

Run from the project root with the usual [mount test](../restart.md)
prerequisites, systemd-socket-activate, OpenBSD nc, pgrep, e2fsprogs
and a trusted GlideFS build with the holder API. Allow at least 1.3 GiB
of additional disk space per trial. This test retains both disk images.
The [conditional DELETE adapter](conditional-delete.go) is optional.
Rebuild it as described below if using a MinIO version that needs it.
Keep native and adapted results separate.

```bash
export GLIDEFS=/absolute/path/to/glidefs MINIO=/absolute/path/to/minio
export CANDIDATE="$PWD/target/release/glidenfs" PROBE="$PWD/target/debug/mount-probe"
bash verify/linux/persistent.sh minio remount
GLIDENFS_CRASH_VM=1 GLIDENFS_TRACE_RESTART=1 bash verify/linux/persistent.sh minio remount
```

The [driver](persistent-remount.sh) gives the [storage VM](cache-guest.sh)
a 512 MiB preallocated ext4 cache disk. It connects that guest to a
disposable MinIO bucket and exposes NBD on host loopback. A separate
server VM mounts ext4 on that volume. Two Linux guests use the private
Ethernet path to test a server kill, remount, recovery under lock and
handoff. The clients and server unmount before the first 64 MiB readback.

The driver requests an explicit drain and requires a successful daemon
exit, cache unmount and storage guest shutdown. It restarts MinIO on
the same object directory and boots a new storage VM with its own
empty cache disk. It compares the entire readback, runs read-only
e2fsck and extracts the final file independently with debugfs. The
storage service stays up across the NFS crash. This tests clean
publication and reopen only. It cannot show that a cold cache can
recover a write acknowledged immediately before a storage crash.

The second command [kills the NFS VM](../restart.md#losing-the-nfs-server-vm)
after a successful client fsync. Both paths require an untruncated
empty multipart upload listing and no remaining MinIO multipart files
after each storage stop. Each MinIO process gets its own adapter and
conditional DELETE controls when configured. Proxy errors, unexpected
upstream 5xx responses, storage cleanup failures and metadata startup
retries fail the run. The guest does not register a kernel NBD device.
QEMU consumes the NBD export directly.

In this test the adapter opens a new upstream connection per MinIO
request. Its listener can keep an idle guest connection for nine
minutes, longer than the storage guest's lifetime. This avoids relying
on the relay to notify the guest promptly of an idle close. Read and
write deadlines remain 45 seconds.

Three independent diagnostic switches help investigate failures.
`GLIDENFS_DIAGNOSE_IO=1` allows 90 seconds for ordinary mounted steps
instead of 15. `GLIDENFS_FRESH_HTTP=1` disables HTTP keep-alive between
the guest and the test adapter. `GLIDENFS_IDLE_PROBE=1` waits 55
seconds between seeding the disk and launching the NFS test. Check
the actual interval between PUTs in the first adapter log. Keep these
diagnostics separate from ordinary comparisons and retain failures.

## Losing both VMs with the cache disk intact

Use the same environment as the mounted restart test, with QEMU's
`nbd_send_request` and `nbd_receive_simple_reply` log events available.
The local replay check uses a temporary copy of the 512 MiB cache disk
and a 64 MiB extraction in /dev/shm. Run from the workspace root.

```bash
GLIDENFS_CRASH_VM=1 GLIDENFS_CRASH_STORAGE=1 GLIDENFS_LOCAL_REPLAY=1 \
    GLIDENFS_TRACE_RESTART=1 bash verify/linux/persistent.sh minio remount
```

1. Seed and compare a fresh ext4 volume. Wait for both disconnect
   drains. [Read every object](objects.py) directly from MinIO. Require a
   single complete listing, an unversioned bucket and no multipart
   uploads. Record the keys, sizes, modification times, ETags and
   SHA-256 of each body.
2. Client A creates and locks the file. B checks exclusion. A appends
   a marker and calls fsync. On receipt of success, signal the storage
   QEMU process with SIGKILL first, then kill the NFS VM. Require both
   exit statuses to be 137. Reject evidence of a disconnect drain
   between arming the cut and killing storage.
3. Save and compare the entire unmounted cache disk as `first/before.img`.
   Stop the adapter, if configured. Repeat the MinIO inventory before
   restarting storage. Require identical objects, an empty multipart
   list and, with the adapter, an unchanged count of mutating requests.
4. Boot storage with the original disk. Check for unclean ext4, the
   cache data file and V2 WAL. Require positive WAL replay and dirty
   block counts with zero recovery warnings. Boot the NFS guest and
   [check bytes before serving](../restart.md#losing-both-guests).
   Require client recovery, handoff, clean shutdown, fresh-cache
   reopen and the normal full-image and filesystem checks.
5. [Verify the saved disk independently](barrier.py). Replay only its
   ext4 journal on a temporary copy. Extract the cache without starting
   GlideFS. Locate the unique pre-crash file contents and compare the
   offset with debugfs's block mapping on the cold image. Require a
   successful NBD write covering the marker in `first/marker.trace`.
   Each write needs FUA or a successful FLUSH issued after its reply.

Omitting `GLIDENFS_LOCAL_REPLAY=1` permits asynchronous publication and
skips the two object inventories, positive replay counters and direct
cache extraction. A changed inventory makes the stronger test
inconclusive about local recovery. Neither variant simulates physical
power loss or loss of the cache device. The host kernel and MinIO survive.

## NFS acknowledgement cuts

The optional `special` profile makes a separate storage cut for each
of NF4FIFO and NF4SOCK. The client requests mode 0666, checks the
CREATE change information and MODE acknowledgment and stops there.
After replay, the verifier checks the type, mode, owner, group and
size in the recovered ext4 directory and verifies both seed files.
It never opens the special inode for data.

```bash
GLIDENFS_STORAGE_VM=1 "$v" recovery "$CANDIDATE" "$GLIDEFS" special
```

```bash
MINIO=/absolute/path/to/minio cargo run -p glidenfs-verify -- recovery /absolute/path/to/glidenfs /absolute/path/to/glidefs
MINIO=/absolute/path/to/minio cargo run -p glidenfs-verify -- recovery /absolute/path/to/glidenfs /absolute/path/to/glidefs pre-drained
```

This also needs the [Linux guest prerequisites](README.md) and e2fsprogs. It uses the same NFSv4.1 driver and disposable Linux guests as the paired comparison. Each cut runs once against Linux nfsd and once against the candidate, on separate fresh persistent volumes.

* **FileSync** writes 4 KiB to the existing data file at offset 4096 and requires a successful FILE_SYNC reply.
* **Commit** requests UNSTABLE for the same write, records the stability returned and requires a successful whole-file COMMIT with the same verifier. Check the saved `write.committed` field for 0 to establish that the write actually remained unstable before COMMIT.
* **Create** issues OPEN with creation and GETFH for a new empty file named `newcase` with mode 0600.
* **Rename** moves the marker `item` to `moved` in the same directory. Both change records must describe the same resulting directory. The new name must contain the original 31 bytes and the old name must be absent.
* **Remove** unlinks `item`. Only the baseline data file may remain.

The default profile allows the mounted guest’s seed writes to overlap background GlideFS publication. The optional `pre-drained` profile waits for a successful GlideFS SIGUSR1 drain after the guest syncs the seed and before the first NFS RPC. This isolates the acknowledged operation from earlier dirty blocks. Keep both results. A pre-drained pass cannot clear a failure under concurrent publication.

The guest syncs and hashes the seed before any NFS request. After the target RPC succeeds the driver directs the storage fixture to kill GlideFS immediately. There is no follow-up RPC, sync or client close before that command. MinIO stays up. The original server guest is discarded only after GlideFS has died. A restarted GlideFS reuses the original cache and WAL. The fixture reads the entire volume over NBD and checks the primary ext4 magic at byte offset 1080. An invalid primary superblock fails immediately without repair.

A [fresh Linux guest](replay.sh) mounts a writable copy and immediately unmounts it. The guest has no network, no server and no seed step. Normal ext4 recovery includes [orphan inode cleanup](https://docs.kernel.org/filesystems/ext4/orphan.html) after an interrupted unlink. Earlier `debugfs journal_run` checks alone left those inodes behind on both servers. The driver verifies the original image digest before and after recovery and requires clean guest shutdown, an explicit unmount acknowledgment, a clean superblock and a read-only `e2fsck -fn` run with no unexpected diagnostics. Free-count discrepancies can appear even on exit zero. The independent directory and file checks compare exact entries, ownership, modes, sizes and bytes with a separate model.

The verdict under `target/verification/` records the binary hashes and each cut. Its per-case directories preserve the exact RPC exchange, decoded events and fields, guest logs and a manifest with the storage evidence path. The storage directory contains daemon logs, the raw image, journal replay and filesystem check logs, directory listing, recovered files and hashes. A storage mismatch or a separate daemon error fails the command. A setup or timeout failure yields no claim about recovery. The evidence covers these five live acknowledgements and this specific failure sequence. It does not exercise client reconnect, lease reclaim, verifier changes after NFS reboot, complete node failure or object-only failover.

### Dedicated cache disk for acknowledgement cuts

Set `GLIDENFS_STORAGE_VM=1` for a separate KVM storage guest instead
of a cache directory on the host filesystem. This also applies to
`after-load`, `after-mount` and the [SQLite recovery cases](../README.md#competing-batches-and-storage-death).
Use the same binaries as the [mounted test](#mounted-restart-and-clean-reopen).
The guest always uses the holder API. If an adapter is required, build
and export it before the run. Do not combine this option with the
separate `minio remount` controller.

```bash
export GLIDENFS_STORAGE_VM=1 TMPDIR=/dev/shm
cargo build --locked --release -p glidenfs-verify
v=target/release/glidenfs-verify
"$v" recovery "$CANDIDATE" "$GLIDEFS"
"$v" recovery "$CANDIDATE" "$GLIDEFS" pre-drained
```

The [storage VM](storage-vm.sh) uses a new preallocated 512 MiB
ext4 disk per trial with QEMU host caching disabled. The driver
waits for both image transfer disconnect drains. A later explicit
drain after seeding the mounted filesystem is specific to
`pre-drained`. The controller checks a live NBD connection before
arming the cut and kills the entire storage VM on the crash command.
It requires exit 137, rejects a disconnect or drain during the armed
interval and signals death to the Rust driver before saving a copy
of the cache disk.

The new storage guest checks the original disk identity, an unclean
ext4 filesystem and the V2 WAL header. It reads the restored NBD image
once. `second/read.img` is a hard link to `replay/read.img` for the
offline journal test. The pre-restart disk copy and the readback
each have their own digest. After verifying the offline contents,
the test checks drain, shutdown, clean cache unmount, read-only fsck
and multipart cleanup. It reclaims preallocated zeroes on the closed
disk and checks its digest again. Keep failed runs for diagnosis.
Allow additional disk space for the saved images.

These cuts keep MinIO alive and permit publication while the workload
runs. They cannot distinguish data in local cache from data already
published. Use the [separate object inventory test](#losing-both-vms-with-the-cache-disk-intact)
for that distinction.

### Cache disk write loss under COMMIT

The `live_cache_writeback` trial runs one NFS guest against the storage VM
of the [dedicated cache disk](#dedicated-cache-disk-for-acknowledgement-cuts).
It records the cache guest's `CACHE_IO` samples, the NBD request trace up to
the cut and the recovered ext4 image for each peer.

1. Seed a 1 MiB volume and a marker item. Sync and hash both. The NBD extent
   of the first 4096 bytes comes from `filefrag` in the NFS guest.
2. Arm a hold on that extent. Write 4096 bytes unstable over NFS, read them
   back and COMMIT. Hold writeback to the cache VM and signal the NFS guest
   to leave a sync pending.
3. Release the hold and restore the mapping. Record the COMMIT and replay
   outcomes and a fresh COMMIT on a new serial.
4. Kill the storage VM, recover and read the volume. Require both seeds
   unchanged, the pending overwrite absent and the `JOURNAL_IO_ERROR` marker.

Run `verify/duvet/commit_cache_writeback.py <record> <trial> <target> <kernel>`
for the independent readback. It decodes both captured streams, checks the
cache guest, NBD trace and ext4 recovery, and prints one JSON document on
standard output. Diagnostics go to standard error only. It rejects a
different server, kernel or storage build, a changed or truncated capture and
any missing file. Its eleven wire controls (five GlideNFS, six Linux) each
need a named rejection.

Observed on run 7255253969526888: both peers returned IO on COMMIT and on
replay. A fresh COMMIT returned IO on GlideNFS and success with a changed
verifier on Linux. Both 1 MiB seeds survived and the pending 4096-byte
overwrite was absent. ext4 recorded "clean with errors". A clean fsck alone
does not establish clean recovery: read the journal state too. Diagnostics
595cb5b8bee73ec6 (a second cache sync) and b1ab9541b8197c16 (a journal
warning) do not count as passing. The trial adds observations only.

## Signed server comparison on persistent storage

Use the [private Kerberos realm](../kerberos.md) and the
[storage VM setup](#dedicated-cache-disk-for-acknowledgement-cuts).
Set absolute paths for `GLIDEFS`, `MINIO` and, if required,
`MINIO_TEST_ADAPTER`. The Linux image also needs
[rpc.svcgssd](https://man7.org/linux/man-pages/man8/rpc.svcgssd.8.html)
and the Debian x86-64 libnfsidmap nsswitch plugin. Run as a regular
user with KVM access. Each pair gets fresh storage for each side.
The driver copies the candidate into the private run directory before
starting Linux and records the digest of that copy in `verdict`.

```bash
cargo build --locked --release --workspace --all-features
export TMPDIR=/dev/shm GLIDENFS_STORAGE_VM=1
v=$PWD/target/release/glidenfs-verify
bin=$PWD/target/release/glidenfs
for mode in signed-single-low signed-shared signed-single; do
    bash verify/kerberos.sh "$v" recovery "$bin" "$GLIDEFS" "$mode" || exit 1
done
```

| Profile | Sessions | Total cycles/s | Cycles per session |
| --- | ---: | ---: | ---: |
| signed-single-low | 1 | 8 | 120 |
| signed-shared | 16 | 64 | 60 |
| signed-single | 1 | 64 | 960 |

Each trial uses the [signed six-RPC cycle](../README.md#signed-multiplexing)
with a 15-second schedule on one file. Sessions write distinct 64 KiB
regions. Both servers get two vCPUs, 512 MiB, a local ext4 disk for
recovery state, the same QEMU network forwarding and a 90-second lease.
Linux uses four nfsd threads and
[sec=krb5i](https://man7.org/linux/man-pages/man5/exports.5.html).
The unsigned control requires an RPC authentication refusal or an
explicit NFS4ERR_WRONGSEC in the path to the export. Linux squashes
allowed identities to UID 1000. GlideNFS requires the test realm's
Alice principal and runs as UID 1000. This matches the exercised
identity and protection, leaving policy equivalence open.

The driver drains the mounted seed before session setup. It checks the
final page generation at every offset and unused extents independently.
Only after readback, client destruction and metrics collection does it
kill the storage VM. It checks that the NFS guest process is still
running when storage death is confirmed. The server guest receives no
sync request after the load. Replay and comparison use the same retained-cache checks as
the other cuts. A failure before the cut proves nothing about recovery.

Compare `measurements` in both trial directories, including the scheduled
count, dispatch and completion counts, late cycles and returned write
stability. Inspect `manifest` for the VM and client CPU ticks, clock
rate and process memory. The VM numbers include the guest kernel,
network and block device emulation. The storage guest is separate.
The accounting interval includes setup, warmup, teardown and metrics.
VmHWM covers the process lifetime through sampling. The storage verdict
requires the expected bytes, directory and successful operations.
Throughput and p99 still need separate qualification on dedicated hosts.

## Shared-volume recovery

Use the same prerequisites and storage configuration as for the immediate
cuts. Build the probe alongside the verifier and use the same candidate
binary. Each command runs Linux first and then GlideNFS. Both stages use
the same private NBD and ext4 setup, with fresh storage per server.

```bash
cargo build --locked --release -p glidenfs-verify
v=target/release/glidenfs-verify
"$v" recovery "$CANDIDATE" "$GLIDEFS" after-load
"$v" recovery "$CANDIDATE" "$GLIDEFS" after-mount
GLIDENFS_STORAGE_VM=1 GLIDENFS_TRACE_COMMIT=1 "$v" recovery "$CANDIDATE" "$GLIDEFS" group-commit
GLIDENFS_STORAGE_VM=1 GLIDENFS_TRACE_COMMIT=1 "$v" recovery "$CANDIDATE" "$GLIDEFS" first-commit
```

**After load** uses 16 independent NFS sessions on one file. Each has
a distinct 64 KiB extent. Each performs one warmup and eight measured
cycles at a combined 64 cycles/s. Each cycle includes a 4 KiB write,
a whole-file COMMIT and a verified 64 KiB read. The verifier requires all
128 measured cycles and a successful CLOSE and session teardown. The
independent schedule checks every page in the 1 MiB expected image.
144 pages have owner-specific data and 112 remain zero. The backing
image must match it exactly. This mode saves `measurements` instead of
per-RPC captures. Check actual stability counts there. One client's
COMMIT could flush another's data. This test supplements the immediate
single-request cuts.

**Group commit** opens the same file from 16 independent client IDs
and sessions. Each writes its own 4 KiB block at the beginning of a
separate 64 KiB extent. All 16 WRITE replies must say UNSTABLE and
agree on the verifier. The driver then releases all 16 workers to issue
whole-file COMMIT. Every reply must succeed with the same verifier.
The driver orders storage death while retaining the connections. No
subsequent data operations, CLOSE, client teardown or guest sync occur
before the cut. The recovered 1 MiB file must match every changed block
and every untouched byte. Each writer's RPC capture is saved after
storage death. The gate synchronizes the clients. It cannot force the
server to process two requests concurrently.

**First commit** uses the same 16 writers. The first worker to
validate a successful COMMIT and take the trigger requests storage
death directly. One whole-file COMMIT covers all 16 completed writes.
Later replies cannot cancel that obligation. The manifest records
the trigger writer, nanoseconds between the first validated success
and sending the crash command, and how many successes were observed by
then. Other workers can race the trigger. This interval ends at the
controller pipe write. Actual storage death can be later. A failed
later COMMIT or trace still fails the comparison. The driver retains
the captures and checks the recovered image independently.

For a second check on a successful run, keep its disposable store and
run the following with the artifact directory printed by the driver.

```sh
python3 -B verify/commit_capture.py "$artifacts"/candidate-*
```

This decoder checks the setup RPC pairings, then parses the final WRITE
and COMMIT requests and replies in each capture. It requires 16 distinct
sessions, one filehandle and one verifier. It reconstructs the full image
from the validated stripes and zero gaps, compares it to the recovered
bytes and checks both digests in the manifest. A missing or failed
COMMIT will fail this additional check even if the image is intact.

Set `GLIDENFS_TRACE_COMMIT=1` with `group-commit`, `first-commit` or `after-load` to
count ext4 sync calls in each NFS guest. The test uses tracefs events
`ext4_sync_file_enter` and `ext4_sync_file_exit`. It reads trace memory
only after the storage cut. Inspect the `EXT4_SYNC` line in each
`vm/stderr` for the data file's device, inode and counts. The run
requires a complete trace buffer, matching nonzero counts and zero
sync errors. A call may complete without issuing physical I/O. These
counts include warmup in `after-load` and the signed load profiles.
`EXT4_TIME` pairs entry and exit by task ID on the guest monotonic clock.
The total sums individual call durations, which can overlap. The
percentiles are for file syncs, not whole COMMIT requests. The parser
rejects missing pairs, overruns and dropped events. Keep timing trials separate.

**After mount** uses two fresh Linux client kernels with forced
revalidation. It runs the first nine [mounted steps](../README.md)
through verification of a rename. It keeps both clients mounted across
storage death. The recovery guest independently checks that only
`alias`, `moved` and `symbolic` remain in `shared`, that the two hard
links share an inode and have link count two, that the symlink points
to `moved` and that the SHA-256 covers exactly the second client's 28
bytes. It checks type, mode and ownership. The offline verifier also
checks the seed files and parent directory entries. Neither client
unmounts or asks the guest to sync before the cut. The test has already
released the lock and held file description. It does not cover client
reconnection or state reclaim.

## Two consecutive cache rotations

Run these raw NBD probes separately. No NFS guest or ext4 filesystem is involved.

```bash
bash verify/linux/persistent.sh minio rotation-clean
bash verify/linux/persistent.sh minio rotation
```

[The rotation probe](persistent-rotation.sh) checks that the local MinIO process belongs to the fixture before pausing it. The controller has bounded waits and stops its own daemons on exit. The test writes a random 128 KiB at offset 1 MiB and requires a successful FLUSH. It pauses the store and requests a drain so that publication of this block is in progress. It overwrites the block and the following block with 256 KiB of new random data, requires another successful FLUSH and resumes the store to finish the first rotation. Both write and flush replies must appear in `first/io.trace`.

The probe pauses the store again and waits for the second rotation to start. In `rotation-clean` it resumes publication, lets the second flush finish, then shuts down gracefully. In `rotation` it kills only GlideFS with the NBD connection still open. Before recovery it saves the local cache files under `before/`, checks the acknowledged bytes in the flushing file and verifies that this region of the active file is zero. Both cases restart GlideFS with the original cache and compare every byte of the volume against `expected.img`. A timeout or failure to establish these preconditions is inconclusive about recovery. The event names and cache filenames are build-specific.

Observed on the GlideFS executable identified above with MinIO SHA-256 `7c5bd8512c6e966455b1d198209358b2d191c77a83ab377c4073281065fb855f` and QEMU's raw NBD client.

* The clean control passed. The recovered SHA-256 was `24b583940300c07b5e9007e958454c15d837223bbe5454868f08b6d369d451be`.
* The interrupted case failed. The first and second flushes had sequence boundaries 1 and 2. Recovery reported `rotation_seq=1`, `recovered_blocks=0`, `skipped_blocks=2` and `post_rotation_blocks=2`. The entire recovered volume was zero with SHA-256 `3b6a07d0d404fab4e23b6d34bc6696a6a312dd92821332385e5af7c01c421351`. The expected SHA-256 was `a1d12e7c61c98a009f251b1f713c4e44329784e2023e76cc4109fa2323caf315`. Each run generates fresh inputs, so compare within a run.

Check the saved interrupted case from its evidence directory.

```bash
sha256sum -c hashes
cmp -n 262144 -i 0:1048576 payload2 before/fixture.flushing
cmp -n 262144 -i 0:1048576 /dev/zero before/fixture.cache
cmp expected.img second/read.img
```

The two-rotation failure shows why the simple same-cache success above is insufficient. Even with the original cache and WAL, the tested executable can lose acknowledged bytes during recovery. Validate each deployed build separately.

## NFS observations on that storage build

For candidate SHA-256 `c4a98accc5b919cbb1fd590d492a0062cf9fc6617dc7772513ee8bb66c9480d2`, the pre-drained profile passed all three acknowledgements against both servers. In a default-profile run, the candidate CREATE case returned an image with zero primary superblock magic. Its logs showed a second flush interrupted at sequence 526 and recovery skipping 14 blocks with rotation sequence 513. The raw diagnostic above reproduces loss independently of the NFS server. The NFS case alone cannot establish the exact cause. Both FILE_SYNC cases recovered the expected bytes but reported Foyer flusher errors after shutdown. Both COMMIT cases passed. These observations are specific to the recorded binaries and schedule.

## Rechecking the GlideFS ownership change

Use clean source trees at `0a9a63aa` (v0.10.2) and
[`962e820d`](https://github.com/beyondoss/glidefs/pull/367).
Keep the control and patched binaries in separate files. Set
`GLIDEFS_SRC` to the absolute path to the patched tree. Build the
control with the same Cargo profile and toolchain.

```bash
(
    set -eu
    cd "${GLIDEFS_SRC:?set GLIDEFS_SRC to the tested checkout}"
    test "$(git rev-parse HEAD)" = 962e820d932d45009349c17c1f865dc0631508ac
    test -z "$(git status --porcelain)"
    git rev-parse HEAD
    git diff --binary | sha256sum
    export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
    cargo test --offline --locked -j 1 -p glidefs-kernels --test detach_handoff --test wal_lock
    cargo test --offline --locked -j 1 -p glidefs --features test-utils --lib -- \
        purge resize handoff::predecessor:: block::write_cache::tests::test_wal_lockfile \
        test_set_handoff_phase fresh_open wal_ownership block::wal::tests --test-threads=2
    cargo build --locked --offline -j 1 --bin glidefs
    source scripts/verus-version.env
    export PATH="${VERUS_HOME:-$HOME/.cache/verus}/verus-$VERUS_VERSION/verus-x86-linux:$PATH"
    export CARGO_TARGET_DIR="$PWD/target/purge-verus"
    cd kernels
    cargo verus focus -- --verify-module detach_handoff --verify-module wal_lock
)
mkdir -p target/backend
install -m 500 "${CARGO_TARGET_DIR:-$GLIDEFS_SRC/target}/debug/glidefs" target/backend/wal-claim
sha256sum target/backend/wal-claim
```

Add `--features mut_wal_live_pid` after `focus` to check that a false
cold refusal breaks the proof. With `--features mut_c2_purge_keeps_strand`
the proof that purge preserves outstanding holders must fail.
Kernel file locks and guest reboots still require independent runtime tests.

Use the same fresh bucket, adapter and VM settings for both binaries.
For the patched daemon set `GLIDEFS=$PWD/target/backend/wal-claim`
after the baseline setup below. Repeat the [competing writer test](../README.md#competing-batches-and-storage-death)
with and without PID reuse, always with `GLIDENFS_STORAGE_VM=1`. Do not
mix the two daemon versions on a live volume.

## Repeating with GlideFS revision 457387d7

The installed executable and this checkout both report 1.0.1. Always record
their digests. The checkout refuses to start against native MinIO
RELEASE.2025-09-07T16-13-09Z at check C3, conditional DELETE. Preserve that
result. It prevents qualifying this combination for production.

The following **test-only** route allows isolated cache recovery experiments.
It follows the single-writer setup in GlideFS's `handoff_durability.rs`.
The [loopback adapter](conditional-delete.go) serializes all mutations of a
disposable bucket. For conditional deletes it holds that lock across a signed
HEAD and the original DELETE. It rejects a stale ETag. A startup control
requires stale deletion to leave bytes intact and matching deletion to remove
the object. The adapter cannot establish provider semantics with other writers.
Never point it at a real service. Go and curl are verifier tools only.

```bash
# From the GlideNFS root with a clean sibling checkout at 457387d7.
(cd ../glidefs && CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 \
    cargo build --locked --offline --jobs 1 --bin glidefs)
mkdir -p target/backend
install -m 500 ../glidefs/target/debug/glidefs target/backend/sibling
export GLIDEFS="$PWD/target/backend/sibling" GLIDEFS_HOLDER_API=1
export MINIO="$(command -v minio)"
# Run separately first with MINIO_TEST_ADAPTER unset to record native support.
env -u MINIO_TEST_ADAPTER bash verify/linux/persistent.sh minio rotation
```

```bash
export MINIO_TEST_ADAPTER="$PWD/target/backend/conditional-delete"
CGO_ENABLED=0 GOTOOLCHAIN=local GOENV=off GOPROXY=off \
    go build -o "$MINIO_TEST_ADAPTER" verify/linux/conditional-delete.go
bash verify/linux/persistent.sh minio rotation-clean
bash verify/linux/persistent.sh minio rotation
cargo run -p glidenfs-verify -- recovery "$CANDIDATE" "$GLIDEFS"
cargo run -p glidenfs-verify -- recovery "$CANDIDATE" "$GLIDEFS" pre-drained
```

The holder option creates the synthetic 64 MiB export once through the
daemon's local provisioning API with instance holder 1:1. Restart uses the
existing head and original cache. For the older daemon unset
`GLIDEFS_HOLDER_API` and set `GLIDEFS` to the installed executable. Run
the same rotations with the adapter still enabled to control for its effect.
Each run retains the adapter digest, control result and logs separately.

On this host, sibling debug SHA-256
`1b096277e8f0bd1e7a521d3fa941cdaa38f012bb21dcb47ef63321f7503df119`
passed clean and interrupted rotation. Interrupted recovery restored both
blocks and skipped zero. With the same adapter the installed binary again
skipped both blocks and returned zeros. The adapter SHA-256 was
`23fbf4930be6e1242a5e408250a6b7027ca863247f10e80465f1bf335d19f6ec`.
These results concern daemon crashes with intact local storage. They do
not cover device failure, object-only recovery or multiple writers.

## COMMIT range recovery

Start with the [build profile](../duvet/README.md#recording-a-build)
and [shared-volume recovery prerequisites](#shared-volume-recovery).
Use the [GlideFS revision and binary identities for COMMIT](../results.md#commit-storage-cuts).
Fetch locked dependencies before building offline. Use a short absolute
checkout path containing only ASCII letters, digits, slash, dot, underscore
or hyphen. The storage guest needs writable `/dev/shm` and the NFS guest
needs the ext4 sync trace events. With the recorded MinIO build, build
the conditional DELETE adapter as above and export its absolute path in
`MINIO_TEST_ADAPTER`. Preserve the original paths of the trial and the
eighteen `target/persistent.*` trees referenced by its manifests.

Storage preparation has a 180-second deadline including MinIO, the
adapter controls, the cache VM boot, image transfer, comparison and drain.
Require HTTP 200 on the single bucket creation attempt. Allow 30 seconds
for that request and for each adapter setup request. On first boot the
cache guest sends one PUT to the holder API to create the export. It
requires HTTP 200 or 201 within 30 seconds. Any timeout or transport
error fails setup even if the expected status or body arrived. A lost
reply can leave the bucket or export in place. Preserve that failure
and start the next run on a fresh store. The setup deadline does not
apply to NFS operations.

```sh
export GLIDEFS=/absolute/path/to/glidefs MINIO=/absolute/path/to/minio
GLIDENFS_RANGE_CUTS=1 TMPDIR=/dev/shm mise run verify:evidence
read -r run _ < target/duvet/evidence.current
dir="$PWD/target/duvet/$run"
trial=$(awk '/^Private artifacts: / {print $NF}' "$dir/ranges.log")
target/pynfs-env/bin/python3 -I -B verify/duvet/commit_range.py "$dir" "$trial" | cmp - "$dir/ranges.json"
```

For an isolated run with built executables, use
`GLIDENFS_STORAGE_VM=1 GLIDENFS_TRACE_COMMIT=1 "$v" recovery "$CANDIDATE" "$GLIDEFS" range-commit`.
Each peer runs nine cases on fresh volumes. To reproduce one pair,
replace `range-commit` with `extension-commit`, `eof-commit`,
`blocked-commit`, `interior-commit`, `prefix-commit`, `suffix-commit`,
`shared-commit`, `selected-commit` or `linked-commit`. The paired
diagnostics keep the same guests, checks and timeouts. The build
worklist requires all 18 trials together. On an RPC error look for
`range_failed` or `retry_failed` in the manifest. Compare the guest
sync trace with `CACHE_IO` in the storage log. The samples follow
the error and can include work completed after the timeout.

For the first three write exactly 4096 bytes
at 1048613 to a 1 MiB zero file. Require UNSTABLE4. In the first two cases issue COMMIT
at that offset with count 4096 or zero, followed by GETFH in the same
compound. Check the verifier and handle before requesting storage VM
death, keeping the connection and server live. No CLOSE, replay or
client-side drain precedes these two cuts. The manifest interval measures
three intervals on the controller's monotonic clock. Record the time
from the final reply capture to validation, from validation through the
cut command and from capture through observation of DEAD. The last
includes polling latency. It bounds the interval from recording the
reply in client memory to storage process death. These measurements
cannot establish the exact time persistence occurred or when the server
sent its reply.

The [third case](../methodology.md#commit-during-a-sync) uses a whole-file
COMMIT with GETFH. The cache VM pauses until the retry sees DELAY.
The controller allows eight seconds to request resumption. A timeout
or controller exit aborts the trial. Linux setpriv parent-death signals
let the guest wrapper terminate a paused QEMU even on controller loss.
After observing RESUMED, validate a successful retry in under three
seconds before requesting the storage cut. The manifest records
`post_resume_polls`, `post_resume_delays` and `resumed_to_validated_ns`.
Run just this pair with `blocked-commit`. Check `held_peek=would_block`
in `ports` and the two distinct client ports. On failure inspect `retry_failed`, `rpc.wire` and the final `EXT4_SYNC`
in `vm/stderr` when available. An incomplete sync may yield OBSERVED
INVALID. Keep the trial failed even if the sync eventually finishes.

At the two held snapshots and final trace check, `COMMIT_IO` in
`vm/stderr` records guest uptime and the block device's sysfs counters.
Compare completed writes, requests in flight and flush counts to check
whether the guest saw device progress between snapshots. The counters
include unrelated traffic on that device. Only the per-inode trace
identifies the tested sync. Diagnostics never extend the retry window
or substitute for a successful exit and a validated reply. Compare
`CACHE_IO` in storage stdout and `first/serial.log` before the hold
and on a retry timeout. These are the cache VM's vda counters. The NFS
VM's counters describe a different device. A missing timeout sample
leaves the cause open.

In the fourth case keep the 1 MiB length and overwrite two adjacent
4096-byte blocks starting at 524288. Each WRITE carries the trial nonce
followed by a distinct fill byte. Both replies must be UNSTABLE4 with
the same verifier. COMMIT starts at 524325 for 4096 bytes, covering
4059 bytes from the first block and 37 from the second. GETFH follows
in the same compound. Request the storage cut immediately after checking
the reply.

In the fifth case overwrite the first two 4096-byte blocks of the
1 MiB file. Fill them with A and B respectively and place the big-endian
nonce in bytes 1 through 8 of each. Require UNSTABLE4 and the same
verifier for both writes. Read attributes before the first WRITE and
after the second. Require the same file ID and size and a changed
`time_modify`. Avoid SETATTR because it can sync independently. Send
COMMIT(0, 4133) followed by GETFH in one compound and request the cut
after validating the reply.

During recovery of the fifth case, start a second cache VM on the original
disk. It checks that ext4 needs recovery, mounts the filesystem and emits
`JOURNAL_READY` after reading the cache and WAL metadata. Interrupt that
VM while the cache filesystem is mounted, before starting GlideFS.
Boot a third cache VM on the same disk. Both recovery boots must report
a dirty filesystem before mount, the same filesystem UUID, cache and WAL
inode numbers and lengths, and identical WAL hashes after mount. Require
two separate unplanned exits in order and no daemon startup on the middle
boot. The [reader](../duvet/commit_range.py) checks both serial logs and
the final recovered bytes and metadata. This covers one specific gap
between filesystem and application recovery. Interruption within WAL
replay, loss of the cache disk and host power loss remain open.

In the sixth case move those writes to the final two blocks, at
1040384 and 1044480. Keep both attribute checks. Send COMMIT(1040421, 0)
and GETFH. The zero count must cover all 8155 bytes through byte 1048575.
Permit the old or written value independently for the first 37 dirty bytes
and require zeros before the writes. A bounded count of 8155 would cover
the same bytes. The wire control rejects that substitution.

The seventh case uses sixteen writers and a separate observer on one
file. For a focused run substitute `shared-commit` for `range-commit`.
Open all seventeen connections and snapshot size, file ID and mtime.
Writer i sends 4096 bytes at i × 65536. Each block repeats the nonzero
big-endian writer ID. Wait for each full UNSTABLE4 reply before starting
the next writer. The observer reads attributes again and sends the
only COMMIT(0, 0) followed by GETFH. Check the common WRITE verifier
against COMMIT and keep all connections open through storage death.
Recover every block, the zero gaps, the unchanged control file and the
exact post-write timestamp. Preserve `rpc.wire` and `writer-0.wire`
through `writer-15.wire` for both peers. A focused run cannot attach
a verdict to the worklist.

The eighth case uses `selected-commit`. The observer opens `data` and
two independent writers send 4096 bytes to `data` and 31 bytes to `item`
respectively, both at offset zero. Require both full UNSTABLE4 results.
Only the observer sends COMMIT(0, 0) and GETFH on `data`. Keep all three
connections open through the cut. Preserve the observer stream and
`writer-0.wire` and `writer-1.wire`. Require the two distinct inode
numbers in `EXT4_SELECTED` to match the replayed directory. The trace
must contain exactly one entry and exit on `data` across the two files,
with neither dropped nor overwritten events. Require the entire new
block, unchanged zero tail and exact updated mtime. For `item`, accept
any combination of the original x and written Y bytes at the original
length. See [the selection check](../methodology.md#one-selected-file-with-two-dirty-files).

The ninth case uses `linked-commit`. Create `alias` as a second name
for `data`, check both paths in the guest and save the pre-WRITE
trace under `BEFORE_WRITE`. Start a fresh trace. Extend `data` with
a 4096-byte UNSTABLE4 write at 1048613. Read its attributes, COMMIT
that exact range followed by GETFH and request the storage cut. Require
the same bytes and gap as in the first case. Compare both recovered
names with the [metadata snapshots](../methodology.md#metadata-across-link-and-an-extending-write).

The [independent reader](../duvet/commit_range.py) starts from the
trial nonce and original request bytes. It checks the returned verifier,
file identity, completed ext4 sync on that inode, guest and storage logs,
and the recovered filesystem with read-only debugfs. Require the expected
ownership and modes and, except in the two-file case, an unchanged control file. The first three files
must have 1,052,709 bytes including a 37-byte zero gap. Both nonzero-offset
extension ranges end at EOF.

For the prefix require exactly the written values in bytes 0 through
4132. Allow either the original or the written value independently in
bytes 4133 through 8191. Require zeros in the remaining tail. For the prefix, suffix, shared and two-file cases the
[independent timestamp check](../duvet/ext4_time.py) runs read-only
`/usr/sbin/debugfs -R "stat /d000/data"` on the hashed `replay.img`.
Check the inode against the file ID and decode the raw ext4 seconds,
epoch and nanoseconds. Require an exact match with the post-WRITE
timestamp. The standalone Rust run checks the wire snapshots only
for this timestamp comparison. This observation describes the recovered
image after journal replay. Writes can reach storage between the reply
and the storage VM stopping.

For the interior range require every byte in the interval and the original
zeros everywhere the clients never wrote. Outside the interval, each dirty
byte may hold its old or new value. This fixture flags any third value as a
storage discrepancy. Positive controls require all-old, all-new and mixed
side regions to pass. Losing either endpoint or changing a clean guard must
fail. Whole-file flushing remains permitted. The test cannot attribute every
sync to an individual RPC or establish physical power-loss safety. The cache
disk and MinIO survive.

## COMMIT after reclaim

Use the same local environment as [range recovery](#commit-range-recovery).
The combined recording runs the pair under `GLIDENFS_RANGE_CUTS=1`.
For a focused run use the server and generated XDR bindings in a private
build directory. Keep the images in their original locations.

```sh
read -r run _ < target/duvet/evidence.current
build="$PWD/target/duvet/$run"
work=$(mktemp -d "$PWD/target/reclaim.XXXXXXXX")
TMPDIR=/dev/shm python3 -B verify/reclaim.py "$build/server" "$GLIDEFS" "$work/paired"
kernel=$(sha256sum "/boot/vmlinuz-$(uname -r)" | cut -d' ' -f1)
target/pynfs-env/bin/python3 -I -B verify/duvet/commit_reclaim.py "$build" "$work/paired" "$PWD/target" "$kernel" >"$work/check.json"
```

Start each peer with its own state disk and disposable GlideFS volume.
Write 4096 A bytes with FILE_SYNC4. Sync the guest and record the durable
recovery state and filesystem UUIDs. Overwrite the block with B bytes
using UNSTABLE4. After the reply stop the storage VM, then the NFS VM,
keeping the connection open through both cuts. The cache disk and
object store survive.

Recover the original volume, copy it and independently replay the copy's
journal before restarting NFS on the original. Require a new boot with
the original state and filesystem identities. Reclaim the saved OPEN
during grace, return an immediately recalled delegation if present, and
finish reclaim. Issue COMMIT(0, 0) followed by GETFH before any resend.
Require a changed verifier and compare READ with the recovered copy.
Resend the one buffer with FILE_SYNC4 and check a fresh COMMIT and READ.
After unmount, check the repaired bytes on the original export. The
[reader](../duvet/commit_reclaim.py) counts old bytes and accepts partial
persistence. If none were lost, the trial cannot show repair after loss.

# GlideFS recovery probe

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

## NFS acknowledgement cuts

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

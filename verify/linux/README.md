# Disposable Linux nfsd reference

The local verifier starts [linux.sh](../linux.sh) as an ordinary user. Each invocation builds a private initramfs from installed packages and boots the local kernel under QEMU/KVM. The guest owns two temporary 64 MiB ext4 images, a read-only export root and one writable volume. It uses four nfsd threads, NFSv4.1 over TCP, AUTH_SYS, synchronous exports and all users mapped to UID and GID 1000. The lease and grace times are 12 seconds. The export permits an unprivileged client source port.

## Requirements

Tested on Debian 13 x86-64, kernel 6.12.74, with read access to `/boot/vmlinuz-$(uname -r)` and its installed modules, access to `/dev/kvm`, and 512 MiB of guest memory per instance (up to three at once). Mounted tests also require mount.nfs and OpenBSD netcat at /usr/bin/nc. The host tools are Bash, QEMU with user networking, BusyBox, cpio, kmod, e2fsprogs, libc utilities including ldd, and the installed NFS server tools exportfs, rpc.mountd and nfsdcld. Compressed modules require the matching xz, gzip or zstd tool. No host mount, export, privileged helper, network download or system service change is needed.

QEMU forwards one TCP port on 127.0.0.1 to guest port 2049 with restricted user networking. Other local users could connect. Use a trusted, dedicated machine and synthetic data. There is no authentication of the client process.

## Controller contract

* Run `bash verify/linux.sh PORT` in the foreground, or save the background Bash PID for signals. Use a free port from 1024 through 65535. Capture stdout and stderr separately. Record the kernel and utility hashes printed on stderr with the result. The installed kernel can change between runs.
* Wait for the exact stdout line `READY` before sending requests. Give startup a deadline and treat failure to observe readiness as an infrastructure error. The guest checks client tracking, mountd's filehandle channel and the kernel's end-of-grace indicator. It also waits for one full second of guest uptime before starting nfsd. In local trials, sessions established in the first second of Linux 6.12.74 could return NFS4ERR_EXPIRED immediately after CREATE_SESSION.
* Each fresh guest has `/v000/d000/item` containing 31 ASCII x bytes and `/v000/d000/data` containing 1 MiB of zeros. For pynfs only, setting `SUITE_DIR=suite-0123456789abcdef` with a fresh 16-digit lowercase hex suffix also creates a writable `/v000/$SUITE_DIR/tmp`.
* When the client is idle, send `kill -USR1 "$pid"` and wait for the next stdout line `OBSERVED data=<sha256> item=<sha256>` before proceeding. The [guest init](init) syncs and inspects the files directly in the guest, requiring the two regular single-link files with the expected names and lengths. When the scenario creates a third file, the guest also reports its name and SHA-256 and requires a 4096-byte regular file with one link. The controller checks all three against the expected state. It never takes a digest from an NFS response. This check observes current file contents. It cannot prove replay executed exactly once or that data survives a crash.
* Send `kill -TERM "$pid"` and wait for the child on every exit path. The launcher reaps QEMU and removes its temporary directory. The guest also requests poweroff after ten minutes. A guest exit before intentional teardown invalidates the run.

The guest removes `/export/v000/lost+found` only if mkfs left an empty
directory there. A nonempty entry fails startup. This keeps the fresh
export traversable by UID 1000, including during recovery indexing.
The [REBT1 profile](../suite.md#reclaim-after-service-restart) uses a
dedicated observation sequence for service restart and cleanup.

## The candidate guest runs the server that ships

With `CANDIDATE` set, [linux.sh](../linux.sh) needs `GLIDENFS_PREPARE` too and lists `bin/glidenfs-prepare` among the guest's tools: the guest's PID 1 hands each volume to the server through `glidenfs-prepare`, so it runs unprivileged, confined to the volume, with `--recovery` (and so persistent filehandles) as released. `verify/duvet/evidence.py` builds and passes both binaries. [server](server) holds the one launch every guest script uses. `GLIDENFS_GUEST_FIXTURE=<reason>` starts the unconfined fixture server instead and prints the reason; no recorded live step sets it. The guest runs the fixture-feature binary, and the cgroup `prepare` requires carries no limits, so the release build and its cgroup limits are not covered here.

The one other unconfined server is the host-side conformance run on a local tree, which checks inodes directly. It answers ACCESS to the owner's exclusive retry after a chmod and reports volatile filehandles, unlike the confined server and nfsd.

## Guest clients

[client.sh](../client.sh) builds a separate guest with a dedicated NFS client ID for each actor. An isolated TCP forward connects each guest to the local fixture. The [client init](client-init) checks negotiated mount options, runs the Rust probe on a hard TCP NFSv4.1 mount with remote locks and requires a clean unmount. The two clients share neither a kernel nor a cache. They do share the same source IP as seen by the server. Local TCP forwarding and QEMU timing make this a correctness test. Do performance measurements separately.

The first run requests `lookupcache=none,actimeo=0`. The second uses ordinary client caching. Both verify the effective options via `/proc/mounts`. The probe samples the old name after a remote rename and logs the time until ENOENT. The normal profile permits at most 35 seconds in this fixture. This is a regression threshold selected for the measured kernel and sequence of calls, separate from any protocol requirement.

A pass here covers a fresh in-memory client history on this specific kernel and export configuration. The default reference uses raw images. See the [matched guest commands](../README.md#matched-guests-and-glidefs) for the optional GlideFS backing and unprivileged candidate guest. Neither mode checks recovery across guest restarts or persistence after teardown.

## Delayed writeback

Use an unprivileged account on a trusted test host. This profile needs
`dmsetup`, `filefrag`, GNU `dd` and the guest's `dm_mod` module in addition
to the [guest prerequisites](#requirements). All block devices in this test
belong to the guest. Only fresh synthetic ext4 disks are accepted. The
launcher rejects persistent volumes, GlideFS and upstream suite setup in
this mode.

```sh
export CANDIDATE=$PWD/target/release/glidenfs
cargo test --locked --release -p glidenfs-verify live_delayed_writeback -- --ignored --nocapture
cargo test --locked --release -p glidenfs-verify linux_delayed_writeback -- --ignored --nocapture
cargo test --locked --release -p glidenfs-verify live_overlapping_writeback -- --ignored --nocapture
```

The third test runs [four concurrent cases](../methodology.md#writeback-during-commit).
Each new guest holds a single ext4 sync while another NFS client
writes on the same export. The profile pins the observed Linux and
GlideNFS outcomes separately. Recheck any change against the standard.

The second test checks the independent Linux nfsd control. Run it
even if the candidate fails. A false success fails that server's own
test, including when Linux is the server. See [the measured result](../results.md).

1. The [guest](fault) syncs the one-MiB zero file, identifies its first
   allocated block and opens a separate writable file description. The
   guest makes only that 4 KiB data block return I/O errors, leaving
   journal and metadata writes available.
2. The [wire client](../../crates/verify/src/wire/writeback.rs) requires
   an actual UNSTABLE reply to a nonzero 4 KiB overwrite at offset zero.
   It reads the new bytes through NFS. The normal case keeps the file
   open. A separate stress case closes it before COMMIT, outside the
   [normal client flush ordering](https://www.rfc-editor.org/rfc/rfc8881.html#section-10.3.1).
3. The controller sends USR2 to the fixture. The guest requires EIO on
   fsync of the independently opened description, restores the healthy
   block mapping, and verifies the unchanged extent and original zeros
   through direct reads of both file and device. This deliberately lets a
   second process observe the error before the server's COMMIT.
4. The client sends a whole-file COMMIT twice with new sequence numbers,
   replaying each with a new RPC XID. After restoration the disk must
   still contain the original zeros. A successful COMMIT with the original
   verifier fails the check. GlideNFS must return IO on all four calls and
   on a fresh stable WRITE. A storage status, timeout or missing observation
   outside the tested outcomes cannot establish a pass.

In the candidate guest one unmodified server starts two loopback listeners.
The restricted QEMU network forwards two local connections via one-shot
[guest relays](fault-neighbor). The healthy export uses a separate ext4
device. Open both files before inducing the failure. Between the first
COMMIT replay and the next fresh COMMIT, require an UNSTABLE write on the
healthy export, COMMIT with a matching verifier, GETFH and a full READ.
After the second failed COMMIT and its retry, send a FILE_SYNC write
of four bytes at offset 4096 to the fenced export. GETFH follows each
tested COMMIT and the refused WRITE. Errors must terminate the compound.

The guest records both listening sockets, PID, process start and device
and inode identities immediately before the first COMMIT and after the
refused stable WRITE. The first observation follows mapping restoration. Its healthy file
readback covers the first 4096 bytes. The faulted file and its underlying
device must match across the first 8192 bytes at all four observations.
The error mapping covers only the first 4096 bytes. Linux runs the
single-export comparison without a neighbor or the extra fenced WRITE.

The candidate CLOSE guest enables recovery from startup. After those
four observations, disconnect both sockets. Stop the original server,
unmount the data filesystem, verify the mount is absent and remount the
same restored mapping without reseeding it. Check both direct reads.
Restart only the primary export, retaining its key and client snapshot.
The [separate capture](../duvet/commit_writeback.py) `reattached.wire`
must show the same server scope, major ID and filehandle, a new session
and a changed COMMIT verifier before any resend. Require agreement on
the replay, then READ both blocks via NFS and check them directly again.

The fixture supplies `GLIDENFS_FAULT_TRIAL` with the wire nonce and CLOSE
choice. Each guest echoes this value and its boot ID before arming the
fault. Each guest's `client.wire` preserves issue order across connections.
Each connection numbers its own XIDs starting at one. Use the manifest
nonce for the open case, flip its low bit for the CLOSE case and invert
all 64 bits for the healthy session. Keep each guest's `stdout`,
`stderr` and the manifest with the capture.
This test does not exercise a real failing GlideFS device or establish
recovery after a whole-host crash.

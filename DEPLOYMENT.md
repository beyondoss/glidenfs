# Deploy GlideNFS on Linux

Use a tenant-specific server address and enforce source-address checks on
the host network. The release server refuses loopback. With `--attested`,
the host vouches for peer addresses and a client administrator can assert
any user ID. Read the [access requirements](ARCHITECTURE.md#who-can-access-a-volume)
and [durability contract](ARCHITECTURE.md#what-is-durable-when) before deployment.
For a disposable example, use the [demo](README.md#quickstart).

## Demo prerequisites

The [quickstart](README.md#quickstart) uses Mise, Rust 1.92.0 and the native
build tools (a C compiler, CMake and Make). Run it unprivileged with access
to `/dev/kvm`, 1 GiB for the guest, a readable `/boot/vmlinuz-$(uname -r)`
and matching modules including FUSE, ext4, NFSv4, veth and virtio.

On Debian 13 the guest builder uses `qemu-system-x86`, `busybox`, `cpio`,
`kmod`, `e2fsprogs`, `iproute2`, `nfs-common`, `mount`, `util-linux` (2.39+)
and the decompressor for your kernel modules. The VM runs the release server
with two client namespaces and no external network. Its [launcher](verify/linux/demo.sh)
removes the temporary 2 GiB sparse disk image on exit.

## Install

Linux only. Starting the server needs util-linux 2.39 or later. The client
refuses to mount on Linux 6.18.21 and later 6.18 releases, 6.19.11 and later, and
7.x (ARCHITECTURE.md says why).

```sh
cargo build --locked --release -p glidenfs -p glidenfs-client
```

## Create a volume

**Formatting erases the selected device.** Replace `DEVICE` with an empty device reserved for this volume. Run the setup block as root in a fresh shell.

Create the [volume layout](ARCHITECTURE.md#a-volume) with restrictive permissions.

```sh
set -eu
umask 077
ROOT=/srv/volumes/a
mkdir -p "$ROOT"
mkfs.ext4 DEVICE
mount DEVICE "$ROOT"
chmod 700 "$ROOT"
mkdir "$ROOT/v000" "$ROOT/private"
chmod 755 "$ROOT/v000"
head -c 32 /dev/urandom >$ROOT/private/.glidenfs-key
printf GNFSNEW1 >$ROOT/private/.glidenfs-epoch
chmod 600 $ROOT/private/.glidenfs-key $ROOT/private/.glidenfs-epoch
chown -R 4294967294:4294967294 $ROOT/private
```

## Start the server

Copy `glidenfs` from `target/release` to `/usr/local/bin`. Start the server, then add the volume. `SERVER_IP` is the address clients dial, `CLIENT_IP` a permitted client IPv4 address or a comma-separated list of up to 64 addresses, and `268435456` the first of a free range of host ids. If Linux's own NFS server runs on the machine, it holds port 2049: stop it or use another port.

```sh
sudo systemd-run --unit=gnfs -p TimeoutStopSec=90 \
  -p MemoryHigh=75% -p MemoryMax=85% /usr/local/bin/glidenfs \
  --control /run/glidenfs.sock --ids 268435456 --recovery --attested --owners
sudo glidenfs add --control /run/glidenfs.sock --ids 268435456 SERVER_IP 2049 /srv/volumes/a CLIENT_IP
```

The `--owners` flag enables [directory ownership](ARCHITECTURE.md#ownership).
The server can also serve ordinary NFS mounts on the same volume.

## Mount with the GlideNFS client

Install `target/release/glidenfs-client` in the sandbox. One process handles
all mounts. The client uses `/dev/fuse` and needs a private directory on
local disk for each mount's identity and change log. Keep that directory
across restarts.

The [client binary](crates/client/src/bin/glidenfs-client.rs) reads the
generation counter from `/dev/vmclock0` to detect restored or copied VMs.
Without a readable counter it uses NFS without taking directory ownership.
Exports configured with `squash` or `identity=` also use ordinary NFS.

Start the service as root inside the sandbox. It runs in the foreground.

```sh
install -d -m 0700 /var/lib/glidenfs/workspace
mkdir -p /workspace
glidenfs-client serve /run/glidenfs-client.sock
```

From a second root shell in the same sandbox, replace `SERVER_IP` with the server's
IPv4 address. Use an empty mount point.

```sh
glidenfs-client add /run/glidenfs-client.sock /workspace SERVER_IP:2049 v000 /var/lib/glidenfs/workspace
```

Applications can now use `/workspace`. To unmount it, run
`glidenfs-client remove /run/glidenfs-client.sock /workspace`.
For automatic recovery across client process restarts, configure the
[service manager's descriptor store](ARCHITECTURE.md#the-clients-mount).

## Mount with the Linux NFS client

A machine using the kernel NFS client can share the same workspace.
Choose an empty mount point and run

```sh
sudo mount -t nfs4 -o vers=4.1,port=2049,proto=tcp,sec=sys,hard SERVER_IP:/v000 /mnt
```

## Metrics

Both programs print Prometheus text over their control socket. Neither opens a
port.

```sh
sudo glidenfs metrics --control /run/glidenfs.sock
sudo glidenfs-client metrics /run/glidenfs-client.sock
```

To scrape them, write the output where your collector reads files, such as the
node exporter's textfile directory. `HELP` in the output says what each name
means and what healthy looks like. A server volume is `volume="ADDRESS:PORT"`.
A mount is `mount="MAJOR:MINOR"`, its device number: find its path with
`grep ' MAJOR:MINOR ' /proc/self/mountinfo`.

A number that could not be read is left out and `unread` names the part. It is
never printed as 0.

| Server, `glidenfs_` | Client, `glidenfs_client_` | Question |
| --- | --- | --- |
| `volume_serving`, `volume_fenced_total`, `fsync_seconds` | `connected`, `connection_errors_total`, `rpc_seconds` | Is it GlideNFS, the disk or the network? |
| `errors_total{op,status}` | `errors_total{op,errno,from}` | What do programs see, and which side decided it? |
| `operations_total`, `request_seconds`, `requests_in_flight`, `oldest_request_seconds` | `call_seconds{op,at}`, `wait_seconds{on}`, `calls_in_flight{on}`, `oldest_call_seconds{on}` | Where is the time? |
| `grants`, `grants_asked_back`, `oldest_ask_back_seconds`, `give_back_seconds`, `grants_refused_total` | `grants`, `grants_asked_back`, `givebacks_total` | Is a folder stuck? |
| | `unsent_entries`, `unsent_bytes`, `oldest_unsent_seconds`, `lost_total` | Is data at risk? |
| `used`, `limit`, `refused_total`, `volumes_refused_total` | `limit{what}`, against `unsent_entries` and `unsent_bytes` | Is something running out? |
| `build_info`, `start_time_seconds`, `volume_instance` | `build_info`, `start_time_seconds`, `recoveries_total` | What changed? |

Both also have `unread`.

### A program hangs

1. On the client, find the mount with a growing `oldest_call_seconds`. Its `on`
   label says what the call waits for. If no mount has one, the call is not
   waiting in GlideNFS. A wait of 30 s is also in the client's log
   (`waits_long:`), with the program's thread.
2. Follow the label:

| `on` | The call waits for | Check |
| --- | --- | --- |
| `running` | nothing with a name: it is being worked on, here or at the server | the server's `oldest_request_seconds` and `fsync_seconds`; `rpc_seconds` |
| `server_silent` | a server that does not answer | `connected`, `systemctl status gnfs`, the route. Calls continue once it answers |
| `server_still_running` | a request the server has and has not finished, its own or an earlier one of the same file | the server's disk: its `oldest_request_seconds` and kernel log |
| `server_later` | the server said not now | the server's `refused_total`; a folder [not coming back](#a-folder-does-not-come-back) |
| `session` | the session with the server, being made | `connected`, `recoveries_total`, the client's log |
| `slot` | one of the 32 places for a request at the server | what the other calls wait on: they hold the places |
| `platform_word` | the platform's word after a [snapshot or fork](#snapshot-or-fork-a-client-machine) | the platform |
| `kernel_pages` | the guest kernel, writing pages out | `unsent_entries` against its limit; `connected` |
| `lent_folder` | a lent folder: a grant going back, or another mount's | [a folder does not come back](#a-folder-does-not-come-back) |
| `log_unsent` | changes made here, to reach the server, as `fsync` does | that `unsent_entries` falls; `connected` |

A program killed while it waits is gone at once. What it had sent still
happens, or not, when the server gets to it.

### A program got an error

Read `errors_total` on the client. `from="server"`: the server decided it, and
its `errors_total` has the same operation under `status`. `from="client"`: the
client decided it, and its log says why. `noent` from `lookup` is a program
asking for a missing file. A rising `lost_total` means the server refused
changes made on this mount; programs got `EIO`, and the server's log names the
change. A rising `unknown_outcome_total` means a program got `EIO` for a call
that may have happened, or may yet: the client's log names the call and the
file's inode.

### A folder does not come back

1. On the server, `grants_asked_back` above 0 with a growing
   `oldest_ask_back_seconds` means a mount has not returned a folder.
2. Read each client's metrics. The holder has `grants_asked_back` above 0. A
   client that does not answer the command is stopped or gone.
3. If the holder's `unsent_entries` falls, wait: it is sending its changes. If
   it does not, check its `connected` and its log.
4. A holder that is silent for 90 seconds loses the folder to whoever waits,
   and its unsent changes are lost.

### May I restart?

* The server: `sudo systemctl reload glidenfs` hands over to the new binary
  without ending connections. A `restart` makes calls wait until each volume is
  added again.
* The client under systemd with its descriptor store: yes, while the server
  answers (`connected 1`, and `oldest_call_seconds` not growing). Unsent
  changes are on its disk and the new process sends them. Not while a read
  waits for a slow or silent server: if another program locks that file, the
  old process cannot end, the new one cannot serve, and the mount hangs until
  it is aborted. What `fsync` reported as saved stays saved.
* The client's machine: first check that every mount has `unsent_entries 0`.

## Server upgrades

For planned upgrades, use the [systemd service](deploy/glidenfs.service)
in place of the transient unit above. Include `--owners` in `GNFS_ARGS`
when using directory ownership. Install the new binary and run
`sudo systemctl reload glidenfs` for a [live handover](ARCHITECTURE.md#handing-over-to-a-new-server).
After a cold restart, add each volume again.

See [startup options](ARCHITECTURE.md#starting-it) and the
[control socket protocol](ARCHITECTURE.md#the-control-socket) for launcher integration.

## Snapshots and forks

Use the [GlideFS API](https://github.com/beyondoss/glidefs#api) to fork the
underlying block device. Mount the copy at a separate path and choose a
free listener address and port. The copy inherits the source's client
records. Pass `restored` when adding **the copy** so clients of the source
cannot reclaim locks on it.

```sh
sudo glidenfs add --control /run/glidenfs.sock --ids 268435456 \
  SERVER_IP 2050 /srv/volumes/copy CLIENT_IP restored
```

Keep passing `restored` on retries until the server reports `READY`. Omit
it on normal restarts. See [restore behavior](ARCHITECTURE.md#starting-from-an-older-copy).

## Snapshot or fork a client machine

This is for the program that snapshots, restores or forks virtual machines
that mount a volume with the GlideNFS client. A client may hold changes the
server does not have yet, and a snapshot copies them. Only one machine may
send them. The client tells its programs about changes it has to drop, but
only the platform knows which machine is which.

Tell every mount of a client process with its two commands, run as root or as
the client's user:

```sh
glidenfs-client prepare-sleep SOCKET 30   # before a snapshot; 30 is seconds
glidenfs-client woke SOCKET same          # after a restore; or: copy
```

| Exit | Meaning |
| --- | --- |
| 0 | Every mount said yes |
| 1 | Some mount did not. Their mount points are on standard output, one to a line |
| 2 | Nothing is known of any mount: a wrong command, no client at `SOCKET`, or no answer in time |

Treat 1 and 2 after `prepare-sleep` as `false` below. The command speaks to the
mounts the process has when it runs, so add none between it and the snapshot.
A sleep stands until `woke`, also after a failed `prepare-sleep`: if you take
no snapshot, run `woke SOCKET same`.

A program that holds the mount itself uses
[`Platform`](crates/client/src/platform.rs), whose `prepare_sleep` and `woke`
the commands call. Give `mount::platform` the same `Snapshots` as the mount.

**Before a snapshot**, run `prepare-sleep` and wait for exit 0. Then nothing
is unsent and no folder is lent, so a copy has nothing to lose. After `false`
the snapshot is still usable, but every copy drops the changes that were
unsent, and the next `fsync` or `close` of those files fails with `EIO`.

**After every restore**, run `woke` within 5 seconds:

| What happened | Run |
| --- | --- |
| The machine never ran again after the snapshot, and this is the only machine started from it | `woke SOCKET same` |
| The original ran on, even briefly, and then died | `woke SOCKET copy` |
| The original is still running | `woke SOCKET copy` |
| Several machines start from one snapshot | `woke SOCKET copy` in each |
| You do not know | `woke SOCKET copy` |

Say `same` only in the first row. A machine brought back from an older
snapshot after its host was lost is the second row: it ran on after the
snapshot. Told `same` there, the client takes itself for a copy when the
server shows changes it never made, and says so in its log. It cannot see
this of two machines that run at once from one address: they can lose changes
that `fsync` reported as saved.

**Also required:**

- Wait for `woke` to return before taking the next snapshot of that machine.
- No two running machines may reach the server from one address. Give a copy
  its own address before calling `woke`.
- Give the guest `/dev/vmclock0`. Without it the client cannot see that it
  was restored, and borrows no folder.
- Before booting a copy of a machine's disk without its memory, delete each
  mount's private directory (`/var/lib/glidenfs/workspace` above) from the
  copy. It names the original.

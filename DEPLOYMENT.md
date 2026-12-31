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
to `/dev/kvm`, 512 MiB for the guest, a readable `/boot/vmlinuz-$(uname -r)`
and matching modules including ext4, NFSv4, veth and virtio.

On Debian 13 the guest builder uses `qemu-system-x86`, `busybox`, `cpio`,
`kmod`, `e2fsprogs`, `iproute2`, `nfs-common`, `mount`, `util-linux` (2.39+)
and the decompressor for your kernel modules. The VM runs the release server
with two client namespaces and no external network. Its [launcher](verify/linux/demo.sh)
removes the temporary disk on exit.

## Install

Linux only. Starting the server needs util-linux 2.39 or later.

```sh
cargo build --locked --release -p glidenfs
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
  --control /run/glidenfs.sock --ids 268435456 --recovery --attested
sudo glidenfs add --control /run/glidenfs.sock --ids 268435456 SERVER_IP 2049 /srv/volumes/a CLIENT_IP
```

## Mount from Linux

On each permitted client, choose an empty mount point and run

```sh
sudo mount -t nfs4 -o vers=4.1,port=2049,proto=tcp,sec=sys,hard SERVER_IP:/v000 /mnt
```

For planned upgrades, use the [systemd service](deploy/glidenfs.service)
in place of the transient unit above. Install the new binary and run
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

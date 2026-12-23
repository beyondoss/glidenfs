#!/usr/bin/env python3
"""Root, throwaway machine, KDC set up by kerberos.sh, binaries in /usr/local/bin. marker_powercut.py server|writer
Record every block write while a confined process writes the revocation marker (server: the serving export process; writer: the
marker writer the supervisor starts when no process serves), then cut the power at every logged write and require: from the mark
made after REVOKED, the marker is there as written; before it, it is absent or as written (so a repeat REVOKE can succeed)."""
import os, random, shutil, stat, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE + "/../powercut")
import dmlog

variant = sys.argv[1]
ip = subprocess.check_output("ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p'", shell=True, text=True).strip()
W = "/var/tmp/marker"
ROOT, OUT = "/srv/pcm/e", 270532610


def sh(c, ok=True):
    r = subprocess.run(c, shell=True, capture_output=True, text=True)
    assert not ok or r.returncode == 0, (c, r.stderr)
    return r.stdout.strip()


sh("pkill -x glidenfs", ok=False)
sh(f"umount {ROOT}; dmsetup remove mk; rm -rf {W} /srv/pcm /var/lib/glidenfs; mkdir -p {W} {ROOT} {W}/mnt; chmod 755 /srv /srv/pcm", ok=False)
sh(f"truncate -s 64M {W}/base && mkfs.ext4 -q -F -b 4096 {W}/base && mount -o loop {W}/base {ROOT}")
sh(f"rmdir {ROOT}/lost+found; mkdir {ROOT}/v000 {ROOT}/private; chmod 700 {ROOT} {ROOT}/private; chmod 755 {ROOT}/v000; head -c 32 /dev/urandom >{ROOT}/private/.glidenfs-key;"
   f" printf GNFSNEW1 >{ROOT}/private/.glidenfs-epoch; chmod 600 {ROOT}/private/.glidenfs-*; chown -R 4294967294:4294967294 {ROOT}/private;"
   f" kadmin.local ktadd -k {ROOT}/private/keytab -norandkey nfs/krbsrv.test@GLIDENFS.TEST >/dev/null && chmod 600 {ROOT}/private/keytab")
sh(f"umount {ROOT} && cp {W}/base {W}/live && truncate -s 1G {W}/log")
data = sh(f"losetup --find --show {W}/live")
log = sh(f"losetup --find --show {W}/log")
sh(f"modprobe dm-log-writes; dmsetup create mk --table \"0 $(blockdev --getsz {data}) log-writes {data} {log}\" && mount /dev/mapper/mk {ROOT}")

os.makedirs("/sys/fs/cgroup/gnfs-marker", exist_ok=True)
cmd = ["/usr/local/bin/glidenfs-prepare", "--user", "5000:5000", "--cgroup", "/sys/fs/cgroup/gnfs-marker", "--export", ip, "20491", ROOT, "alice@GLIDENFS.TEST", str(OUT),
       "--identity", "1000:1000", "--", "/usr/local/bin/glidenfs", "--recovery", "--krb5i", "nfs/krbsrv.test@GLIDENFS.TEST", "--control-stdin"]
errs = open(f"{W}/err", "w+")
server = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errs, text=True)
assert server.stdout.readline().strip() == "READY"
time.sleep(1)
sh("sync; sleep 1")


def export_child():
    return sh(f"pgrep -u {OUT} -f '[e]xport-child' | head -1", ok=False)


if variant == "writer":
    os.kill(int(export_child()), 9)
    for _ in range(200):
        if export_child():
            break
        time.sleep(0.02)
    time.sleep(1)
    # the second exit makes the supervisor wait, so no process serves the export
    os.kill(int(export_child()), 9)
    time.sleep(0.02)
sh("dmsetup message mk 0 mark before")
server.stdin.write("REVOKE 20491\n")
server.stdin.flush()
answer = server.stdout.readline().strip()
while answer.startswith(("BUSY", "IDLE", "DOWN")):
    answer = server.stdout.readline().strip()
sh("dmsetup message mk 0 mark revoked")
assert answer == "REVOKED 20491", answer
errs.seek(0)
said = errs.read()
assert ("a confined process writes" in said) == (variant == "writer"), said[-600:]
server.kill()
server.wait()
sh("pkill -9 -x glidenfs", ok=False)
time.sleep(1)
sh(f"umount {ROOT} && dmsetup remove mk && losetup -d {data} && losetup -d {log}")

entries, sector = dmlog.parse(f"{W}/log")
at = {e.name: e.index for e in entries if e.is_mark}
before, revoked = at["before"], at["revoked"]


def look(image):
    """None: no marker. 'ok': as the server requires it. Else what is wrong."""
    sh(f"mount -o loop {image} {W}/mnt")
    try:
        path = f"{W}/mnt/private/.glidenfs-revoked"
        try:
            s = os.lstat(path)
        except FileNotFoundError:
            return None
        good = stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o600 and s.st_uid == 4294967294 and s.st_size == 0 and s.st_nlink == 1
        return "ok" if good else f"mode {oct(s.st_mode)} uid {s.st_uid} size {s.st_size} nlink {s.st_nlink}"
    finally:
        sh(f"umount {W}/mnt")


rng = random.Random(1)
cuts = images = absent = present = 0
red = []
with open(f"{W}/log", "rb") as logf:
    for k in range(before, len(entries) + 1):
        prefix = entries[:k]
        pending = []
        for e in entries[k:]:
            if e.flags & dmlog.FLUSH:
                break
            if e.data_len and not e.flags & (dmlog.MARK | dmlog.DISCARD):
                pending.append(e)
        cuts += 1
        for variant_no in range(1 + (4 if pending else 0)):
            shutil.copyfile(f"{W}/base", f"{W}/cut")
            with open(f"{W}/cut", "r+b") as image:
                dmlog.apply(image, logf, prefix, sector)
                for e in (rng.sample(pending, rng.randint(1, len(pending))) if variant_no else []):
                    logf.seek(e.data_at)
                    image.seek(e.sector * sector)
                    image.write(logf.read(e.data_len))
            found = look(f"{W}/cut")
            images += 1
            absent += found is None
            present += found == "ok"
            if (found not in (None, "ok")) or (k > revoked and found is None):
                red.append((k, variant_no, found))
print(f"{sys.argv[1]}: {len(entries)} logged entries, mark before={before} revoked={revoked}, {cuts} cut points, {images} images: {present} with the marker, {absent} without")
if red:
    print(f"MARKER: RED {len(red)}: {red[:5]}")
    sys.exit(1)
assert present and absent
print("MARKER: GREEN")

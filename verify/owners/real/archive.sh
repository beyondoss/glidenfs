#!/usr/bin/env bash
# As root: unpack an archive with mixed owners, modes, set-ID files, symlinks
# and hard links; `cp -a` the same tree. Every entry's owner, mode, type and
# content must be what nfsd keeps.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
src=/var/tmp/archive-src
rm -rf $src && mkdir -p $src && cd $src || exit 1
blob() { python3 -I -c 'import random,sys; sys.stdout.buffer.write(random.Random(sys.argv[2]).randbytes(int(sys.argv[1])))' "$@"; }
n=0
for owner in 0:0 1000:1000 999:50 65534:65534 100000:100000 1000:0 0:1000; do
    for mode in 0644 0755 0600 0400 0000 4755 2755 6750 2644 1777 2775 0700; do
        n=$((n + 1))
        blob $((n * 97)) $n >f$n && chown $owner f$n && chmod $mode f$n
        mkdir d$n && echo x >d$n/in && chown $owner d$n d$n/in && chmod $mode d$n
    done
    ln -s f$n s$n && chown -h $owner s$n
    ln f$n h$n
done
ln -s /nowhere dangling && chown -h 1000:1000 dangling
mkfifo pipe && chown 999:50 pipe && chmod 2660 pipe
blob 3000000 big >big && chown 1000:3000 big
truncate -s 5M sparse && echo end >>sparse
long=$(printf 'n%.0s' $(seq 255))
echo long >"$long"
mkdir -p deep/1/2/3/4/5/6/7/8 && echo deep >deep/1/2/3/4/5/6/7/8/f && chown -R 1000:1000 deep
tar --numeric-owner -cf /var/tmp/archive.tar . || exit 1
cd /

mkdir $MNT/untar $MNT/copy $MNT/linked
# A hard link to a symlink, on its own, so that the rest is compared whole.
symlink_link() { cd $MNT/linked && ln -s target s && chown -h 1000:1000 s && ln s hs && [ "$(stat -c '%F %h' hs)" = 'symbolic link 2' ]; }
check hard-link-to-symlink symlink_link
cd /
# As apt clears its temporary directory: unlink each name as readdir gives it.
remove_while_listing() {
    python3 -I - $MNT/listing <<'PY'
import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
top = sys.argv[1]
for n in (30, 3000):
    d = f"{top}{n}"
    os.mkdir(d)
    for i in range(n):
        os.symlink("/var/cache/apt/archives/" + "x" * 60 + str(i), f"{d}/{i:02}-package_{'v' * 30}.deb")
    # The whole directory is listed once (as dpkg does), then read again in
    # pieces while each piece is unlinked: the second read resumes at a cookie
    # that is not the last one the server issued.
    os.listdir(d)
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    buf = ctypes.create_string_buffer(1024)
    while (got := libc.syscall(217, fd, buf, len(buf))) > 0:  # getdents64, x86_64
        at = 0
        while at < got:
            length = struct.unpack_from("H", buf, at + 16)[0]
            name = ctypes.string_at(ctypes.addressof(buf) + at + 19)
            at += length
            if name not in (b".", b".."):
                os.unlink(name, dir_fd=fd)
    os.close(fd)
    left = len(os.listdir(d))
    if left:
        sys.exit(f"{left} of {n} names left after unlinking every name readdir gave")
PY
}
check remove-while-listing remove_while_listing
check untar tar --numeric-owner -C $MNT/untar -xpSf /var/tmp/archive.tar
check copy cp -a $src/. $MNT/copy/
echo 3 >/proc/sys/vm/drop_caches
manifest $MNT/untar >"$OUT/untar.manifest"
manifest $MNT/copy >"$OUT/copy.manifest"
# Both must also be the source itself, so a difference both servers share shows.
manifest $src >"$OUT/source"
check untar-is-source diff "$OUT/source" "$OUT/untar.manifest"
check copy-is-source diff "$OUT/source" "$OUT/copy.manifest"

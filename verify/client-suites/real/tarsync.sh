#!/usr/bin/env bash
# tar and rsync onto the mount: a real tree unpacked, copied by rsync with hard
# links, changed at the source and synced again; then both against the source.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
src=/var/tmp/eh-src
if [ ! -e $src.tar ]; then
    rm -rf $src && mkdir -p $src && cp -a /usr/include $src/include && cp -a /usr/lib/python3 $src/python3 &&
        ln $src/include/stdio.h $src/include/stdio.h.hard && ln -s ../include/stdlib.h $src/python3/stdlib.link &&
        tar -C $src -cf $src.tar . || exit 1
fi
same() { diff <(manifest $src) <(manifest "$1") >/tmp/eh-diff || { head -10 /tmp/eh-diff; return 1; }; }
mkdir $MNT/untar $MNT/rsync
check untar tar -C $MNT/untar -xpf $src.tar
check untar-same same $MNT/untar
check rsync rsync -aH $src/ $MNT/rsync/
check rsync-same same $MNT/rsync
find $src/include -maxdepth 1 -type f | sort | head -200 | while read -r f; do echo "/* $RANDOM */" >>"$f"; done
rm -rf $src/python3/dist-packages/urllib3 2>/dev/null
tar -C $src -cf $src.tar .
check rsync-again rsync -aH --delete $src/ $MNT/rsync/
check rsync-again-same same $MNT/rsync
quiet() { [ -z "$(rsync -aHcni --delete $src/ $MNT/rsync/)" ] || { rsync -aHcni --delete $src/ $MNT/rsync/ | head; return 1; }; }
check rsync-checksums-agree quiet

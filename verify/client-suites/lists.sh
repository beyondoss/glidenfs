# The auto group, generic and nfs, as the earlier parity runs took it.
cd /root/xfstests-dev/tests && awk '/( |\t)auto( |\t|$)/ {d=FILENAME; sub("/group.list", "", d); print d "/" $1}' generic/group.list nfs/group.list

#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t tmpfs run /run; mount -t tmpfs tmp /tmp
arg() { sed -n "s/.* $1=\([0-9]*\).*/\1/p" /proc/cmdline; }
mount -t nfs4 -o vers=4.1,proto=tcp,sec=sys,hard,port=$(arg port) 10.50.0.1:/v000 /mnt/s && python3 -u /guest.py $(arg id)
reboot -f

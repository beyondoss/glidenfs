#!/usr/bin/env bash
# Copy every result off the machine, and keep the newest of each file.
E=$HOME/.cache/tmp/gnfs-v/eh; R=$(dirname "$0")/rig.sh
[ -e $E/pairs/m ] || exit 0
timeout 150 $R on m "sudo sh -c 'tar -czf - --ignore-failed-read /root/results /var/tmp/eh/*.log /var/tmp/eh/*.tsv /var/tmp/eh/*.txt /var/tmp/part*.log /var/tmp/glide.err 2>/dev/null'" >$E/logs/m.tmp
[ -s $E/logs/m.tmp ] && gzip -t $E/logs/m.tmp 2>/dev/null && mv $E/logs/m.tmp $E/logs/m-results.tgz && mkdir -p $E/keep && tar -C $E/keep -xzf $E/logs/m-results.tgz

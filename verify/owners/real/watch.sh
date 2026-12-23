#!/usr/bin/env bash
# File watchers and editors. inotify reports what this client's kernel did: not
# what another client did to the same directory. BREAK=local makes "the other
# client's" changes here and the editor write something else, to show both
# checks can fail.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
other "umount -l $MNT 2>/dev/null; mkdir -p $MNT && mount -t nfs4 -o $OPTS $SPEC $MNT" || { fail second-mount "cannot mount"; exit 1; }
trap 'other umount -l $MNT 2>/dev/null' EXIT
there() { if [ "${BREAK:-}" = local ]; then sh -c "$1"; else other "$1"; fi; }
mkdir $MNT/w
echo one >$MNT/w/seen
inotifywait -m -r --format '%e %f' $MNT/w >/var/tmp/events 2>/var/tmp/watch.err &
watcher=$!
for i in $(seq 50); do grep -q established /var/tmp/watch.err && break; sleep 0.2; done
echo x >$MNT/w/local && rm $MNT/w/local
sleep 1
check local-changes-are-reported grep -q 'CREATE local' /var/tmp/events
cat $MNT/w/seen >/dev/null
: >/var/tmp/events
t0=$(date +%s%N)
there "echo two >$MNT/w/seen; echo new >$MNT/w/remote; mv $MNT/w/remote $MNT/w/renamed"
for i in $(seq 700); do [ "$(cat $MNT/w/seen)" = two ] && break; sleep 0.1; done
record other-client-write-visible-after "$((($(date +%s%N) - t0) / 1000000))ms by rereading the file"
for i in $(seq 700); do [ -e $MNT/w/renamed ] && break; sleep 0.1; done
record other-client-rename-visible-after "$((($(date +%s%N) - t0) / 1000000))ms by looking the name up"
sleep 10
kill $watcher
remote_events() { ! grep -E '(MODIFY|CREATE|MOVED|DELETE|CLOSE_WRITE|ATTRIB)[A-Z_,]* (seen|remote|renamed)' /var/tmp/events; }
check other-client-changes-are-not-reported remote_events
editor() {
    local f=$MNT/w/edited to=beta
    [ "${BREAK:-}" = local ] && to=gamma
    printf 'alpha\n' >$f && chown 1000:1000 $f && chmod 640 $f && mkdir -p /var/tmp/home-1000 && chown 1000:1000 /var/tmp/home-1000 && chown 1000:1000 $MNT/w &&
        as 1000 1000 - vim -u NONE -i NONE -es -c 'set nocompatible swapfile backup writebackup' -c "%s/alpha/$to/" -c wq $f &&
        remount && [ "$(cat $f)" = beta ] && [ "$(cat "$f~")" = alpha ] && [ "$(stat -c '%a %u:%g' $f)" = '640 1000:1000' ] && [ ! -e $MNT/w/.edited.swp ]
}
check editor-save-with-swap-and-backup editor

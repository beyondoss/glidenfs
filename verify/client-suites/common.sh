# Sourced on a client, as root, by the run scripts. SIDE is A (our client) or
# B (the Linux client) and both are against this server build with --owners.
. /root/real.env
S=/opt/real/scripts
remote() { ssh -n -o BatchMode=yes -o StrictHostKeyChecking=accept-new "$SERVER" "$@"; }
up() { read -r u _ </proc/uptime; echo "$u"; }
# Changes answered by our client and applied by the server: the highest the
# holder record of each ring has said.
# A mount's counters start again with each mount: the sum, over the mounts of
# one ring, of the highest each said.
applied() { awk '/EH-COUNT none|eh_mount: ended/{t+=m; m=0} /EH-COUNT applied=/{split($3,a,"="); if (a[2]+0>m) m=a[2]+0} END{print t+m}' /var/tmp/eh/client-$1.log 2>/dev/null || echo 0; }
lines() { command grep -h -c "$@" /var/tmp/eh/client-test.log /var/tmp/eh/client-scr.log 2>/dev/null | awk '{n+=$1} END{print n+0}'; }
# applied(test) applied(scratch) grants givebacks requests lost+EIO lines
counts() {
    if [ $SIDE = A ]; then
        echo "$(applied test) $(applied scr) $(lines 'lent: grant [0-9]*$') $(lines giveback_total) $(bash /opt/eh/sample.sh total) $(lines -iE 'lost|input/output|panic')"
    else echo "0 0 0 0 0 0"; fi
}
delta() { paste -d' ' <(tr ' ' '\n' <<<"$1") <(tr ' ' '\n' <<<"$2") | awk '{printf "%s%d", (NR>1?" ":""), $2-$1}'; }
server_start() { # both exports, fresh
    remote GLIDE_MEM=4294967296 bash $S/server.sh start owners $BINDIR ${1:-$CLIENT} $SERVER $SERVER2 >/dev/null
}
server_stop() { remote "bash $S/server.sh stop" >/dev/null 2>&1; remote "grep -a -E 'owner_|stopping:|ERROR|WARN|panic' /var/tmp/glide.err | tail -40"; }
# Unmount $1 and, for our client, wait until its supervisor has said goodbye.
down() {
    local i
    for i in $(seq 30); do umount "$1" 2>/dev/null && break; mountpoint -q "$1" || break; sleep 1; done
    mountpoint -q "$1" && { echo "EH-LAZY-UMOUNT $1"; umount -l "$1"; }
    [ $SIDE = B ] || flock -w 30 /run/eh-${2:-test}.lock true || echo "EH-SUPERVISOR-STAYS ${2:-test}"
}
# mnt DIR: the test export, v000, on DIR.
mnt() {
    mkdir -p "$1"
    if [ $SIDE = A ]; then mount -t fuse.glidenfs gnfstest "$1"
    else mount -t nfs4 -o vers=4.1,proto=tcp,sec=sys,hard $SERVER:/v000 "$1"; fi
}

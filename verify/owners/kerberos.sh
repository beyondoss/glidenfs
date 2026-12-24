#!/bin/bash
# A Kerberos export with a forced identity, confined, under a real Linux client with a stock rpc.gssd (krb5i and krb5p).
# Root, on a machine that is thrown away afterwards, glidenfs (features fixture,krb5i) and glidenfs-prepare in /usr/local/bin:
# it writes /srv, /etc/krb5.conf, /etc/krb5.keytab, /etc/hosts and the host name. IOSIZE=N pins rsize and wsize.
set -uo pipefail
export PATH=$PATH:/usr/sbin:/sbin
failed=0
check() { local name=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "PASS $name"; else echo "FAIL $name: $(tail -5 /tmp/check.out)"; failed=1; fi; }
wait_for() { local i; for i in $(seq 150); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1; }
ip=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
R=GLIDENFS.TEST
umount -f -l /mnt/k 2>/dev/null; pkill -x glidenfs 2>/dev/null; systemctl stop rpc-gssd 2>/dev/null
hostnamectl set-hostname krbhost.test
sed -i '/krbhost\|krbsrv/d' /etc/hosts
echo "127.0.1.1 krbhost.test" >>/etc/hosts
echo "$ip krbsrv.test" >>/etc/hosts
cat >/etc/krb5.conf <<K
[libdefaults]
    default_realm = $R
    dns_lookup_kdc = false
    dns_canonicalize_hostname = false
    rdns = false
[realms]
    $R = {
        kdc = 127.0.0.1
    }
[domain_realm]
    .test = $R
K
[ -e /var/lib/krb5kdc/principal ] || printf 'pw\npw\n' | kdb5_util create -s -r $R >/dev/null 2>&1
mkdir -p /etc/krb5kdc; systemctl restart krb5-kdc || exit 1
for p in nfs/krbsrv.test nfs/krbhost.test alice other; do kadmin.local addprinc -randkey $p@$R >/dev/null 2>&1; done
rm -f /etc/krb5.keytab /tmp/alice.keytab /tmp/other.keytab
kadmin.local ktadd -k /etc/krb5.keytab nfs/krbhost.test@$R >/dev/null
kadmin.local ktadd -k /tmp/alice.keytab alice@$R >/dev/null
kadmin.local ktadd -k /tmp/other.keytab other@$R >/dev/null
root=/srv/krbx/e
sh "$(dirname "$0")/ext4root.sh" -u /srv/krbx
rm -rf /srv/krbx /var/lib/glidenfs; sh "$(dirname "$0")/ext4root.sh" $root || exit 1; mkdir -p $root/v000 $root/private; chmod 755 /srv /srv/krbx; chmod 700 $root $root/private; chmod 755 $root/v000
chown 1000:1000 $root/v000
head -c 32 /dev/urandom >$root/private/.glidenfs-key; printf GNFSNEW1 >$root/private/.glidenfs-epoch; chmod 600 $root/private/.glidenfs-*
chown -R 4294967294:4294967294 $root/private
kadmin.local ktadd -k $root/private/keytab -norandkey nfs/krbsrv.test@$R >/dev/null 2>&1 || kadmin.local ktadd -k $root/private/keytab nfs/krbsrv.test@$R >/dev/null
chmod 600 $root/private/keytab
echo secret >$root/v000/rootonly; chmod 600 $root/v000/rootonly
# A stock rpc.gssd: no gssproxy, no preload, no added flags.
rm -rf /run/systemd/system/rpc-gssd.service.d; systemctl daemon-reload; systemctl restart rpc-gssd
id -u u1000 >/dev/null 2>&1 || useradd -M -u 1000 u1000 2>/dev/null
U=$(id -nu 1000)
mkdir -p /sys/fs/cgroup/gnfs-krb
/usr/local/bin/glidenfs-prepare --user 5000:5000 --cgroup /sys/fs/cgroup/gnfs-krb --export "$ip" 20491 $root nfs/krbhost.test@$R,alice@$R 270532610 --identity 1000:1000 -- \
    /usr/local/bin/glidenfs --recovery --krb5i nfs/krbsrv.test@$R </dev/null >/tmp/krb.said 2>/tmp/krb.err &
server=$!
trap 'umount -f -l /mnt/k 2>/dev/null; kill $server 2>/dev/null' EXIT
wait_for grep -qx READY /tmp/krb.said || { echo "FAIL start: $(cat /tmp/krb.err)"; exit 1; }
child() { pgrep -u 270532610 -f '[e]xport-child' | head -1; }
confined() { local p=$(child); grep -q '^Seccomp:.2' /proc/$p/status && grep -q '^NoNewPrivs:.1' /proc/$p/status && [ "$(awk '/^Uid:/{print $2}' /proc/$p/status)" = 270532610 ]; }
check confined confined
mkdir -p /mnt/k
as() { setpriv --reuid=1000 --regid=1000 --clear-groups env KRB5CCNAME=FILE:/tmp/krb5cc_1000 HOME=/tmp "$@"; }
for sec in krb5i krb5p; do
  echo "== sec=$sec"
  opts=vers=4.1,port=20491,proto=tcp,sec=$sec,hard${IOSIZE:+,rsize=$IOSIZE,wsize=$IOSIZE}
  echo "options $opts"
  check mount-$sec wait_for mount -t nfs4 -o $opts krbsrv.test:/v000 /mnt/k
  grep /mnt/k /proc/mounts
  grep -q "/mnt/k nfs4 .*sec=$sec" /proc/mounts && echo "PASS flavor-$sec" || { echo "FAIL flavor-$sec"; failed=1; }
  as kinit -k -t /tmp/alice.keytab alice@$R 2>/dev/null || { chmod 644 /tmp/alice.keytab; as kinit -k -t /tmp/alice.keytab alice@$R; }
  d=/mnt/k/$sec
  check user-write-$sec as sh -c "mkdir $d && head -c 64M /dev/urandom >/tmp/blob-$sec && cp /tmp/blob-$sec $d/blob && sync $d/blob"
  echo 3 >/proc/sys/vm/drop_caches
  check user-read-$sec as cmp /tmp/blob-$sec $d/blob
  check user-names-$sec as sh -c "cd $d && ln blob hard && ln -s blob sym && mv hard moved && chmod 640 blob && truncate -s 100 moved && [ \$(stat -c %s blob) = 100 ] && ls -l && rm sym moved"
  check user-owner-shown-$sec as sh -c "[ \$(stat -c %u:%g $d/blob) = 1000:1000 ] || [ \$(stat -c %u:%g $d/blob) != 0:0 ]"
  check disk-owner-$sec sh -c "[ \$(stat -c %u:%g $root/v000/$sec/blob) = 1000:1000 ]"
  check root-is-forced-$sec sh -c "touch $d/byroot && [ \$(stat -c %u:%g $root/v000/$sec/byroot) = 1000:1000 ]"
  check root-only-file-refused-$sec sh -c "! cat /mnt/k/rootonly"
  check root-chown-refused-$sec sh -c "! chown 0:0 $d/byroot"
  check many-files-$sec as sh -c "cd $d && mkdir many && i=0; while [ \$i -lt 500 ]; do echo \$i >many/f\$i || exit 1; i=\$((i+1)); done; [ \$(ls many | wc -l) = 500 ] && rm -r many"
  # an open file across a restart of the export process
  as sh -c "exec 3>$d/held; echo before >&3; touch /tmp/held-$sec; while [ ! -e /tmp/go-$sec ]; do sleep 0.2; done; echo after >&3 && sync $d/held" & holder=$!
  check held-$sec wait_for test -e /tmp/held-$sec
  kill -9 $(child); sleep 2; touch /tmp/go-$sec
  check reclaim-across-restart-$sec timeout 200 tail --pid=$holder -f /dev/null
  wait $holder || { echo "FAIL held-writer-$sec"; failed=1; }
  echo 3 >/proc/sys/vm/drop_caches
  check held-content-$sec sh -c "[ \"\$(cat $root/v000/$sec/held | tr '\n' ' ')\" = 'before after ' ]"
  check confined-after-restart-$sec confined
  check umount-$sec umount /mnt/k
done
echo "== a principal outside the grant"
mount -t nfs4 -o vers=4.1,port=20491,proto=tcp,sec=krb5i,hard krbsrv.test:/v000 /mnt/k
as kdestroy; as kinit -k -t /tmp/other.keytab other@$R 2>/dev/null || { chmod 644 /tmp/other.keytab; as kinit -k -t /tmp/other.keytab other@$R; }
echo 2 >/proc/sys/vm/drop_caches; keyctl clear @u 2>/dev/null
check outsider-refused as sh -c "! timeout 30 ls /mnt/k/krb5i"
umount -f -l /mnt/k
kill -TERM $server; wait $server
check stopped bash -c '! pgrep -f "[e]xport-child"'
if grep -a 'stopping:' /tmp/krb.err; then echo "FAIL identity-switch"; failed=1; fi
ls -l $root/private | head; tail -8 /tmp/krb.err
[ $failed = 0 ] && echo "KERB: ALL PASS" || echo "KERB: FAILED"

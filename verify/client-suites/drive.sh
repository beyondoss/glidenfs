#!/usr/bin/env bash
# From the workstation: ours (side A) over the auto list in groups of 25, the
# results pulled during and after each. Exit 75 when the machine is gone: set up
# another and run this again, it goes on where the held results end.
here=$(cd "$(dirname "$0")" && pwd); R=$here/rig.sh; E=$HOME/.cache/tmp/gnfs-v/eh
list=${LIST:-$E/ref/auto.list}
g=0
while :; do
  # A driver that was stopped leaves its group running on the machine.
  while $R on m "pgrep -f '^bash /opt/eh/[x].sh' >/dev/null"; do sleep 45; $here/pull.sh >/dev/null 2>&1; done
  held=$E/keep/root/results/A/x/tests.tsv
  comm=$(awk 'NR==FNR{done[$1]=1;next} !done[$1]' <(cut -f1 $held 2>/dev/null) $list | head -25)
  [ -n "$comm" ] || break
  g=$((g + 1))
  echo "$(date -u +%T) group $g: $(head -1 <<<"$comm") .. $(tail -1 <<<"$comm")"
  printf '%s\n' "$comm" | $R on m "sudo sh -c 'cat >/root/group.list; mkdir -p /root/results/A/x; nohup bash /opt/eh/x.sh A /root/group.list /root/results/A/x >/var/tmp/group.log 2>&1 </dev/null &'" || exit 75
  lost=0
  while :; do
    sleep 45
    if out=$(timeout 90 $R on m 'cat /var/tmp/group.log'); then lost=0; else lost=$((lost + 1)); [ $lost -lt 4 ] || exit 75; continue; fi
    $here/pull.sh >/dev/null 2>&1
    case $out in *XFSTESTS-DONE*) break ;; *'server start failed'*) echo "$out"; exit 1 ;; esac
  done
  $here/pull.sh >/dev/null 2>&1
  awk -F'\t' 'NR>1{n[$2]++} END{for(k in n) printf "%s=%d ",k,n[k]; print ""}' $held
done
echo DRIVE-DONE

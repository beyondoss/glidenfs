#!/usr/bin/env bash
cd "$(dirname "$0")/.."; mkdir -p out
V="4804bc3a-bug ff4c355a-bug 4804bc3a-fix ff4c355a-fix" S=400 bash sim/old.sh
for s in 1179; do sim/go.sh shrink $s > out/$s-small.txt; head -14 out/$s-small.txt; done
sim/go.sh same 1 300
S=300 N=3000 bash sim/scripted.sh

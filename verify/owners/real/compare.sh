#!/usr/bin/env bash
# compare.sh NFSD_OUT OURS_OUT: per item, PASS or the exact difference. An item
# passes when it passed on both and its manifest is the same.
set -uo pipefail
a=${1:?nfsd results} b=${2:?our results}
failed=0
for item in $(awk '{sub(":$", "", $2); print $2}' "$a/verdicts" "$b/verdicts" | sort -u); do
    va=$(grep -E "^(PASS|FAIL) $item(:|$)" "$a/verdicts" || echo "MISSING $item")
    vb=$(grep -E "^(PASS|FAIL) $item(:|$)" "$b/verdicts" || echo "MISSING $item")
    d=
    if [ -e "$a/$item.manifest" ] || [ -e "$b/$item.manifest" ]; then
        d=$(diff "$a/$item.manifest" "$b/$item.manifest" 2>&1)
    fi
    if [[ $va == PASS* && $vb == PASS* && -z $d ]]; then
        n=$(cat "$b/$item.manifest" 2>/dev/null | wc -l)
        echo "PASS $item${n:+ ($n manifest lines equal)}"
    else
        failed=1
        echo "FAIL $item"
        echo "  nfsd: $va"
        echo "  ours: $vb"
        [ -z "$d" ] || { echo "  differences: $(grep -c '^[<>]' <<<"$d") lines (< nfsd, > ours)"; grep '^[<>]' <<<"$d" | head -20 | sed 's/^/  /'; }
    fi
done
exit $failed

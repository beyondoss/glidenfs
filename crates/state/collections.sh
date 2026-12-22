#!/usr/bin/env bash
# R5 ratchet: state code declares no collection, list or index without a line
# in collections.allow saying what bounds it. Fields, type aliases and tuple
# structs are checked.
# Usage: collections.sh [src-dir]        check
#        collections.sh --self-test      show that the check fails
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)

if [ "${1:-}" = --self-test ]; then
    mkdir -p "${TMPDIR:-$HOME/.cache}" && tmp=$(mktemp -d "${TMPDIR:-$HOME/.cache}/collections.XXXXXX") || exit 1
    trap 'rm -rf "$tmp"' EXIT
    bad=0
    for planted in 'struct S {\n    unlisted: Vec<u8>,\n}' \
        'struct S {\n    unlisted_index: BTreeMap<u64, Vec<u64>>,\n}' \
        'type Unlisted = Vec<u8>;' \
        'pub(crate) struct Unlisted(BTreeSet<u64>);'; do
        rm -rf "$tmp/src" && cp -r "$here/src" "$tmp/src"
        printf "$planted\n" >"$tmp/src/planted.rs"
        out=$(bash "$here/collections.sh" "$tmp/src")
        if ! grep -q '^planted.rs ' <<<"$out"; then
            echo "FAIL collections self-test: not refused: $planted"; bad=1
        fi
    done
    [ $bad = 0 ] && echo "PASS collections self-test: 4 planted collections refused"
    exit $bad
fi

src=${1:-$here/src}
# A parameter in a signature owns nothing, so signatures are skipped.
found=$(cd "$src" && find . -name '*.rs' ! -path './model/*' -print0 | xargs -0 awk '
    FNR == 1 { signature = 0; file = substr(FILENAME, 3) }
    /(^|[ \t])fn [A-Za-z0-9_]+/ { signature = 1 }
    signature { if (/[{;][ \t]*$/) signature = 0; next }
    !/(^|[^A-Za-z0-9_])(Vec|VecDeque|BTreeMap|BTreeSet|HashMap|HashSet|BinaryHeap|LinkedList)</ { next }
    {
        line = $0
        if (line ~ /^[ \t]+(pub(\([a-z]+\))? )?[a-z_]+: [^=]*,$/) {
            sub(/^[ \t]+(pub(\([a-z]+\))? )?/, "", line); sub(/:.*/, "", line)
        } else if (line ~ /^[ \t]*(pub(\([a-z]+\))? )?(type|struct) [A-Za-z0-9_]+(<[^>]*>)?( = |\()/) {
            sub(/^[ \t]*(pub(\([a-z]+\))? )?(type|struct) /, "", line); sub(/[^A-Za-z0-9_].*/, "", line)
        } else next
        print file " " line
    }' | sort -u)
new=$(comm -23 <(echo "$found") <(grep -vE '^(#|$)' "$here/collections.allow" | cut -d'|' -f1 | sed 's/ *$//' | sort -u))
if [ -n "$new" ]; then
    echo "FAIL collections: unbounded until listed in collections.allow:"; echo "$new"; exit 1
fi
echo "PASS collections: $(echo "$found" | grep -c .) listed"

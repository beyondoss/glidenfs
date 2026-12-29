#!/usr/bin/env bash
# One server and its volumes, as a launcher starts them. Root.
#   serve.sh BINARY SOCKET IDS FLAG... -- ['ADDRESS PORT ROOT GRANT [SETTING]...']...
# Becomes the server (its pid, signals and exit status are the server's), says
# READY on stdout once every volume serves, and ends the server if one is
# refused. Killing the server stops every volume: run this again to start one
# and add them all.
set -u
binary=$1 socket=$2 ids=$3
shift 3
flags=()
while [ "$1" != -- ]; do
    flags+=("$1")
    shift
done
shift
ulimit -n 65536 2>/dev/null
server=$$
exec "$binary" --control "$socket" --ids "$ids" "${flags[@]}" > >(
    { IFS= read -r said && [ "$said" = READY ]; } || exit 1
    for volume; do
        # shellcheck disable=SC2086 # the volume's words
        "$binary" add --control "$socket" --ids "$ids" $volume </dev/null >&2 || { kill "$server"; exit 1; }
    done
    echo READY
    cat >/dev/null
)

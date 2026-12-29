#!/bin/sh
# Cargo's runner for this workspace. A filehandle that is no longer in memory
# is opened with open_by_handle_at, which needs CAP_DAC_READ_SEARCH: the
# server and its test binaries get it as permitted only, so nothing else they
# do has it (identity::FixtureSearch raises it around that one call). Without
# sudo the binary runs as it is, and what opens by handle fails with EPERM.
# A test binary, and the server built beside it that integration tests start.
case $1 in
*/deps/*)
    server=${1%/deps/*}/glidenfs
    for binary in "$1" "$server"; do
        [ ! -x "$binary" ] || sudo -n setcap cap_dac_read_search=p "$binary" 2>/dev/null ||
            echo "test-runner: no CAP_DAC_READ_SEARCH for ${binary##*/}" >&2
    done
    ;;
esac
exec "$@"

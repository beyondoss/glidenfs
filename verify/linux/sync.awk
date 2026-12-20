# BusyBox awk, at a held barrier or after tracing stops. Inputs are per-CPU stats then trace.
# Only ext4 sync entry and exit are enabled. A task may migrate mid-call.
/^(overrun|commit overrun|dropped events):/ {
    if ($NF != "0") bad = 1
    counters++
    next
}
/entries-in-buffer\/entries-written:/ {
    print
    split($3, size, "/")
    intact = (size[1] == size[2] && size[1] > 0)
    next
}
/ext4_sync_file_(enter|exit):/ {
    events++
    if (cache_flush) print "CACHE_SYNC", $0
    if (!index($0, key)) next
    pid = $1
    sub(/^.*-/, "", pid)
    if (pid !~ /^[0-9]+$/ || $4 !~ /^[0-9]+\.[0-9][0-9][0-9][0-9][0-9][0-9]:$/) {
        bad = 1
        next
    }
    split($4, stamp, /[.:]/)
    us = stamp[1] * 1000000 + stamp[2]
    if ($5 == "ext4_sync_file_enter:") {
        if (!starts++) {
            if (held) print "HELD_ENTRY", $1, $4, key
            else print
        }
        if (pid in begin) bad = 1
        begin[pid] = us
        next
    }
    if (cache_flush && (starts != ends+1 ||
        (ends == 0 ? $0 !~ / ret -5$/ : $0 !~ / ret 0$/))) bad = 1
    if (!ends++) print
    if ($5 == "ext4_sync_file_exit:" && $0 ~ / ret -5$/) io_error = 1
    if ($5 != "ext4_sync_file_exit:" || $0 !~ / ret 0$/) failed++
    if (!(pid in begin) || us < begin[pid]) {
        bad = 1
        next
    }
    elapsed = us - begin[pid]
    delete begin[pid]
    total += elapsed
    # At most 976 calls in the signed profiles. Sort after the cut.
    for (i = ends; i > 1 && duration[i-1] > elapsed; i--)
        duration[i] = duration[i-1]
    duration[i] = elapsed
}
function quantile(p) {
    return duration[int((ends * p + 99) / 100)]
}
END {
    intact = intact && events == size[1] && counters == 3 * (ARGC - 2) && !bad
    if (held) {
        if (!intact || starts != 1 || ends || failed) exit 1
        exit 0
    }
    print "EXT4_SYNC", key, "enter", starts+0, "exit", ends+0, "failed", failed+0, "intact", intact+0
    if (cache_flush) {
        # The first FLUSH fails. The next FLUSH follows the journal abort.
        if (!intact || starts != 2 || ends != 2 || failed != 1 || !io_error) exit 1
        exit 0
    }
    if (expect_eio) {
        if (!intact || starts != 1 || ends != 1 || failed != 1 || !io_error) exit 1
        exit 0
    }
    if (!intact || !starts || starts != ends || failed) exit 1
    printf "EXT4_TIME total_us %.0f max_us %d p50_us %d p95_us %d p99_us %d\n", \
        total, duration[ends], quantile(50), quantile(95), quantile(99)
}

# Successful syscalls only (strace -z). For every delayed RENAME another
# thread must evict, reopen, traverse and evict the leaf under its new path.
# Only count events within 100 ms of syscall entry, inside the 150 ms
# delay at exit. The writer must then sync the destination directory.
$3 ~ /^renameat\(/ {
    print
    if (writer || $0 !~ / = 0 \(DELAYED\)$/) bad = 1
    writer = $1
    start = $2 + 0
    dest = "/export/v000/d000/" (round % 2 ? "left" : "right")
    if (!index($0, "<" dest ">, \"kid\")")) bad = 1
    leaf = "<" dest "/kid/leaf>"
    step = 0
    next
}
writer && $1 == writer && $3 ~ /^fsync\(/ {
    print
    if (step != 4 || !index($0, "<" dest ">") || $2 - start < 0.15) bad = 1
    writer = 0
    round++
    next
}
writer && index($0, leaf) {
    print
    if ($1 == writer || $2 < start || $2 - start >= 0.1) bad = 1
    if (step == 0) worker = $1
    if (worker != $1) bad = 1
    if (step == 1) {
        if ($3 !~ /^openat2\(/ || !index($0, "\"leaf\"") || !index($0, "O_PATH")) bad = 1
        fd = $NF
    } else if (step == 2) {
        if ($3 != "openat2(" fd "," || $4 != "\"..\"," || !index($NF, "<" dest "/kid>")) bad = 1
    } else if ($3 !~ /^close\(/ || (step == 3 && $3 != "close(" fd ")")) bad = 1
    step++
}
END { if (bad || writer || round != 16) exit 1 }

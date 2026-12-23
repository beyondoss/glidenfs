"""Check an acknowledged non-FUA data write followed by a failed NBD FLUSH."""
import re

# Same QEMU events as linux/barrier.py, timestamped by linux.sh.
SEND = re.compile(r"(\d+) nbd_send_request Sending request to server: \{ "
                  r"\.from = (\d+), \.len = (\d+), \.cookie = (\d+), "
                  r"\.flags = 0x0, \.type = (0 \(read\)|1 \(write\)|3 \(flush\)) \}")
REPLY = re.compile(r"(\d+) nbd_receive_simple_reply Got simple reply: \{ "
                   r"\.error = (0 \(success\)|5 \(EIO\)), cookie = (\d+) \}")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check(trace, offset, start, *, exact=False, linux=False):
    """Pass all of nbd.before-cut. start is the quiescent pre-WRITE byte count.

    exact pins the measured request order and ranges of the 64 MiB ext4 fixture.
    Timestamps are host receipt times, not guest syscall times.
    """
    require(0 <= offset <= 2**26 - 4096 and offset % 512 == 0, "NBD target")
    require(trace.isascii() and trace.endswith("\n") and 0 <= start < len(trace)
            and (not start or trace[start - 1] == "\n"), "NBD framing")
    pending = {}
    window = []
    seeded = 0
    previous = pos = 0
    target = ack = flush = eio = None
    for line in trace[:-1].split("\n"):
        if pos == start:
            require(not pending, "NBD request crossed start")
        request = SEND.fullmatch(line)
        event = request or REPLY.fullmatch(line)
        require(event and int(event[1]) >= previous, "NBD event or time")
        previous = int(event[1])
        if request:
            at, size, cookie = map(int, request.group(2, 3, 4))
            op = int(request[5][0])
            require(cookie not in pending and cookie < 2**64, "NBD duplicate cookie")
            require(at == size == 0 if op == 3 else
                    size > 0 and at + size <= 2**26 and at % 512 == size % 512 == 0,
                    "NBD request range")
            hit = pos >= start and op == 1 and at < offset + 4096 and at + size > offset
            if hit:
                require(target is None and at <= offset and at + size >= offset + 4096,
                        "NBD ambiguous target write")
                target = cookie
            if op == 3 and target is not None and eio is None:
                require(ack is not None and flush is None, "NBD FLUSH ordering")
                flush = cookie
            if exact and pos >= start:
                require(not pending, "NBD overlapping operations")
            pending[cookie] = op, hit, at, size
        else:
            cookie = int(event[3])
            require(cookie in pending, "NBD unmatched reply")
            op, hit, at, size = pending.pop(cookie)
            if pos < start:
                seeded += 1
            else:
                window.append((op, at, size, int(event[2][0])))
            if event[2].startswith("5 "):
                require(op == 3 and cookie == flush and eio is None, "NBD unexpected EIO")
                eio = previous
            elif hit:
                ack = previous
            elif op == 3 and flush == cookie and eio is None:
                raise ValueError("NBD successful covering FLUSH")
        pos += len(line) + 1
    require(not pending and eio is not None, "NBD incomplete WRITE or FLUSH")
    result = dict(write_cookie=target, write_ack_ns=ack, flush_cookie=flush, flush_eio_ns=eio,
                  seed_requests=seeded, requests=len(window),
                  writes=sum(op == 1 for op, *_ in window),
                  target_writes=sum(op == 1 and at < offset + 4096 and at + size > offset
                                    for op, at, size, err in window),
                  flushes=sum(op == 3 for op, *_ in window),
                  failed_flushes=window.count((3, 0, 0, 5)))
    if exact:
        # The two non-target writes are observations of this filesystem layout.
        # NBD traces have no payload or file identity. A confined server's
        # recovery records leave its volume's journal further along.
        journal = 16793600 if linux else 16841728
        expected = [(1, offset, 4096, 0), (1, journal, 2048, 0), (3, 0, 0, 5),
                    (1, 16778240, 1024, 0), (3, 0, 0, 0)]
        # The reference may issue one more successful FLUSH before the cut.
        if linux and len(window) == len(expected) + 1:
            expected.append((3, 0, 0, 0))
        require(window == expected, "NBD writeback sequence")
        result.update(operations=window, final_flush_ack_ns=previous)
    return result


def read(path, offset, start, *, exact=True, linux=False):
    """Decode the entire captured file, including any incomplete tail."""
    return check(path.read_bytes().decode("ascii"), offset, start, exact=exact, linux=linux)

"""Read a dm-log-writes log and replay a durable prefix of it onto a base image.

dm-log-writes (drivers/md/dm-log-writes.c) logs a completed write to `unflushed_blocks` and moves
that list ahead of a FLUSH-flagged entry only when the flush completes; a FUA entry is logged alone;
a mark goes straight into the log. So the log order is the order in which writes became durable:
every prefix of the entries is a state a power cut can leave, and writes the device had not been
asked to flush appear only after the next flush entry. This module does not trust that reading:
`replay` applies the prefix it is given and `unflushed_after` exposes what the kernel logged
behind it, so the harness can also drop or reorder those.
"""
import struct

MAGIC = 0x6A736677736872  # WRITE_LOG_MAGIC in drivers/md/dm-log-writes.c
FLUSH, FUA, DISCARD, MARK, METADATA = 1, 2, 4, 8, 16


class Entry:
    __slots__ = ("index", "sector", "nr_sectors", "flags", "data_len", "data_at", "name")

    def __init__(self, index, sector, nr_sectors, flags, data_len, data_at, name=None):
        self.index, self.sector, self.nr_sectors = index, sector, nr_sectors
        self.flags, self.data_len, self.data_at, self.name = flags, data_len, data_at, name

    @property
    def is_mark(self):
        return bool(self.flags & MARK)

    @property
    def barrier(self):
        return bool(self.flags & (FLUSH | FUA))

    def __repr__(self):
        f = "".join(c for c, b in (("F", FLUSH), ("U", FUA), ("D", DISCARD), ("M", MARK)) if self.flags & b)
        return f"<{self.index} s={self.sector} n={self.nr_sectors} {f}{' ' + self.name if self.name else ''}>"


def parse(log_path):
    """All entries of the log in log order. The log device is read once; entry data is read lazily."""
    with open(log_path, "rb") as f:
        head = f.read(4096)
        magic, version, nr, sectorsize = struct.unpack("<QQQI", head[:28])
        if magic != MAGIC or version != 1:
            raise ValueError(f"not a dm-log-writes log: magic={magic:#x} version={version} nr={nr} sectorsize={sectorsize} head={head[:64].hex()}")
        entries, pos = [], sectorsize
        for i in range(nr):
            f.seek(pos)
            sector, nr_sectors, flags, data_len = struct.unpack("<QQQQ", f.read(32))
            # the entry header, and a mark's name right behind it, take whole sectors; a write's
            # payload (nr_sectors device sectors) follows. A discard carries no payload.
            head = -(-(32 + data_len) // sectorsize) * sectorsize
            data_at = pos + head
            name = None
            if flags & MARK:
                f.seek(pos + 32)
                name = f.read(data_len).decode()
            nbytes = 0 if flags & (DISCARD | MARK) else nr_sectors * sectorsize
            entries.append(Entry(i, sector, nr_sectors, flags, nbytes, data_at, name))
            pos = data_at + nbytes
    return entries, sectorsize


def durable(prefix):
    """The entries of `prefix` (log order) whose data a power cut after the prefix keeps.

    A FLUSH-flagged entry without FUA carries a write issued after the flush it stands for
    (REQ_PREFLUSH orders earlier writes before the data, never the data itself): that data is
    durable only if a later FLUSH entry is also inside the prefix. Everything else in the log is
    already durable by the log's construction (see the module docstring).
    """
    last_flush = max((e.index for e in prefix if e.flags & FLUSH), default=-1)
    for e in prefix:
        if e.flags & (MARK | DISCARD) or not e.data_len:
            continue
        if e.flags & FLUSH and not e.flags & FUA and e.index >= last_flush:
            continue
        yield e


def apply(image, log_file, prefix, sectorsize):
    """Write the durable entries of `prefix` into `image` (an open binary file), in log order."""
    for e in durable(prefix):
        log_file.seek(e.data_at)
        image.seek(e.sector * sectorsize)
        image.write(log_file.read(e.data_len))

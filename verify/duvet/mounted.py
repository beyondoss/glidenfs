"""Recheck the two mounted Linux clients' syscall observations. No RPCs are recorded."""
from hashlib import sha256
from pathlib import Path
import re

from commit_wire import require


STEPS = (
    ("A", "create"), ("B", "read-exclusive"), ("A", "hold-lock"), ("B", "conflict"),
    ("A", "unlock"), ("B", "acquire-write"), ("A", "reopen"), ("B", "links-rename"),
    ("A", "check-rename"), ("B", "create-timed"), ("A", "share-timed"), ("B", "set-times"),
    ("A", "check-times"), ("A", "unlink"), ("B", "cleanup"),
)
TIMES = "TIMES atime=(1234567890, 123456789) mtime=(1345678901, 987654321)"
REVALIDATE = {"acregmin=0", "acregmax=0", "acdirmin=0", "acdirmax=0", "lookupcache=none"}


def guest_steps(lines, side, profile):
    expected = ["MOUNT READY"]
    first = None
    for who, op in STEPS:
        if who != side:
            continue
        if op == "check-rename":
            first, delay = lines[len(expected):len(expected) + 2]
            require((first == "FIRST LOOKUP absent" or profile == "normal" and first == "FIRST LOOKUP cached")
                    and re.fullmatch(r"ENOENT after [0-9]+ ms", delay), "mounted rename")
            expected.extend([first, delay])
        if op in ("set-times", "check-times"):
            expected.append(TIMES)
        expected.append("MOUNT OK " + op)
    require(lines == expected, "mounted guest steps")
    return first


def mount_options(lines, client, profile):
    mount, = [line for line in lines if " /mnt " in line]
    row = re.fullmatch(rf"{client} 10\.0\.2\.100:/v000 /mnt nfs4 (\S+) 0 0", mount)
    require(row and lines.count("PROBE_OK") == 1 and lines.index("PROBE_OK") > lines.index(mount),
            "mounted guest identity or unmount")
    options = row[1].split(",")
    keys = {o.partition("=")[0] for o in options}
    require(len(keys) == len(options) and not keys.intersection({"ro", "soft", "softerr", "noac"})
            and {"rw", "vers=4.1", "hard", "proto=tcp", "sec=sys", "local_lock=none"} <= set(options),
            "mounted NFS options")
    cache = {o for o in options if o.startswith(("acreg", "acdir", "lookupcache", "actimeo"))}
    require(cache == (REVALIDATE if profile == "revalidate" else set()), "mounted cache profile")


def check(directory: Path, server: str, probe: str, kernel: dict) -> set[str]:
    files, kernels, images = set(), set(), set()

    def read(name):
        files.add("mounted/" + name)
        return (directory / "mounted" / name).read_text().splitlines()

    def digest(name):
        return sha256((Path(__file__).resolve().parents[1] / name).read_bytes()).hexdigest()

    require(read("verdict") == ["MATCH: candidate passed the scripted NFSv4.1 Mount profile only"],
            "mounted verdict")
    seed = f"OBSERVED data={sha256(bytes(1 << 20)).hexdigest()} item={sha256(b'x' * 31).hexdigest()}"
    script, init, client_init = map(digest, ("linux.sh", "linux/init", "linux/client-init"))
    steps = [f"{action} {who} {op}" for who, op in STEPS for action in ("BEGIN", "PASS")]
    for profile in ("revalidate", "normal"):
        first = set()
        for peer in ("linux", "candidate"):
            base = f"{peer}-{profile}"
            identity = ([f"fixture_sha256={script}", f"init_sha256={init}"] if peer == "linux"
                        else [f"candidate_sha256={server}"])
            require(read(base + "/manifest") == [*identity, seed, f"probe_sha256={probe}", *steps, seed],
                    "mounted manifest")
            endpoints = set()
            for side in ("A", "B"):
                client = f"client-{side.lower()}"
                path = f"{base}/{client}"
                lookup = guest_steps(read(path + "/stdout"), side, profile)
                if lookup:
                    first.add(lookup)
                lines = read(path + "/stderr")
                mount_options(lines, client, profile)
                host = re.fullmatch(r"Linux (\S+), TCP 127\.0\.0\.1:([0-9]+)", lines[0])
                require(host and 1024 <= int(host[2]) <= 65535
                        and re.fullmatch(r"[0-9a-f]{64}  /boot/vmlinuz-" + re.escape(host[1]), lines[1]),
                        "mounted kernel")
                kernels.add(lines[1])
                endpoints.add(tuple(lines[:2]))
                image = re.fullmatch(client_init + r"  (.+/root)/init", lines[2])
                require(image and [s for s in lines if s.endswith("/root/bin/probe")]
                        == [f"{probe}  {image[1]}/bin/probe"], "mounted probe")
                images.add(image[1])
            if peer == "linux":
                reference = read(base + "/stderr")
                endpoints.add(tuple(reference[:2]))
                require(re.fullmatch(init + r"  .+/root/init", reference[2]), "mounted Linux init")
            require(len(endpoints) == 1, "mounted endpoint")
        require(len(first) == 1, "mounted rename mismatch")
    expected = f"{kernel['image']}  /boot/vmlinuz-{kernel['release']}"
    require(kernels == {expected} and len(images) == 8, "mounted kernel or reused guest image")
    return files

#!/usr/bin/env python3
"""THROWAWAY: where the ~150 ms of a warm mount goes. usage (root, throwaway machine only): mount.py mount <dir>

Each sample attaches the volume anew, then mounts: with mount(8), with the mount(2) call alone, and each of those after
`udevadm settle`. Run for the 1 TiB layout with and without ext4's orphan file, and for 16 GiB.
"""
import ctypes, os, statistics, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chain  # noqa: E402
from chain import KEY, KEYSECRET, OUT, S3LOG, WORK, gfs, must, now, rec, sh  # noqa: E402

libc = ctypes.CDLL(None, use_errno=True)
LAYOUTS = {"1t": (1024, ["-i", "65536"]), "1t-no-orphan-file": (1024, ["-i", "65536", "-O", "^orphan_file"]),
           "16g": (16, ["-i", "16384"])}

def direct(device, where):
    if libc.mount(device.encode(), where.encode(), b"ext4", 0, None):
        raise OSError(ctypes.get_errno(), "mount")

def run():
    for d in (f"{WORK}/s3/glide", OUT):
        os.makedirs(d, exist_ok=True)
    sh("modprobe", "ublk_drv", "ublks_max=1024")
    gw = subprocess.Popen(["versitygw", "--port", "127.0.0.1:7070", "--access", KEY, "--secret", KEYSECRET, "--access-log", S3LOG,
                           "posix", f"{WORK}/s3"], stdout=open(f"{OUT}/versitygw.log", "w"), stderr=subprocess.STDOUT)
    try:
        time.sleep(2)
        gfs.start()
        for name, (size, words) in LAYOUTS.items():
            export, where = f"m-{name}", f"{WORK}/m-{name}"
            os.makedirs(where)
            body = dict(size_gb=size, transport="ublk", ublk_queues=1)
            must("PUT", f"/api/exports/{export}?intent=create&holder=1:1&class=instance", body)
            i = chain.info(export)
            q = f"pool={i['pool']}&inc={i['inc']}&holder=1:1&class=instance"
            sh("mkfs.ext4", "-F", "-q", "-E", "lazy_itable_init=0,lazy_journal_init=0,nodiscard", "-m", "0.01", *words, i["device"])
            must("POST", f"/api/exports/{export}/drain?{q}")
            orphan = [x for x in sh("dumpe2fs", "-h", i["device"]).splitlines() if "rphan" in x or "features" in x]
            def attach():
                must("DELETE", f"/api/exports/{export}?{q}")
                must("PUT", f"/api/exports/{export}?intent=attach&{q}", body)
                return chain.info(export)["device"]
            results = {}
            for how in ("mount8", "syscall", "settled-mount8", "settled-syscall"):
                took, settle = [], []
                for _ in range(15):
                    device = attach()
                    if how.startswith("settled"):
                        t = now()
                        sh("udevadm", "settle")
                        settle.append((now() - t) * 1000)
                    t = now()
                    if how.endswith("mount8"):
                        sh("mount", device, where)
                    else:
                        direct(device, where)
                    took.append(round((now() - t) * 1000, 2))
                    sh("umount", where)
                results[how] = dict(p50=statistics.median(took), ms=took, settle_p50=round(statistics.median(settle), 1) if settle else None)
            rec("mount", name=name, superblock=orphan, results=results)
            device = attach()
            sh("strace", "-f", "-tt", "-T", "-o", f"{OUT}/strace-{name}.txt", "mount", device, where)
            sh("umount", where)
            must("DELETE", f"/api/exports/{export}?{q}")
        rec("done")
    finally:
        if gfs.proc and gfs.proc.poll() is None:
            gfs.proc.kill()
        gw.kill()

run()

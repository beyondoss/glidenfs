#!/usr/bin/env python3
"""Time statfs, a call that always goes to the server, again and again while a
command runs: during.py MOUNT CMD...  prints "calls p50 p99 max" (ms)."""
import os
import subprocess
import sys
import time

mount, command = sys.argv[1], sys.argv[2:]
running = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
took = []
while running.poll() is None:
    start = time.monotonic()
    os.statvfs(mount)
    took.append((time.monotonic() - start) * 1000)
    time.sleep(0.01)
if running.returncode or not took:
    sys.exit(f"command ended {running.returncode} after {len(took)} calls")
took.sort()
print(len(took), f"{took[len(took) // 2]:.2f} {took[len(took) * 99 // 100]:.2f} {took[-1]:.2f}")

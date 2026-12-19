"""Offline controls for the two-client application observations."""
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

import mounted


class Mounted(unittest.TestCase):
    def setUp(self):
        self.build = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.kernel = {"release": "6.12", "image": "c" * 64}
        self.server, self.probe = "a" * 64, "b" * 64
        self.paths = set()

        def save(name, text):
            path = self.build / "mounted" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            self.paths.add(str(path.relative_to(self.build)))

        def digest(name):
            return sha256((Path(__file__).resolve().parents[1] / name).read_bytes()).hexdigest()

        save("verdict", "MATCH: candidate passed the scripted NFSv4.1 Mount profile only")
        linux = f"fixture_sha256={digest('linux.sh')}\ninit_sha256={digest('linux/init')}\n"
        seed = f"OBSERVED data={sha256(bytes(1048576)).hexdigest()} item={sha256(b'x'*31).hexdigest()}\n"
        times = "TIMES atime=(1234567890, 123456789) mtime=(1345678901, 987654321)\n"
        for profile in ("normal", "revalidate"):
            first = "cached" if profile == "normal" else "absent"
            extra = "" if profile == "normal" else ",lookupcache=none,acregmin=0,acregmax=0,acdirmin=0,acdirmax=0"
            for peer in ("linux", "candidate"):
                name = f"{peer}-{profile}"
                header = f"Linux 6.12, TCP 127.0.0.1:41234\n{'c'*64}  /boot/vmlinuz-6.12\n"
                if peer == "linux":
                    save(f"{name}/stderr", header + f"{digest('linux/init')}  /{name}/root/init\n")
                log = linux if peer == "linux" else f"candidate_sha256={self.server}\n"
                log += seed + f"probe_sha256={self.probe}\n"
                output = {"A": "MOUNT READY\n", "B": "MOUNT READY\n"}
                for side, op in mounted.STEPS:
                    log += f"BEGIN {side} {op}\nPASS {side} {op}\n"
                    if op == "check-rename":
                        output[side] += f"FIRST LOOKUP {first}\nENOENT after 23 ms\n"
                    if op in ("check-times", "set-times"):
                        output[side] += times
                    output[side] += f"MOUNT OK {op}\n"
                save(f"{name}/manifest", log + seed)
                for side, text in output.items():
                    client = f"client-{side.lower()}"
                    root = f"/tmp/{name}-{client}/root"
                    save(f"{name}/{client}/stdout", text)
                    save(f"{name}/{client}/stderr", header +
                         f"{digest('linux/client-init')}  {root}/init\n{self.probe}  {root}/bin/probe\n"
                         f"{client} 10.0.2.100:/v000 /mnt nfs4 rw,vers=4.1,hard,proto=tcp,sec=sys,local_lock=none{extra} 0 0\n"
                         "PROBE_OK\n")

    def test_records(self):
        self.assertEqual(mounted.check(self.build, self.server, self.probe, self.kernel), self.paths)
        for kernel in [dict(self.kernel, image="a"*64), dict(self.kernel, release="6.13")]:
            with self.assertRaisesRegex(ValueError, "mounted kernel"):
                mounted.check(self.build, self.server, self.probe, kernel)
        for server, probe in ((self.probe, self.probe), (self.server, self.server)):
            with self.assertRaises(ValueError):
                mounted.check(self.build, server, probe, self.kernel)

    def test_corruption(self):
        a = "linux-revalidate/client-a/"
        b = "candidate-normal/client-b/"
        for name, old, new in (
                ("verdict", "MATCH", "FAIL"),
                ("candidate-revalidate/manifest", "PASS B acquire-write", "PASS A reopen"),
                ("linux-normal/manifest", "BEGIN A reopen", "PASS A reopen"),
                ("linux-revalidate/stderr", "41234", "41235"),
                (a + "stdout", "MOUNT OK reopen\n", ""),
                (a + "stdout", "FIRST LOOKUP absent", "FIRST LOOKUP cached"),
                (a + "stderr", "acdirmax=0", "acdirmax=1"),
                (a + "stderr", self.probe, self.server),
                (b + "stdout", "MOUNT OK conflict\nMOUNT OK acquire-write",
                               "MOUNT OK acquire-write\nMOUNT OK conflict"),
                (b + "stderr", "client-b 10", "client-a 10"),
                (b + "stderr", "vers=4.1", "vers=4.2"),
                (b + "stderr", "hard", "hard,soft"),
                (b + "stderr", "sec=sys", "sec=sys,lookupcache=none"),
                (b + "stderr", "PROBE_OK", "PROBE_FAILED")):
            path = self.build / "mounted" / name
            text = path.read_text()
            self.assertIn(old, text)
            path.write_text(text.replace(old, new))
            with self.subTest(name=name, old=old), self.assertRaises(ValueError):
                mounted.check(self.build, self.server, self.probe, self.kernel)
            path.write_text(text)

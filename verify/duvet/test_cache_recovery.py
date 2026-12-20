"""Storage evidence must distinguish the expected prior IO error from other failures."""
from pathlib import Path
import tempfile
from hashlib import sha256
import unittest
from unittest.mock import patch

import cache_recovery
import commit_cache_writeback
import evidence
from reclaim_disk import ITEM, SIZE


class Recovery(unittest.TestCase):
    def test_specific_journal_error_only(self):
        rows = ["[  1.200000] EXT4-fs warning (device vda): ext4_clear_journal_err:62: "
                "Filesystem error recorded from previous mount: IO failure",
                "EXT4-fs warning (device vda): ext4_clear_journal_err:63: Marked fs in need of filesystem check.",
                "EXT4-fs (vda): warning: mounting fs with errors, running e2fsck is recommended",
                "EXT4-fs (vda): recovery complete", "GLIDENFS_UNMOUNTED"]
        cache_recovery.journal("\n".join(rows))
        bad = [rows[:i] + rows[i+1:] for i in range(len(rows))]
        for extra in ("JBD2: journal aborted", "I/O error", "Kernel panic", "EXT4-fs error (device vda)"):
            bad.append(rows + [extra])
        for trial in bad + [rows[::-1], rows * 2]:
            with self.subTest(trial=trial), self.assertRaises(ValueError):
                cache_recovery.journal("\n".join(trial))

    def test_fsck(self):
        rows = ["e2fsck 1.47.2 (1-Jan-2025)", *(f"Pass {n}: Checking phase" for n in range(1, 6)),
                "replay.img: 14/16384 files (0.0% non-contiguous), 10559/65536 blocks"]
        cache_recovery.fsck("\n".join(rows))
        for trial in (rows[:-1], rows + ["error"], rows[:2] + rows[3:], rows[1:], rows[::-1]):
            with self.assertRaises(ValueError):
                cache_recovery.fsck("\n".join(trial))

    def test_matched_wire_results(self):
        with patch("commit_cache_writeback.Writer") as mock:
            writer = mock.return_value
            writer.flags = []
            writer.write_and_read.return_value = b"original"
            for candidate, fresh in [(True, None), (False, b"changed!")]:
                writer.commit.side_effect = [None, fresh]
                commit_cache_writeback.wire([None] * 12, candidate, 14)
                writer.write_and_read.assert_called_with((14).to_bytes(8, "big") + b"M" * 4088)
                for wrong in ([b"changed!", fresh], [None, b"original"]):
                    writer.commit.side_effect = wrong
                    with self.assertRaisesRegex(ValueError, "cache COMMIT result"):
                        commit_cache_writeback.wire([None] * 12, candidate, 14)

    def test_missing_attachment_or_different_build(self):
        name = evidence.CACHE_WRITEBACK
        test = "fixture::writeback::" + name
        suite = evidence.WRITEBACK_SUITE
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            trial = root / "target/verification/0123456789abcdef"
            trial.mkdir(parents=True)
            data = {"tests": {suite + " " + test: "IGNORED"}}
            self.assertEqual(evidence.cache_summary(root, root, data, None), "")
            (root / (name + ".stderr")).write_text(f"Private artifacts: {trial}\n")
            with self.assertRaisesRegex(ValueError, "unattached"):
                evidence.cache_summary(root, root, data, None)
            (root / name).write_text(f"\nrunning 1 test\ntest {test} ... Starting vm\nStarting vm\nok\n\n"
                                     "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
                                     "137 filtered out; finished in 0.01s\n\n")
            import json
            spec = {"binary-path": "/test", "testcases": {test: {"ignored": True}}}
            (root / "list.json").write_text(json.dumps({"rust-suites": {suite: spec}}))
            data.update(range_trial="trial", files={"server": "a", name: "x", name+".stderr": "y",
                                                   "cache_writeback.json": "z"},
                        commands=[dict(log=name, exit=0, argv=["/test", test, *evidence.WRITEBACK_ARGS])],
                        linux={"image": "kernel"})
            with self.assertRaisesRegex(ValueError, "harness"):
                evidence.cache_summary(root, root, data, "b")
            data["tests"][suite + " " + test] = "PASS"
            for server, glide in [("a", "wrong"), ("wrong", "b")]:
                with patch("evidence.recheck", return_value=dict(server=server, glidefs=glide)), \
                        self.assertRaisesRegex(ValueError, "build"):
                    evidence.cache_summary(root, root, data, "b")


class Capture(unittest.TestCase):
    """Bad or absent capture files fail with a named check, never a crash."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.build, self.dir, self.target = root / "build", root / "dir", root / "target"
        for path in (self.build, self.dir, self.target):
            path.mkdir()
        (self.build / "server").write_bytes(b"server")
        self.store = self.target / "persistent.abcd1234"
        (self.store / "first").mkdir(parents=True)
        observed = f"OBSERVED data={sha256(bytes(SIZE)).hexdigest()} item={sha256(ITEM).hexdigest()}"
        rows = []
        for peer in ("candidate", "linux"):
            rows += [f"store={self.store} owner=1", observed, "offset=0 start=0", "outcomes=[]",
                     "recovered=true changed_bytes=0 retained=false", f"{peer} Ok(())"]
        header = f"candidate={sha256(b'server').hexdigest()} storage={'0' * 64}"
        self.manifest = self.dir / "manifest"
        self.manifest.write_text("\n".join([header, *rows]) + "\n")
        (self.dir / "candidate/vm").mkdir(parents=True)

    def run_check(self):
        return commit_cache_writeback.check(self.build, self.dir, self.target, "k")

    def test_missing_manifest_and_server(self):
        self.manifest.unlink()
        with self.assertRaisesRegex(ValueError, "^cache evidence missing: manifest$"):
            self.run_check()
        self.manifest.write_text("x\n")
        (self.build / "server").unlink()
        with self.assertRaisesRegex(ValueError, "^cache evidence missing: server$"):
            self.run_check()

    def test_missing_and_truncated_wire(self):
        with self.assertRaisesRegex(ValueError, "^cache evidence missing: candidate/client.wire$"):
            self.run_check()
        wire = self.dir / "candidate/client.wire"
        for raw in (b"\0\0", b"\0\0\0\x10abc"):
            wire.write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaisesRegex(
                    ValueError, "^cache capture truncated: candidate/client.wire$"):
                self.run_check()

    def test_missing_guest_and_nbd_files(self):
        (self.dir / "candidate/client.wire").write_bytes(b"")
        vm, store = self.dir / "candidate/vm", self.store / "first"
        stages = [(vm / "stdout", "candidate/vm/stdout"), (vm / "stderr", "candidate/vm/stderr"),
                  (store / "serial.log", "first/serial.log"), (store / "glide.log", "first/glide.log"),
                  (self.dir / "candidate/nbd.before-cut", "candidate/nbd.before-cut")]
        patches = (patch("commit_cache_writeback.wire", return_value=dict(outcomes=[], writeverf="")),
                   patch("commit_cache_writeback.controls", return_value=[]),
                   patch("commit_cache_writeback.cache_nfs.check", return_value=dict(offset=0)),
                   patch("commit_cache_writeback.cache_guest.check"))
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        for path, name in stages:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, f"^cache evidence missing: {name}$"):
                self.run_check()
            path.write_text("")

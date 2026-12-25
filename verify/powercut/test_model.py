"""Unit tests of the durability model (model.py), run as `python3 -I -m unittest verify/powercut/test_model.py`.

Why a unit test here: the model is the oracle of the whole harness, so the cases where it must stay
exact (acknowledged-durable data) and the cases where it may be loose (an UNSTABLE write that was
never COMMITted) are pinned directly, without a cut."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model  # noqa: E402
from model import DATA_SYNC, FILE_SYNC, PAGE, UNSTABLE, ZERO, pat  # noqa: E402


def world(*ops):
    """Apply (op, committed) pairs strictly, as an acknowledged run would."""
    w = model.World()
    for o, committed in ops:
        w.apply(o, dict(committed=committed) if o["kind"] == "write" else {})
    return w


def f(size, data):
    return {"f": ("f", size, data)}


def wr(i, off, ln):
    return dict(id=i, kind="write", path="f", off=off, len=ln)


CREATE = dict(id=0, kind="create", path="f")


class DurableDataStaysExact(unittest.TestCase):
    """RFC 8881 18.32.3 FILE_SYNC4/DATA_SYNC4 and 18.3.3 COMMIT: the oracle may not loosen for them."""

    def test_stable_write_is_one_image(self):
        for stable in (DATA_SYNC, FILE_SYNC):
            w = world((CREATE, 0), (wr(1, 0, PAGE), stable))
            self.assertEqual(w.ns["f"].cands[0], {pat(1, PAGE)})
            self.assertEqual(w.ns["f"].size, {PAGE})
            self.assertTrue(model.match(f(PAGE, bytes(PAGE)), w), "zeros are not the acknowledged page")

    def test_commit_makes_unstable_data_one_image(self):
        w = world((CREATE, 0), (wr(1, 0, 2 * PAGE), UNSTABLE))
        self.assertIn(ZERO, w.ns["f"].cands[0])  # before COMMIT the page may be absent
        w.apply(dict(id=2, kind="commit", path="f", off=0, count=0))
        self.assertEqual(w.ns["f"].cands[0], {pat(1, 2 * PAGE)[:PAGE]})
        self.assertEqual(w.ns["f"].size, {2 * PAGE})

    def test_range_commit_covers_only_its_range(self):
        w = world((CREATE, 0), (wr(1, 0, 2 * PAGE), UNSTABLE))
        w.apply(dict(id=2, kind="commit", path="f", off=PAGE, count=PAGE))
        self.assertEqual(len(w.ns["f"].cands[1]), 1)
        self.assertGreater(len(w.ns["f"].cands[0]), 1)

    def test_loose_stable_write_may_be_absent(self):
        w = world((CREATE, 0))
        w.apply(wr(1, 0, PAGE), dict(committed=FILE_SYNC), loose=True)  # unacknowledged: either state
        self.assertEqual(w.ns["f"].cands[0], {ZERO, pat(1, PAGE)})


class StableWriteOverPendingUnstable(unittest.TestCase):
    """Stable write or resize on a file that holds uncommitted UNSTABLE data: the stable bytes and the
    size are exact; the earlier UNSTABLE bytes of the same page are not promised."""

    def setUp(self):
        self.w = world((CREATE, 0), (wr(1, 0, PAGE), UNSTABLE), (wr(2, 100, 200), FILE_SYNC))
        self.node = self.w.ns["f"]
        self.mine = pat(2, 200)

    def test_every_allowed_page_holds_the_stable_bytes(self):
        for img in self.node.cands[0]:
            self.assertEqual(img[100:300], self.mine)

    def test_earlier_unstable_bytes_are_optional(self):
        old, new = bytes(100), pat(1, PAGE)[:100]
        heads = {img[:100] for img in self.node.cands[0]}
        self.assertEqual(heads, {old, new})

    def test_a_dropped_stable_write_is_red(self):
        self.assertTrue(model.match(f(PAGE, bytes(PAGE)), self.w))
        stale = bytearray(pat(1, PAGE))  # the UNSTABLE page without the FILE_SYNC bytes
        self.assertTrue(model.match(f(PAGE, bytes(stale)), self.w))

    def test_both_legal_states_match(self):
        merged = bytearray(pat(1, PAGE))
        merged[100:300] = self.mine
        durable_only = bytearray(PAGE)
        durable_only[100:300] = self.mine
        for data in (merged, durable_only):
            self.assertEqual(model.match(f(PAGE, bytes(data)), self.w), [])

    def test_size_is_exact_after_stable_write(self):
        self.assertEqual(self.node.size, {PAGE})

    def test_setsize_mid_page_keeps_prefix_options_and_zero_tail(self):
        self.w.apply(dict(id=3, kind="setsize", path="f", size=150))
        n = self.w.ns["f"]
        self.assertEqual(n.size, {150})
        for img in n.cands[0]:
            self.assertEqual(img[150:], bytes(PAGE - 150))
            self.assertEqual(img[100:150], self.mine[:50])


class AnAnsweredCreateKeepsItsMode(unittest.TestCase):
    """RFC 8881 18.16.3: the createattrs are those of the new file."""

    MADE = dict(id=0, kind="create", path="acl/f", mode=0o666)

    def seen(self, mode):
        return {"acl/f": ("f", 0, b"", mode)}

    def test_the_narrowed_mode_is_red_once_answered(self):
        w = world((self.MADE, 0))
        self.assertEqual(model.match(self.seen(0o666), w), [])
        self.assertTrue(model.match(self.seen(0o640), w))

    def test_the_narrowed_mode_may_be_left_before_the_answer(self):
        w = model.World().apply(self.MADE, {}, loose=True)
        for mode in (0o666, 0o640):
            self.assertEqual(model.match(self.seen(mode), w), [])


if __name__ == "__main__":
    unittest.main()

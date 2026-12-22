"""What a second client may see while one RENAME changes a directory."""
import unittest

from commit_wire import MOVED, UNMOVED, judge_watch, observer_start, words

EMPTY = (False, False)


class WatchedRename(unittest.TestCase):
    # RFC 8881 5.8.1.4 and 10.8.1. A recording cannot produce the broken sightings.
    def test_each_rule_refuses_what_breaks_it(self):
        judge_watch(10, 20, [(10, UNMOVED, 10), (13, EMPTY, 14), (17, MOVED, 20)])
        judge_watch(10, 20, [(20, MOVED, 20)])
        for rule, seen in (
            ("order", [(14, UNMOVED, 13), (20, MOVED, 20)]),
            ("range", [(9, UNMOVED, 10), (20, MOVED, 20)]),
            ("range", [(20, MOVED, 21)]),
            ("move", [(10, UNMOVED, 10)]),
            ("move", []),
            # The new names under the value the renaming client held.
            ("contents", [(10, MOVED, 10)]),
            # The old names under the reply's after.
            ("contents", [(20, UNMOVED, 20), (20, MOVED, 20)]),
            # Between the two, among the watcher's own reads.
            ("contents", [(15, UNMOVED, 15), (15, MOVED, 15)]),
        ):
            with self.subTest(rule=rule, seen=seen):
                with self.assertRaisesRegex(ValueError, "^reconnect observer " + rule + "$"):
                    judge_watch(10, 20, seen)

    def test_roster_is_whole_rounds(self):
        call = bytes(76) + words(1, 42)
        other = bytes(84)
        for rounds, tail, ok in ((1, 0, True), (3, 0, True), (0, 0, False), (2, 1, False)):
            stream = [(other, b"")] * 4 + [(call, b"")] + [(other, b"")] * (4 + 4*rounds + tail + 2)
            with self.subTest(rounds=rounds, tail=tail):
                if ok:
                    self.assertEqual(observer_start(stream, 0, len(stream)), 4)
                else:
                    with self.assertRaisesRegex(ValueError, "roster"):
                        observer_start(stream, 0, len(stream))


if __name__ == "__main__":
    unittest.main()

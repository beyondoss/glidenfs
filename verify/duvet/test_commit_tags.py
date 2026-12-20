"""The RPC layer and incomplete NFS replies never count as a COMMIT success."""
import unittest
from unittest.mock import patch

from commit_tags import tagged, words
import evidence as ev


class Tagged(unittest.TestCase):
    def test_only_complete_tagged_errors_cover_the_candidate(self):
        handle, sid, state = b"data", bytes(16), (1, bytes(12))
        tag = words(85) + b"t"*85 + bytes(3)
        call = words(1, 0, 2, 100003, 4, 1, 1, 28) + bytes(36)
        call += tag + words(1, 4, 53) + sid + words(2, 0, 0, 0, 22, 4) + handle
        call += words(38, 1) + bytes(12) + words(0, 32, 0, 32) + b"X"*32 + words(5, 0, 0, 0)
        header = words(1, 1, 0, 0, 0, 0, 10066) + tag
        args = (sid, 2, handle, state, 128, True)
        full = header + words(1, 53, 10066)
        short = header + words(3, 53)
        self.assertEqual(tagged((call, full), *args, True), (85, "REP_TOO_BIG"))
        self.assertEqual(tagged((call, short), *args, False), (85, "INCOMPLETE"))
        for reply in (short, full[:-4], header + words(1, 53, 10067), full + words(0)):
            with self.assertRaisesRegex(ValueError, "tags response"):
                tagged((call, reply), *args, True)
        with self.assertRaisesRegex(ValueError, "tags response"):
            tagged((call, short[:-1]), *args, False)

    def test_reference_failure_survives_a_successful_fixture(self):
        candidate = dict(verdict="PASS", errors=[], rows=[
            dict(tag=n, grant=512, result="REP_TOO_BIG", size=size, replay="OK")
            for n, size in ((468, 512), (469, 516))])
        linux = dict(verdict="FAILED", errors=["Linux incomplete SEQUENCE result"], rows=[
            dict(tag=n, grant=512, result="GARBAGE_ARGS", size=24, replay="OK") for n in (468, 469)
        ] + [dict(tag=84, grant=128, result="REP_TOO_BIG", size=128, replay="OK"),
             dict(tag=85, grant=128, result="INCOMPLETE", size=128, replay="NONE")])
        trials = dict(candidate=candidate, linux=linux)
        messages = ["REFERENCE FAILURE: Linux incomplete SEQUENCE result"]
        self.assertEqual(ev.tag_verdict(trials, messages), "FAILED")
        for change in (dict(verdict="PASS"), dict(errors=[]), dict(rows=linux["rows"][:-1])):
            with patch.dict(linux, change), self.assertRaisesRegex(ValueError, "tags"):
                ev.tag_verdict(trials, messages)
        with self.assertRaisesRegex(ValueError, "tags"):
            ev.tag_verdict(trials, [])
        with patch.dict(candidate["rows"][1], size=512), self.assertRaisesRegex(ValueError, "tags"):
            ev.tag_verdict(trials, messages)

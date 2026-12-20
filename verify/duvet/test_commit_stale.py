"""The final compound status alone does not locate the stale handle."""
import unittest
from unittest.mock import patch

import commit_pilot
import commit_stale as stale
from commit_wire import words


PREFIX = [(53, 0), (22, 0), (32, 0), (22, 0), (28, 0)]


class SavedHandle(unittest.TestCase):
    def test_stale_placement(self):
        for tail, status, where, commit in (
                ([(31, 70)], 70, "RESTOREFH", None),
                ([(31, 0), (5, 70)], 70, "COMMIT", 70),
                ([(31, 0), (5, 0), (10, 70)], 70, "GETFH", 0),
                ([(31, 0), (5, 0), (10, 0)], 0, None, 0)):
            with self.subTest(tail=tail):
                self.assertEqual(stale.placement(PREFIX + tail, status), (where, commit))

    def test_status_and_terminal_must_agree(self):
        for tail, status in (([], 0), ([(5, 70)], 70), ([(31, 0), (5, 0)], 0),
                             ([(31, 70)], 0), ([(31, 0), (5, 70)], 0),
                             ([(31, 70), (5, 70)], 70), ([(31, 0), (5, 70), (10, 0)], 70),
                             ([(31, 0), (5, 10014)], 10014),
                             ([(31, 0), (5, 0), (10, 0)], 70)):
            with self.subTest(tail=tail), self.assertRaisesRegex(ValueError, "stale placement"):
                stale.placement(PREFIX + tail, status)
        with self.assertRaises(ValueError):
            stale.placement(PREFIX[:-1] + [(28, 70)], 70)

    def test_expiry_and_single_link(self):
        for candidate, expiry in ((False, 0), (True, 2)):
            attrs = words(1, expiry, 1)
            self.assertEqual(stale.expiration([6, 8], [6, 8], attrs, candidate), expiry)
            for request, result, body in (([6], [6, 8], attrs), ([6, 8], [6], attrs),
                                          ([6, 8], [6, 8], attrs + words(0)),
                                          ([6, 8], [6, 8], words(1, expiry ^ 2, 1)),
                                          ([6, 8], [6, 8], words(1, expiry, 2)),
                                          ([6, 8], [6, 8], words(2, expiry, 1))):
                with self.subTest(body=body), self.assertRaisesRegex(ValueError, "stale attributes"):
                    stale.expiration(request, result, body, candidate)


class PlacementEvidence(unittest.TestCase):
    def test_no_direct_credit_for_other_operations(self):
        rows = dict(linux=dict(fh_expire_type=0), candidate=dict(fh_expire_type=2))
        outcomes = [(31, 70, "RESTOREFH", None), (10, 0, None, 0),
                    (10, 70, "GETFH", 0), (5, 70, "COMMIT", 70)]
        for op, status, where, commit in outcomes:
            for row in rows.values():
                row.update(terminal=op, status=status, stale_at=where, commit_status=commit, putfh=70, lookup=2)
            facts = commit_pilot.stale_observations(rows)
            self.assertEqual(70 in facts, where == "COMMIT")
            self.assertIn("fresh PUTFH", facts["saved_lifetime"])
            self.assertIn(where or "success", facts["saved_lifetime"])
            for key, bad in [("terminal", 22), ("putfh", 0), ("lookup", 0), ("status", 5),
                             ("fh_expire_type", 0), ("commit_status", 10020)]:
                with patch.dict(rows["candidate"], {key: bad}), self.assertRaisesRegex(ValueError, "saved lifetime"):
                    commit_pilot.stale_observations(rows)

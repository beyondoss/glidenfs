"""An error can count only for the peer and operation that returned it."""
import unittest
from unittest.mock import patch

from commit_errors import placements


def reports():
    peers = ("candidate", "linux")
    profiles = ("conformance", "live_ext4_operations-capture")
    statuses = {f"{suite}/{peer}": [0, 0] * 34 for peer in peers for suite in profiles}
    first = dict.fromkeys(statuses, [10071, 10071])
    statuses.update({f"live_ext4_commit_access-capture/{p}": [13, 13] * 12 for p in peers})
    data = {"commit": {"statuses": statuses, "first": first}}
    for key in ("args", "budget", "limits", "stale", "uncached"):
        data[key] = {"trials": {}}
    for peer in peers:
        data["args"]["trials"][peer] = [dict(result="BADXDR")] * 12 + [dict(result="OK")]
        data["budget"]["trials"][peer] = [dict(status=10066, op=5), dict(status=10067, op=34)] * 12
        data["limits"]["trials"][peer] = dict(operations=dict(status=10070, terminal=53),
                                               request=dict(status=10065, terminal=53))
        data["stale"]["trials"][peer] = dict(terminal=10, status=0, stale_at=None, commit_status=0, putfh=70)
        data["uncached"]["trials"][peer] = dict(original=10020, retry=10020)
    data["writeback"] = {"trials": {f"{p}-close-{close}": dict(outcomes=[outcome] * 2)
        for p, outcome in (("linux", "SameVerifier"), ("candidate", "Error(5)")) for close in ("true", "false")}}
    return data


class Placements(unittest.TestCase):
    def test_linux_only_direct_evidence_cannot_count_for_candidate(self):
        data = reports()
        data["limits"]["trials"]["linux"]["request"]["terminal"] = 5
        data["stale"]["trials"]["linux"].update(terminal=5, status=70, stale_at="COMMIT", commit_status=70)
        data["uncached"]["trials"]["linux"]["retry"] = 10068
        rows = placements(data)
        self.assertEqual(rows["candidate"], {13: "COMMIT", 10071: "COMMIT", 10036: "COMMIT",
            10020: "COMMIT", 10066: "COMMIT", 10067: "SETATTR", 10065: "SEQUENCE",
            10070: "SEQUENCE", 70: "PUTFH", 5: "COMMIT"})
        linux = rows["linux"]
        self.assertNotIn(5, linux)
        for code in (10065, 70, 10068):
            self.assertEqual(linux[code], "COMMIT")

    def test_prefix_and_tail_never_imply_direct_error(self):
        data = reports()
        stale = data["stale"]["trials"]["linux"]
        for op, name, commit in ((31, "RESTOREFH", None), (10, "GETFH", 0), (5, "COMMIT", 70)):
            stale.update(terminal=op, status=70, stale_at=name, commit_status=commit)
            self.assertEqual(placements(data)["linux"][70], name)
        for op, name in ((25, "READ"), (22, "PUTFH"), (53, "SEQUENCE")):
            data["budget"]["trials"]["linux"] = [dict(status=10066, op=op)] * 24
            self.assertEqual(placements(data)["linux"][10066], name)
        data["budget"]["trials"]["linux"][7] = dict(status=10066, op=5)
        self.assertEqual(placements(data)["linux"][10066], "COMMIT")

    def test_only_nfs_responses_can_contribute(self):
        data = reports()
        data["args"]["trials"]["linux"] = [dict(result="GARBAGE_ARGS")] * 12 + [dict(result="OK")]
        data["ranges"] = {"delays": [10008]}
        data["tests"] = {"reopen": "Error(10006)"}
        for code in (0, 10036, 10008, 10006, 10078):
            self.assertNotIn(code, placements(data)["linux"])

    def test_rejects_partial_and_unexpected_rosters(self):
        data = reports()
        rosters = [data["commit"][k] for k in ("first", "statuses")]
        rosters += [report["trials"] for key, report in data.items() if key != "commit"]
        for rows in rosters:
            for key in list(rows):
                with patch.dict(rows), self.subTest(key=key), self.assertRaisesRegex(ValueError, "roster"):
                    del rows[key]
                    placements(data)
            with patch.dict(rows, extra={}), self.assertRaisesRegex(ValueError, "roster"):
                placements(data)

    def test_integer_statuses_and_operation_numbers(self):
        data = reports()
        stale = data["stale"]["trials"]["candidate"]
        for field, value in (("status", False), ("status", -1), ("putfh", 70.0),
                             ("terminal", 5.0), ("terminal", "5"), ("terminal", 99)):
            with patch.dict(stale, {field: value}), self.assertRaisesRegex(ValueError, "placement"):
                placements(data)
        statuses = data["commit"]["statuses"]
        with patch.dict(statuses, {"conformance/linux": [0, False]}), self.assertRaisesRegex(ValueError, "placement"):
            placements(data)

    def test_conflicting_stale_fields_do_not_manufacture_direct_error(self):
        data = reports()
        stale = data["stale"]["trials"]["linux"]
        stale.update(terminal=5, status=70, stale_at="COMMIT", commit_status=70)
        for bad in ({"commit_status": 0}, {"commit_status": 70.0}, {"stale_at": "GETFH"}):
            with patch.dict(stale, bad), self.assertRaisesRegex(ValueError, "stale"):
                placements(data)

    def test_linux_io_only_during_overlap_requires_both_complete_pairs(self):
        original = reports()
        self.assertNotIn(5, placements(original)["linux"])
        trials = {f"{peer}-{case}": {"outcomes": ["Error(5)"] + [tail, tail]}
                  for peer, tail in (("linux", "NewVerifier"), ("candidate", "Error(5)"))
                  for case in ("same", "different")}
        original["overlap"] = dict(trials=trials)
        self.assertEqual(placements(original)["linux"][5], "COMMIT")
        for name in trials.copy():
            with patch.dict(trials), self.assertRaises(ValueError):
                del trials[name]
                placements(original)
            for wrong in ([], ["SameVerifier"] * 3, ["Error(5)"] * 2):
                with patch.dict(trials[name], outcomes=wrong), self.assertRaises(ValueError):
                    placements(original)

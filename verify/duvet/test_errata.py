import copy
import unittest

import errata


class Errata(unittest.TestCase):
    def setUp(self):
        self.rows = errata.reviewed()

    def published(self):
        return copy.deepcopy(self.rows) + [dict(self.rows[0], **{"doc-id": "RFC9999"})]

    def test_an_unchanged_web_list_passes(self):
        errata.compare(self.rows, errata.select(list(reversed(self.published()))))

    def test_each_change_on_the_web_is_named(self):
        live = self.published()
        changed, removed = live[0], live.pop(1)
        changed["errata_status_code"] = "Rejected"
        live.append(dict(changed, errata_id="999999", errata_status_code="Reported"))
        with self.assertRaises(ValueError) as refused:
            errata.compare(self.rows, errata.select(live))
        said = str(refused.exception)
        for eid, what in ((changed["errata_id"], "errata_status_code changed"),
                          (removed["errata_id"], "removed"), ("999999", "added")):
            self.assertRegex(said, f"erratum {eid} .*{what}")

    def test_the_landing_check_refuses_an_edited_file(self):
        from unittest.mock import patch
        with patch.object(errata, "REVIEWED", "0" * 64), self.assertRaisesRegex(ValueError, "not the reviewed"):
            errata.reviewed()

    def test_verified_reports_of_8881_are_applied_and_no_others(self):
        report = {"doc-id": "RFC8881", "errata_id": "1", "errata_status_code": "Verified",
                  "orig_text": "old\r\n", "correct_text": "new"}
        held = dict(report, errata_id="2", errata_status_code="Reported", orig_text="kept", correct_text="x")
        other = dict(report, errata_id="3", **{"doc-id": "RFC5661"}, orig_text="kept", correct_text="y")
        self.assertEqual(errata.apply("old kept", [report, held, other]), ("new kept", {"old": "new"}))
        with self.assertRaisesRegex(ValueError, "ambiguous EID 1"):
            errata.apply("old old", [report])


if __name__ == "__main__":
    unittest.main()

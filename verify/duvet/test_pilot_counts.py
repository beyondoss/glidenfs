"""Count COMMIT worklist observations independently of source links and verdicts."""
import unittest
from unittest.mock import patch

import commit_pilot as pilot


class PilotCounts(unittest.TestCase):
    def test_unavailable_is_distinct_from_a_run_with_no_matches(self):
        inventory = pilot.render()
        self.assertIn("Evidence unavailable", inventory)
        self.assertIn("39 server behaviors", inventory)
        self.assertIn("19 error conditions", inventory)
        self.assertIn("7 client dispositions", inventory)
        self.assertNotIn("0/39", inventory)
        self.assertNotIn("0/19", inventory)
        empty = pilot.render({})
        self.assertNotIn("Evidence unavailable", empty)
        self.assertIn("Server behaviors observed · 0/39 · 39 unobserved", empty)
        self.assertIn("GlideNFS · 0/19 · 0 seen only at other operations · 19 unobserved", empty)

    def test_counts_rows_once_and_keeps_client_and_context_separate(self):
        facts = {"success": "[one](a) [two](b)", "handle": "GETFH",
                 "loss": "Stable WRITE refused", 10078: "No persistent session",
                 5: "IO on both attempts", 10065: "Rejected at SEQUENCE",
                 "placements": {"candidate": {5: "COMMIT", 10065: "SEQUENCE"}, "linux": {}},
                 "neighbor": "healthy", "pnfs": "No layout", "mounted": "fsync",
                 "resend": "Resent", "range": " ", 13: None}
        text = pilot.render(facts)
        self.assertIn("Server behaviors observed · 2/39 · 37 unobserved", text)
        self.assertIn("GlideNFS · 1/19 · 1 seen only at other operations · 17 unobserved", text)
        self.assertIn("Linux · 0/19 · 0 seen only at other operations · 19 unobserved", text)
        for code in (13, 10078):
            with patch.dict(facts["placements"]["candidate"], {code: "COMMIT"}), self.assertRaises(ValueError):
                pilot.render(facts)
        self.assertIn("7 client dispositions", text)
        self.assertIn("Stable WRITE refused", text)
        self.assertIn("No persistent session", text)
        self.assertIn("Rejected at SEQUENCE", text)
        self.assertEqual(text.count("Open · no observation"), 37 + 17)

    def test_budget_outcomes_exclude_earlier_and_later_failures(self):
        direct = dict(op=5, status=10067, cache=True, sync=[0, 0, 1])
        earlier = dict(direct, op=25)
        later = dict(direct, op=10, sync=[1, 0, 1])
        trials = dict(candidate=[direct, later], linux=[earlier, direct, direct])
        self.assertIn("GlideNFS 1, Linux 2", pilot.budget_error(trials, 10067))
        with patch.dict(trials, linux=[earlier]):
            self.assertIn("GlideNFS 1, Linux 0", pilot.budget_error(trials, 10067))
        for peer in trials:
            with patch.dict(trials, {peer: [dict(direct, sync=[1, 0, 1])]}):
                with self.assertRaisesRegex(ValueError, "sync"):
                    pilot.budget_error(trials, 10067)

    def test_denominators_follow_inventory_and_full_observation_leaves_pilot_open(self):
        with patch.dict(pilot.SERVER, {"args": pilot.SERVER["args"]}, clear=True), \
                patch.dict(pilot.ERRORS, {("NFS4ERR_IO", 5): ("IO", "retry")}, clear=True), \
                patch.dict(pilot.CLIENT, {1124102: "Compare verifiers"}, clear=True):
            text = pilot.render({"args": "decoded", 5: "IO", "placements": {"candidate": {5: "COMMIT"}, "linux": {}}})
        self.assertIn("Server behaviors observed · 1/1 · 0 unobserved", text)
        self.assertIn("GlideNFS · 1/1 · 0 seen only at other operations · 0 unobserved", text)
        self.assertIn("COMMIT pilot · open", text)
        self.assertNotIn("%", text)

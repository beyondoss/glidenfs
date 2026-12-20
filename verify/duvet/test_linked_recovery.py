"""An identical copy cannot substitute for a second name for the inode."""
import unittest

import commit_pilot as pilot
import commit_range as check


class LinkedRecovery(unittest.TestCase):
    def test_alias_identity(self):
        rows = ("/13/040700/1000/1000/.//\n/12/040700/1000/1000/..//\n"
                "/14/100644/1000/1000/item/31/\n/15/100644/1000/1000/data/1052709/\n")
        alias = "/15/100644/1000/1000/alias/1052709/\n"
        payload = b"Z" * 4096
        data = bytes(1048613) + payload

        def recover(tail, cut="LinkedCommit"):
            return check.recovered(rows + tail, data, b"x" * 31, payload, cut)

        self.assertEqual(recover(alias)[0], "15")
        for wrong in ("", alias * 2, alias.replace("15/", "16/"), alias.replace("1052709", "1052708"),
                      alias.replace("alias", "other"), alias.replace("100644", "100600")):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "recovered metadata"):
                recover(wrong)
        with self.assertRaisesRegex(ValueError, "recovered metadata"):
            recover(alias, "RangeCommit")

    def test_link_evidence(self):
        times = dict(fileid="15", before=[1, 1], after=[2, 3], recovered=[2, 3],
                     ctime=[2, 4], links=[1, 2, 2], recovered_ctime=[2, 4])
        row = dict(inode="15", offset=1048613, count=4096, time_modify=times,
                   data_attributes=dict(mode="100644", uid=1000, gid=1000, size=1052709))
        self.assertTrue(pilot.linked_metadata(row))
        for key, wrong in (("links", [True, 2, 2]), ("links", [1, 1, 2]), ("ctime", [1, 1]),
                           ("recovered_ctime", None), ("recovered", [2, 4]), ("fileid", "14")):
            self.assertFalse(pilot.linked_metadata(dict(row, time_modify={**times, key: wrong})))

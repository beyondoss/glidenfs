"""The same inode must gain a name and then grow without losing either name."""
import struct
import unittest

from commit_linked import observations, wire


def attrs(change, links, size, ctime, mtime, inode=14, mode=0o644):
    return struct.pack(">QQQIIqIqI", change, size, inode, mode, links, *ctime, *mtime)


class LinkedMetadata(unittest.TestCase):
    def setUp(self):
        self.rows = [
            [7, 1, 1048576, (39, 9), (39, 9)],
            [8, 2, 1048576, (40, 3), (39, 9)],
            [9, 2, 1052709, (40, 3), (40, 3)],
        ]

    def check(self):
        return observations(*(attrs(*row) for row in self.rows))

    def test_subsecond_write_with_tied_ctime(self):
        self.assertEqual(self.check(), {"fileid": "14", "before": [39, 9], "after": [40, 3],
                                        "ctime": [40, 3], "links": [1, 2, 2]})
        self.rows[2][3] = (41, 0)
        self.assertEqual(self.check()["ctime"], [41, 0])

    def test_each_snapshot(self):
        for index, row in enumerate(self.rows):
            for changes in ({"inode": 15}, {"inode": 0}, {"mode": 0o600}):
                rows = [attrs(*r) for r in self.rows]
                rows[index] = attrs(*row, **changes)
                with self.subTest(index=index, **changes), self.assertRaises(ValueError):
                    observations(*rows)
            for field, value in enumerate((8 if index != 1 else 7, 3, 1052708, (1, 10**9), (1, 10**9))):
                with self.subTest(index=index, field=field), self.assertRaises(ValueError):
                    modified = row.copy()
                    modified[field] = value
                    rows = [attrs(*r) for r in self.rows]
                    rows[index] = attrs(*modified)
                    observations(*rows)
            rows = [attrs(*r) for r in self.rows]
            for damaged in (rows[index][:-1], rows[index] + bytes(4)):
                with self.assertRaisesRegex(ValueError, "linked attributes"):
                    observations(*rows[:index], damaged, *rows[index + 1:])

    def test_which_operation_changed_the_file(self):
        for row, field, value in ((1, 4, (39, 8)), (2, 4, (39, 9)), (2, 3, (39, 9)),
                                  (1, 1, 1), (2, 1, 1), (2, 2, 1048576), (2, 0, 7)):
            with self.subTest(row=row, field=field), self.assertRaises(ValueError):
                edited = [r.copy() for r in self.rows]
                edited[row][field] = value
                observations(*(attrs(*r) for r in edited))

    def test_one_complete_exchange_per_step(self):
        for count in (0, 11, 13):
            with self.assertRaisesRegex(ValueError, "linked roster"):
                wire(range(count), True, 1)

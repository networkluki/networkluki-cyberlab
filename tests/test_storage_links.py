"""The results database must be an ordinary file that no other path can reach."""

from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

from networkluki_cyberlab.storage import Store


class DatabaseLinkTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.original = Store(self.root / "original").path
        self.data = self.root / "data"
        self.data.mkdir(mode=0o700)

    def refused(self, link, message: str) -> None:
        database = self.data / "results.sqlite3"
        try:
            link(self.original, database)
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("Links unavailable")
        before = self.original.read_bytes()
        with self.assertRaisesRegex(ValueError, message):
            Store(self.data)
        self.assertEqual(self.original.read_bytes(), before)
        database.unlink()
        store = Store(self.data)                                      # Only the link was the problem.
        with closing(sqlite3.connect(store.path)) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM results").fetchone()[0], 0)

    def test_symbolic_link_is_refused(self):
        self.refused(os.symlink, "symbolic link")

    def test_hard_link_is_refused(self):
        self.refused(os.link, "hard links")


if __name__ == "__main__":
    unittest.main()

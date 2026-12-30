"""Independent checks on lock parsing and advisory coverage fail-closed semantics."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from check_lock import read_lock
from check_audit import check

class Coverage(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.lock=self.root/"lock.txt"
        self.report=self.root/"audit.json"
        self.lock.write_text("pydantic_core==1.0\nsome-package==2.0\n",encoding="utf-8")
        self.rows=[{"name":"pydantic-core","version":"1.0","vulns":[]},
                   {"name":"some_package","version":"2.0","vulns":[]}]

    def verify(self,rows):
        self.report.write_text(json.dumps({"dependencies":rows}),encoding="utf-8")
        return check(self.report,self.lock)

    def test_normalized_complete_report(self):
        self.assertEqual(self.verify(self.rows),2)

    def test_missing_duplicate_and_skipped_package_rejected(self):
        for rows in (self.rows[:1],self.rows+self.rows[:1],
                     [{"name":"pydantic-core","version":"1.0","skip_reason":"not audited"},self.rows[1]]):
            with self.assertRaises(ValueError):
                self.verify(rows)

    def test_version_discrepancy_and_known_advisory_rejected(self):
        for changed in ({"version":"1.1"},{"vulns":[{"id":"synthetic-advisory"}]}):
            with self.assertRaises(ValueError):
                self.verify([{**self.rows[0],**changed},self.rows[1]])

    def test_duplicate_lock_normalization(self):
        self.lock.write_text("some-package==1.0\nsome_package==2.0\n",encoding="utf-8")
        with self.assertRaises(ValueError):
            read_lock(self.lock)

if __name__=="__main__":
    unittest.main()

import os
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "gatehouse"


class TempHome(unittest.TestCase):
    """Each test gets an isolated, empty data folder (GATEHOUSE_HOME)."""

    def setUp(self):
        self._old_home = os.environ.get("GATEHOUSE_HOME")
        self.home = Path(tempfile.mkdtemp(prefix="gh-test-"))
        os.environ["GATEHOUSE_HOME"] = str(self.home)

    def tearDown(self):
        if self._old_home is None:
            os.environ.pop("GATEHOUSE_HOME", None)
        else:
            os.environ["GATEHOUSE_HOME"] = self._old_home
        shutil.rmtree(self.home, ignore_errors=True)


def py_sources():
    return sorted(p for p in PKG.rglob("*.py") if "__pycache__" not in p.parts)

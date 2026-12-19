"""Tests for confined file tools, snapshots/1-click restore, symlink/traversal
blocking and per-file locking/conflict detection."""
import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path

from gatehouse import files_tools, procs
from tests._util import TempHome


def _h(p):
    from gatehouse import envelope
    return envelope.sha256_short(Path(p).read_bytes())


class FileConfinementTests(TempHome):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="gh-root-"))
        self.outside = Path(tempfile.mkdtemp(prefix="gh-out-"))
        (self.outside / "secret.txt").write_text("FORA", encoding="utf-8")
        self.ft = files_tools.FileTools(self.home)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)
        shutil.rmtree(self.outside, ignore_errors=True)
        super().tearDown()

    def test_blocks_path_traversal_and_absolute_escape(self):
        for bad in ("../secret.txt", "..\\..\\Windows\\win.ini", str(self.outside / "secret.txt"),
                    "sub/../../outside.txt", "a\x00b.txt", str(self.home / "chaves.txt")):
            with self.assertRaises(files_tools.FileToolError):
                files_tools.resolve_safe(str(self.root), "", bad, [self.home])

    def test_subfolder_isolates_identity(self):
        self.ft.write_file(str(self.root), "ia_a", "nota.txt", "ola", mode="create", who="ia_a")
        self.assertTrue((self.root / "ia_a" / "nota.txt").exists())
        with self.assertRaises(files_tools.FileToolError):
            self.ft.read_file(str(self.root), "ia_b", "../ia_a/nota.txt")

    def test_junction_escape_blocked(self):
        # Create a Windows directory junction inside root pointing outside (no admin needed)
        link = self.root / "escape_link"
        code, _, _, _ = procs.run_hidden(
            ["cmd.exe", "/c", "mklink", "/J", str(link), str(self.outside)], timeout=15)
        if code != 0 or not link.exists():
            self.skipTest("mklink /J unavailable in this environment")
        with self.assertRaises(files_tools.FileToolError) as cm:
            self.ft.read_file(str(self.root), "", "escape_link/secret.txt")
        self.assertIn(cm.exception.code, ("symlink_escape", "path_escape"))

    def test_list_read_offset_write_edit_rename_delete(self):
        r = self.ft.write_file(str(self.root), "", "a.txt", "linha1\nlinha2\n", mode="create", who="ia1")
        self.assertEqual(r["mode"], "create")
        # create refuses overwrite
        with self.assertRaises(files_tools.FileToolError) as cm:
            self.ft.write_file(str(self.root), "", "a.txt", "x", mode="create", who="ia1")
        self.assertEqual(cm.exception.code, "already_exists")

        # append
        self.ft.write_file(str(self.root), "", "a.txt", "linha3\n", mode="append", who="ia1")
        chunk = self.ft.read_file(str(self.root), "", "a.txt", offset=0, limit=7)
        self.assertEqual(chunk["content"], "linha1\n")
        self.assertTrue(chunk["truncated"])
        self.assertEqual(chunk["next_offset"], 7)

        # edit_file unique match
        self.ft.edit_file(str(self.root), "", "a.txt", "linha2", "LINHA_DOIS", expected_hash=_h(self.root / "a.txt"), who="ia1")
        self.assertIn("LINHA_DOIS", (self.root / "a.txt").read_text(encoding="utf-8"))
        with self.assertRaises(files_tools.FileToolError) as cm:
            self.ft.edit_file(str(self.root), "", "a.txt", "nao_existe", "x", expected_hash=_h(self.root / "a.txt"), who="ia1")
        self.assertEqual(cm.exception.code, "target_not_found")

        # rename never overwrites
        self.ft.write_file(str(self.root), "", "b.txt", "B", mode="create", who="ia1")
        with self.assertRaises(files_tools.FileToolError) as cm:
            self.ft.rename_file(str(self.root), "", "a.txt", "b.txt", who="ia1")
        self.assertEqual(cm.exception.code, "already_exists")
        self.ft.rename_file(str(self.root), "", "a.txt", "c.txt", who="ia1")
        self.assertTrue((self.root / "c.txt").exists())

        listing = self.ft.list_directory(str(self.root), "")
        names = [e["name"] for e in listing["entries"]]
        self.assertEqual(names, ["b.txt", "c.txt"])

        # delete with snapshot
        dres = self.ft.delete_file(str(self.root), "", "c.txt", who="ia1")
        self.assertFalse((self.root / "c.txt").exists())
        self.ft.snapshots.restore(dres["snapshot_id"])
        self.assertTrue((self.root / "c.txt").exists())

    def test_snapshot_restore_edit_and_create(self):
        c_res = self.ft.write_file(str(self.root), "", "doc.txt", "versao1", mode="create", who="ia1")
        e_res = self.ft.edit_file(str(self.root), "", "doc.txt", "versao1", "versao2", expected_hash=_h(self.root / "doc.txt"), who="ia1")
        self.assertEqual((self.root / "doc.txt").read_text(encoding="utf-8"), "versao2")
        # Restore pre-edit -> versao1
        self.ft.snapshots.restore(e_res["snapshot_id"])
        self.assertEqual((self.root / "doc.txt").read_text(encoding="utf-8"), "versao1")
        # Restore pre-create -> removes file
        self.ft.snapshots.restore(c_res["snapshot_id"])
        self.assertFalse((self.root / "doc.txt").exists())

    def test_conflict_between_two_ais_and_lock_timeout(self):
        ft = files_tools.FileTools(self.home, lock_timeout=0.15)
        ft.write_file(str(self.root), "", "shared.txt", "v1", mode="create", who="claude")
        res2 = ft.edit_file(str(self.root), "", "shared.txt", "v1", "v2", expected_hash=_h(self.root / "shared.txt"), who="gemini")
        self.assertIn("conflict", res2)
        self.assertEqual(res2["conflict"]["first_ai"], "claude")
        self.assertEqual(res2["conflict"]["second_ai"], "gemini")
        # Owner can restore claude's version
        ft.snapshots.restore(res2["conflict"]["first_version_snapshot"])
        self.assertEqual((self.root / "shared.txt").read_text(encoding="utf-8"), "v1")

        # Lock timeout when another AI holds the file
        target = self.root / "shared.txt"
        entered = threading.Event()
        release = threading.Event()

        def holder():
            with ft.locks.acquire(target, who="claude"):
                entered.set()
                release.wait(5)

        t = threading.Thread(target=holder, daemon=True)
        t.start()
        entered.wait(5)
        try:
            with self.assertRaises(files_tools.FileToolError) as cm:
                ft.edit_file(str(self.root), "", "shared.txt", "v1", "v3", expected_hash=_h(self.root / "shared.txt"), who="gemini")
            self.assertEqual(cm.exception.code, "file_locked")
        finally:
            release.set()
            t.join(5)


if __name__ == "__main__":
    unittest.main()

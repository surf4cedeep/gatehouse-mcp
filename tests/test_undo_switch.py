"""The undo copy is the owner's choice, per AI, and its absence is never silent."""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from gatehouse import approvals, audit, envelope, files_tools, mcp_server, policy, store, web_api

ROOT = Path(__file__).resolve().parent.parent
AI = "web-claude"


class _Case(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="gh_")
        self.addCleanup(td.cleanup)
        self.home = Path(td.name)
        self.st = store.Store(self.home)
        self.ws = self.home / "workspace"
        self.ws.mkdir(exist_ok=True)
        self.st.set_root(str(self.ws))
        self.ident, _ = self.st.create_identity(AI)
        self.st.update_identity(AI, limits={"per_minute": 0, "per_hour": 0}, undo_copies=True)
        self.disp = mcp_server.MCPDispatcher(self.st)
        self.snaps = self.disp.files.snapshots
        self.acts: web_api.ActivityLog = web_api.ActivityLog()
        self.disp.on_activity = self.acts.push
        self.cards: list[dict] = []

        def owner(_who, _action, _summary, details):
            self.cards.append(details)
            return True, "ok"
        self.disp.approval_handler = owner

    def call(self, tool, **args):
        return self.disp.handle_rpc(AI, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                         "params": {"name": tool, "arguments": args}})["result"]

    def text(self, res):
        return res["content"][0]["text"]

    def edit(self, name, old, new):
        h = self.call("read_file", path=name)["structuredContent"]["content_hash"]
        return self.call("edit_file", path=name, old_text=old, new_text=new, expected_hash=h)

    def bins(self):
        return list((self.home / "snapshots").glob("*.bin"))


class TestUndoSwitch(_Case):
    def test_new_ai_is_born_without_copies_whatever_its_kind(self):
        self.assertIs(self.ident["undo_copies"], False)
        for preset in policy.PRESETS:
            for kind in ("key", "oauth"):
                ident, _ = self.st.create_identity(f"{preset}-{kind}", preset=preset, kind=kind)
                self.assertFalse(policy.keeps_undo(ident), (preset, kind))

    def test_existing_ais_keep_the_value_they_have(self):
        path = self.home / "config.json"
        for name in ("ligada", "desligada", "antiga"):
            self.st.create_identity(name)
        conf = json.loads(path.read_text(encoding="utf-8"))
        conf["identities"]["ligada"]["undo_copies"] = True
        conf["identities"]["desligada"]["undo_copies"] = False
        del conf["identities"]["antiga"]["undo_copies"]  # from before the switch existed: copies were always made
        path.write_text(json.dumps(conf), encoding="utf-8")
        again = store.Store(self.home)
        for _ in range(2):  # opening, changing something else and opening again
            self.assertEqual({n: policy.keeps_undo(again.identity(n)) for n in ("ligada", "desligada", "antiga")},
                             {"ligada": True, "desligada": False, "antiga": True})
            for name in ("ligada", "desligada", "antiga"):
                again.update_identity(name, label=name.upper())
            again = store.Store(self.home)

    def test_a_new_ai_edits_without_a_copy_and_the_card_says_so(self):
        self.st.create_identity("nova")
        self.st.update_identity("nova", approval="always")
        (self.ws / "a.txt").write_text("um", encoding="utf-8")
        res = self.disp.handle_rpc("nova", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "edit_file", "arguments": {"path": "a.txt", "old_text": "um", "new_text": "dois",
                                               "expected_hash": envelope.sha256_short(b"um")}}})["result"]
        self.assertFalse(res["isError"], self.text(res))
        self.assertEqual((self.ws / "a.txt").read_text(encoding="utf-8"), "dois")
        self.assertEqual(self.bins(), [])
        self.assertEqual([(c["undo_off"], c["rollback_supported"]) for c in self.cards], [(True, False)])
        self.assertIn("Sem cópia para desfazer.", self.text(res))

    def test_off_every_file_tool_changes_without_a_copy_and_says_so(self):
        (self.ws / "a.txt").write_text("um dois", encoding="utf-8")
        self.st.update_identity(AI, undo_copies=False)
        for res in (self.call("write_file", path="novo.txt", content="x"),
                    self.edit("a.txt", "dois", "três"),
                    self.call("rename_file", src="a.txt", dst="b.txt"),
                    self.call("delete_file", path="b.txt")):
            self.assertFalse(res["isError"], self.text(res))
            self.assertIn("Sem cópia para desfazer.", self.text(res))
            self.assertNotIn("snapshot", self.text(res))
        self.assertFalse((self.ws / "b.txt").exists())
        self.assertEqual(self.bins(), [])
        marks = self.snaps.history()
        self.assertEqual([m["action"] for m in marks], ["delete_file", "rename_file", "edit_file", "write_create"])
        self.assertTrue(all(m["no_undo"] for m in marks))

    def test_off_undo_is_refused_with_cause_and_next_step(self):
        (self.ws / "a.txt").write_text("um", encoding="utf-8")
        self.st.update_identity(AI, undo_copies=False)
        self.edit("a.txt", "um", "dois")
        with self.assertRaises(files_tools.FileToolError) as cm:
            self.disp.files.restore(self.snaps.history()[0]["id"])
        self.assertEqual(cm.exception.code, "undo_unavailable")
        self.assertIn("estava desligada nesta IA", str(cm.exception))
        self.assertIn("ligue Guardar cópia para desfazer", cm.exception.next_step)
        self.assertEqual((self.ws / "a.txt").read_text(encoding="utf-8"), "dois")

    def test_off_approval_still_pauses_and_warns_before_the_click(self):
        (self.ws / "a.txt").write_text("um", encoding="utf-8")
        self.st.update_identity(AI, undo_copies=False)
        self.assertFalse(self.call("delete_file", path="a.txt")["isError"])
        self.assertEqual(len(self.cards), 1, "the destructive action paused for the owner")
        self.assertTrue(self.cards[0]["undo_off"])
        self.assertFalse(self.cards[0]["rollback_supported"])
        self.st.update_identity(AI, undo_copies=True)
        (self.ws / "b.txt").write_text("um", encoding="utf-8")
        self.call("delete_file", path="b.txt")
        self.assertFalse(self.cards[1]["undo_off"])
        self.assertTrue(self.cards[1]["rollback_supported"])

    def test_off_audit_records_everything_and_history_is_marked_after_a_restart(self):
        self.st.update_identity(AI, undo_copies=False)
        self.call("write_file", path="a.txt", content="x")
        self.call("read_file", path="a.txt")
        log = [e for e in audit.read_all(self.disp.audit_file) if e["event"] == "tool_call"]
        self.assertEqual([(e["details"]["tool"], e["details"]["rollback_supported"]) for e in log],
                         [("write_file", False), ("read_file", False)])
        live = self.acts.recent()
        again = web_api.ActivityLog(audit_file=self.disp.audit_file).recent()
        for recent in (live, again):  # newest first: the read is not a change, so it has no mark
            self.assertEqual([bool(a["no_undo"]) for a in recent], [False, True])

    def test_on_behaves_as_before(self):
        (self.ws / "a.txt").write_text("um dois", encoding="utf-8")
        res = self.edit("a.txt", "dois", "três")
        self.assertNotIn("Sem cópia", self.text(res))
        rec = self.snaps.list_snapshots(limit=1)[0]
        self.assertTrue(rec["id"].startswith("snap_"))
        self.assertNotIn("no_undo", rec)
        self.assertTrue(self.disp.files.restore(rec["id"])["verified"])
        self.assertEqual((self.ws / "a.txt").read_text(encoding="utf-8"), "um dois")
        self.assertFalse(self.acts.recent()[0]["no_undo"])

    def test_switch_counts_from_the_next_change_and_older_copies_still_undo(self):
        (self.ws / "a.txt").write_text("v1", encoding="utf-8")
        self.edit("a.txt", "v1", "v2")
        copy = self.snaps.list_snapshots(limit=1)[0]["id"]
        self.st.update_identity(AI, undo_copies=False)
        self.edit("a.txt", "v2", "v3")
        self.assertTrue(self.snaps.history()[0]["no_undo"])
        self.disp.files.restore(copy)
        self.assertEqual((self.ws / "a.txt").read_text(encoding="utf-8"), "v1")
        self.st.update_identity(AI, undo_copies=True)
        self.edit("a.txt", "v1", "v4")
        self.disp.files.restore(self.snaps.history()[0]["id"])
        self.assertEqual((self.ws / "a.txt").read_text(encoding="utf-8"), "v1")

    def test_a_copy_promised_on_the_card_is_made_even_if_switched_off_while_waiting(self):
        (self.ws / "a.txt").write_text("um", encoding="utf-8")

        def owner(_who, _action, _summary, details):
            self.assertTrue(details["rollback_supported"])
            self.st.update_identity(AI, undo_copies=False)
            return True, "ok"
        self.disp.approval_handler = owner
        self.call("delete_file", path="a.txt")
        self.disp.files.restore(self.snaps.history()[0]["id"])
        self.assertEqual((self.ws / "a.txt").read_text(encoding="utf-8"), "um")

    def test_the_choice_is_per_ai(self):
        self.st.create_identity("outra")
        self.st.update_identity("outra", undo_copies=True)
        self.st.update_identity(AI, undo_copies=False)
        self.call("write_file", path="a.txt", content="x")
        self.disp.handle_rpc("outra", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "write_file", "arguments": {"path": "b.txt", "content": "x"}}})
        self.assertEqual({h["who"]: bool(h.get("no_undo")) for h in self.snaps.history()}, {AI: True, "outra": False})

    def test_real_queue_carries_the_warning_to_the_panel(self):
        (self.ws / "a.txt").write_text("um", encoding="utf-8")
        self.st.update_identity(AI, undo_copies=False)
        q = approvals.ApprovalQueue(self.home, default_timeout=5)
        self.disp.approval_handler = q.request
        th = threading.Thread(target=self.call, args=("delete_file",), kwargs={"path": "a.txt"})
        th.start()
        deadline = time.monotonic() + 5
        while not q.pending() and time.monotonic() < deadline:
            time.sleep(0.01)
        card = q.pending()[0]
        self.assertTrue((self.ws / "a.txt").exists(), "nothing runs before the decision")
        self.assertTrue(card["details"]["undo_off"])
        q.decide(card["id"], approved=False)
        th.join(5)
        self.assertTrue((self.ws / "a.txt").exists())

    def test_panel_says_it_on_the_page_the_card_and_the_history(self):
        js = (ROOT / "gatehouse" / "ui" / "app.js").read_text(encoding="utf-8")
        for said in ("Guardar cópia para desfazer", "Sem desfazer: as alterações desta IA não podem ser revertidas.",
                     "Esta ação não poderá ser desfeita", "sem desfazer</span>", "Limpar cópias antigas?",
                     "Seus arquivos atuais não mudam.", "Ligar guarda uma cópia antes de cada alteração de arquivo e permite desfazer."):
            self.assertIn(said, js)
        cost = f"sem criptografia na pasta interna, até {files_tools.MAX_COPIES_PER_FILE} por arquivo, {files_tools.MAX_SNAPSHOTS} no total"
        self.assertIn(f"{cost} e {files_tools.MAX_COPIES_BYTES >> 20} MB.", js, "o texto segue os limites do código")
        sim = self.st.simulate(AI)["lines"]
        self.st.update_identity(AI, undo_copies=False)
        off = self.st.simulate(AI)["lines"]
        self.assertFalse(any("Sem desfazer" in ln for ln in sim))
        self.assertTrue(any("Sem desfazer" in ln for ln in off))
        self.assertFalse(any("com cópia antes" in ln for ln in off))


class TestUndoRetention(_Case):
    def put(self, name, data, who="ia"):
        p = self.ws / name
        p.write_bytes(data)
        return self.snaps.take(p, who=who, action="edit_file")["id"]

    def ids(self):
        return [x["id"] for x in self.snaps._items]

    def test_retention_per_file_keeps_the_newest_copies(self):
        ids = [self.put("a.txt", b"%d" % i) for i in range(files_tools.MAX_COPIES_PER_FILE + 5)]
        self.assertEqual(self.ids(), ids[-files_tools.MAX_COPIES_PER_FILE:])
        self.assertEqual(len(self.bins()), files_tools.MAX_COPIES_PER_FILE)

    def test_retention_by_size_never_removes_the_newest_copy(self):
        with mock.patch.object(files_tools, "MAX_COPIES_BYTES", 100):
            old = [self.put(f"{i}.txt", b"x" * 40) for i in range(4)]
            self.assertEqual(self.ids(), old[1:])
            self.assertEqual(self.put("grande.bin", b"x" * 1000), self.ids()[-1], "bigger than the ceiling and still kept")
            self.assertEqual(self.ids()[:-1], old[2:])
            last = self.put("5.txt", b"x")
            self.assertEqual(self.ids(), [*old[2:], last], "the oversized one leaves first, not the small ones")

    def test_retention_prefers_to_keep_the_last_copy_of_each_file(self):
        with mock.patch.object(files_tools, "MAX_SNAPSHOTS", 3):
            only = self.put("unico.txt", b"1")
            first = self.put("a.txt", b"1")
            second = self.put("a.txt", b"2")
            third = self.put("a.txt", b"3")
            self.assertEqual(self.ids(), [only, second, third])
            self.assertNotIn(first, self.ids())

    def test_changes_without_copy_never_push_out_real_copies(self):
        kept = self.put("a.txt", b"1")
        for _ in range(files_tools.MAX_NO_UNDO_MARKS + 5):
            self.snaps._items.append({"id": f"chg_{len(self.snaps._items)}", "no_undo": True, "path": "x", "ts": 0.0})
        self.snaps.mark_no_undo(self.ws / "b.txt", who="ia", action="edit_file")
        self.assertIn(kept, self.ids())
        self.assertEqual(len(self.ids()), files_tools.MAX_NO_UNDO_MARKS + 1)
        self.assertIn(kept, [h["id"] for h in self.snaps.history(limit=5)], "and the panel still offers it")

    def test_cleaning_old_copies_frees_disk_and_leaves_the_files_alone(self):
        for i in range(3):
            self.put("a.txt", b"%d" % i * 100)
        newest_b = self.put("b.txt", b"b" * 50)
        use = self.snaps.usage()
        self.assertEqual((use["copies"], use["bytes"], use["old"], use["old_bytes"]), (4, 350, 2, 200))
        out = self.snaps.clean_old()
        self.assertEqual((out["removed"], out["freed_bytes"], out["kept"]), (2, 200, 2))
        self.assertEqual((self.ws / "a.txt").read_bytes(), b"2" * 100)
        self.assertIn(newest_b, self.ids())
        self.assertEqual(self.snaps.usage()["old"], 0)
        self.assertTrue(self.disp.files.restore(self.ids()[0])["verified"], "the copy that stayed still undoes")

    def test_a_copy_that_cannot_be_made_stops_the_change_with_a_way_out(self):
        (self.ws / "a.txt").write_text("um", encoding="utf-8")
        real = open

        def full_disk(file, mode="r", *a, **k):
            if str(file).endswith(".bin") and "w" in mode:
                raise OSError(28, "No space left on device")
            return real(file, mode, *a, **k)
        with mock.patch.object(files_tools, "open", full_disk, create=True):
            res = self.edit("a.txt", "um", "dois")
        self.assertTrue(res["isError"])
        err = json.loads(self.text(res))
        self.assertEqual(err["error"], "undo_copy_failed")
        self.assertIn("Libere espaço", err["next_step"])
        self.assertEqual((self.ws / "a.txt").read_text(encoding="utf-8"), "um")


if __name__ == "__main__":
    unittest.main()

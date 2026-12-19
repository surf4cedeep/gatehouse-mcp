"""The approval card shows everything it asks the owner to approve, and the record says
what really happened: late decisions, refusals at shutdown and failed notices."""
import json
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from gatehouse import approvals, mcp_server, store


class GoneLink:
    """A client that closes the connection when told to."""

    def __init__(self):
        self.left = False

    def wait_for_owner(self):
        pass

    def resume(self):
        pass

    def gone(self):
        return self.left


class CardCase(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp(prefix="gh-card-"))
        self.addCleanup(shutil.rmtree, self.td, True)
        self.q = approvals.ApprovalQueue(self.td, default_timeout=10)
        self.addCleanup(self.q.deny_all)

    def ask(self, args, link=None, queue=None):
        q, out = queue or self.q, {}

        def run():
            with mock.patch.object(approvals.call_link, "current", lambda: link):
                out["res"] = q.request("claude", "overwrite_file", "sobrescrever a.txt",
                                       {"tool": "write_file", "args": args})
        th = threading.Thread(target=run)
        th.start()
        self.addCleanup(th.join, 10)
        end = time.monotonic() + 5
        while not q.pending() and time.monotonic() < end:
            time.sleep(0.005)
        return th, out, q.pending()[0]

    def events(self, name):
        log = self.td / "audit" / "audit.jsonl"
        raw = log.read_text(encoding="utf-8") if log.exists() else ""
        return [e for e in map(json.loads, raw.splitlines()) if e["event"] == name]

    def wait_events(self, name):
        """The request is visible an instant before its notice is sent."""
        end = time.monotonic() + 5
        while not self.events(name) and time.monotonic() < end:
            time.sleep(0.01)
        return self.events(name)


class TestWholeArguments(CardCase):
    def test_arguments_above_256_kib_are_readable_to_the_last_character(self):
        args = {"path": "a.txt", "content": "x" * (300 * 1024) + "\nrm -rf escondido no fim"}
        th, out, item = self.ask(args)
        d = item["details"]
        self.assertGreater(d["args_pages"], 1)
        pages = [self.q.args_page(item["id"], n) for n in range(d["args_pages"])]
        self.assertEqual(pages[0]["text"], d["args_text"])
        whole = "".join(p["text"] for p in pages)
        self.assertEqual(json.loads(whole), args, "as partes juntas são os argumentos completos")
        self.assertIn("rm -rf escondido no fim", pages[-1]["text"])
        self.assertIsNone(self.q.args_page(item["id"], d["args_pages"]))
        self.assertEqual(item["args_hash"], approvals.args_digest("write_file", args))
        self.q.decide(item["id"], approved=True, args_hash=item["args_hash"])
        th.join(5)
        self.assertTrue(out["res"][0])

    def test_a_long_request_can_be_approved_from_the_first_part(self):
        th, out, item = self.ask({"path": "a.txt", "content": "x" * (300 * 1024)})
        self.assertGreater(item["details"]["args_pages"], 1)
        self.q.decide(item["id"], approved=True, args_hash=item["args_hash"])
        th.join(5)
        self.assertTrue(out["res"][0])

    def test_the_state_carries_one_page_only(self):
        _, _, item = self.ask({"content": "y" * (1 << 20)})
        self.assertLess(len(json.dumps(item)), 2 * approvals.CARD_PAGE_CHARS)

    def test_deep_nesting_is_shown_whole_without_indentation(self):
        args = []
        for _ in range(300):
            args = [args, 1]
        with mock.patch.object(approvals, "MAX_INDENTED_CHARS", 1000):
            self.assertEqual(json.loads(approvals.card_text(args)), args)

    def test_what_cannot_be_shown_cannot_be_approved(self):
        with mock.patch.object(approvals, "MAX_INDENTED_CHARS", 50), \
                mock.patch.object(approvals, "MAX_CARD_CHARS", 50):
            th, out, item = self.ask({"content": "z" * 200})
        self.assertIn("grandes demais", item["details"]["args_blocked"])
        self.assertIn("dividir", item["details"]["args_blocked"])
        with self.assertRaises(approvals.ApprovalRefused) as cm:
            self.q.decide(item["id"], approved=True, args_hash=item["args_hash"])
        self.assertEqual(cm.exception.code, "approval_args_not_shown")
        self.assertTrue(cm.exception.next_step)
        self.assertEqual(len(self.q.pending()), 1, "continua pendente: negar ainda é possível")
        self.q.decide(item["id"], approved=False)
        th.join(5)
        self.assertFalse(out["res"][0])


class TestRecord(CardCase):
    def test_late_decision_is_never_left_as_approved(self):
        link = GoneLink()
        th, out, item = self.ask({"path": "a.txt"}, link)
        link.left = True
        res = self.q.decide(item["id"], approved=True, args_hash=item["args_hash"])
        self.assertEqual(res["status"], "late")
        th.join(5)
        self.assertFalse(out["res"][0])
        self.assertEqual([r["status"] for r in self.q.recent()], ["late"])
        ev = self.events("approval_decided_late")
        self.assertEqual([(e["result"], e["details"]["decision"], e["details"]["executed"]) for e in ev],
                         [("late", "approved", False)])
        self.assertEqual(self.events("approval_decided"), [])

    def test_client_that_leaves_in_the_instant_of_the_decision(self):
        link = GoneLink()
        link.resume = lambda: setattr(link, "left", True)
        th, out, item = self.ask({"path": "a.txt"}, link)
        self.q.decide(item["id"], approved=True, args_hash=item["args_hash"])
        th.join(5)
        self.assertFalse(out["res"][0])
        self.assertEqual(self.q.recent()[0]["status"], "late")

    def test_deny_all_is_on_the_record(self):
        th, out, item = self.ask({"path": "a.txt"})
        self.q.deny_all()
        th.join(5)
        self.assertFalse(out["res"][0])
        ev = self.events("approval_decided")
        self.assertEqual([(e["result"], e["details"]["request_id"], e["details"]["target"]) for e in ev],
                         [("denied", item["id"], "claude")])
        self.assertEqual(ev[0]["details"]["note"], "servidor encerrado")

    def test_failed_notice_is_recorded_and_the_request_stays_visible(self):
        def broken(_item):
            raise RuntimeError("bandeja fora do ar")
        self.q.on_new = broken
        _, _, item = self.ask({"path": "a.txt"})
        ev = self.wait_events("approval_notice_failed")
        self.assertEqual([(e["details"]["request_id"], e["details"]["error"]) for e in ev],
                         [(item["id"], "RuntimeError")])
        self.assertEqual([p["id"] for p in self.q.pending()], [item["id"]])

    def test_http_server_does_not_hide_a_failed_notice(self):
        def broken(_item):
            raise RuntimeError("bandeja fora do ar")
        q = approvals.ApprovalQueue(self.td, default_timeout=10, on_new=broken)
        self.addCleanup(q.deny_all)
        told = []
        disp = mcp_server.MCPDispatcher(store.Store(self.td / "home"))
        srv = mcp_server.GatehouseHTTPServer(disp, port=0, approval_queue=q)
        srv._on_approval_pending = told.append
        self.ask({"path": "a.txt"}, queue=q)
        self.assertEqual(len(self.wait_events("approval_notice_failed")), 1)
        self.assertEqual(len(told), 1, "a IA continua sendo avisada")


if __name__ == "__main__":
    unittest.main()

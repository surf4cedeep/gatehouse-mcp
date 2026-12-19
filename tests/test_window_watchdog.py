"""Tests for window geometry validation/persistence, in-process watchdog
(5 restarts / 10 min) and 1-click updater with rollback."""
import hashlib
import unittest
from pathlib import Path

from gatehouse import app, watchdog, window
from tests._util import TempHome


class WindowGeometryTests(TempHome):
    def test_clamp_enforces_minimum_960x640_and_monitor_bounds(self):
        mons = [(0, 0, 1920, 1040)]
        # Too small -> bumped to 960x640
        g = window.clamp_geometry({"x": 100, "y": 100, "w": 400, "h": 300}, mons)
        self.assertEqual((g["w"], g["h"]), (960, 640))

        # Off-screen (disconnected second monitor at x=2500) -> recentered on primary
        g2 = window.clamp_geometry({"x": 2500, "y": 200, "w": 1200, "h": 820}, mons)
        self.assertGreaterEqual(g2["x"], 0)
        self.assertLessEqual(g2["x"] + g2["w"], 1920)
        self.assertEqual((g2["w"], g2["h"]), (1200, 820))

    def test_geometry_store_persists_across_reopen(self):
        gs = window.GeometryStore(self.home)
        gs.save({"x": 120, "y": 80, "w": 1100, "h": 760})
        loaded = gs.load([(0, 0, 1920, 1040)])
        self.assertEqual(loaded, {"x": 120, "y": 80, "w": 1100, "h": 760})


class WatchdogTests(TempHome):
    def test_watchdog_gives_up_after_5_restarts_in_10_minutes(self):
        now = [1000.0]
        restarts = [0]
        gave_up_cb = [False]

        wd = watchdog.ServerWatchdog(
            self.home,
            health_fn=lambda: False,
            restart_fn=lambda: restarts.__setitem__(0, restarts[0] + 1),
            on_give_up=lambda: gave_up_cb.__setitem__(0, True),
            clock=lambda: now[0],
        )
        for i in range(5):
            now[0] += 10.0
            self.assertEqual(wd.check_once(), "restarted")
        self.assertEqual(restarts[0], 5)
        self.assertFalse(wd.gave_up)

        # 6th failure within 10 minutes -> gives up!
        now[0] += 10.0
        self.assertEqual(wd.check_once(), "gave_up")
        self.assertTrue(wd.gave_up)
        self.assertTrue(gave_up_cb[0])
        self.assertEqual(restarts[0], 5)

        raw_audit = (self.home / "audit" / "audit.jsonl").read_text(encoding="utf-8")
        self.assertIn("watchdog_gave_up", raw_audit)


class UpdaterRollbackTests(TempHome):
    def test_rejects_bad_sha256_and_rolls_back_on_failed_health(self):
        cur = self.home / "Gatehouse.exe"
        new = self.home / "Gatehouse-new.exe"
        cur.write_bytes(b"OLD_BINARY_V1")
        new.write_bytes(b"NEW_BINARY_V2")
        h_new = hashlib.sha256(b"NEW_BINARY_V2").hexdigest()

        # Wrong SHA256 rejected without touching cur
        with self.assertRaises(watchdog.UpdateError) as cm:
            watchdog.apply_update_with_rollback(cur, new, "0" * 64, health_check_fn=lambda: True)
        self.assertEqual(cm.exception.code, "hash_mismatch")
        self.assertEqual(cur.read_bytes(), b"OLD_BINARY_V1")

        # Failed healthcheck rolls back to OLD_BINARY_V1
        res_fail = watchdog.apply_update_with_rollback(
            cur, new, h_new, health_check_fn=lambda: False,
            audit_file=self.home / "audit" / "audit.jsonl")
        self.assertFalse(res_fail["ok"])
        self.assertTrue(res_fail["rolled_back"])
        self.assertEqual(cur.read_bytes(), b"OLD_BINARY_V1")

        # Healthy update succeeds
        res_ok = watchdog.apply_update_with_rollback(
            cur, new, h_new, health_check_fn=lambda: True,
            audit_file=self.home / "audit" / "audit.jsonl")
        self.assertTrue(res_ok["ok"])
        self.assertEqual(cur.read_bytes(), b"NEW_BINARY_V2")


class AppHeadlessLifecycleTests(TempHome):
    def test_start_health_and_clean_stop(self):
        a = app.GatehouseApp(home=self.home, port=0, open_window=False,
                             start_tray=False, start_network=False)
        port = a.start()
        try:
            self.assertGreater(port, 0)
            self.assertTrue(a._check_health())
        finally:
            a.stop()
        self.assertFalse(a._check_health())


if __name__ == "__main__":
    unittest.main()

"""Session harness, ablation, chaos and the flag rule."""
from __future__ import annotations

import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gatehouse import envelope, store
from gatehouse import session_benchmark as sb
from gatehouse import session_chaos as chaos

ROOT = Path(__file__).resolve().parent.parent
FIXED = ("ok", "calls", "payload_tokens", "model_tokens", "instruction_tokens", "session_tokens_est")


class SessionHarnessTest(unittest.TestCase):
    def test_same_input_gives_the_same_numbers(self):
        for kind, config in (("debug", "gh_zoom"), ("pior_caso", "gh_zoom"), ("longa", "gh_inm"), ("debug", "competente")):
            a, b = (sb.run_one(kind, config, 0)[0] for _ in range(2))
            self.assertTrue(a["ok"], a["why"])
            self.assertEqual({k: a[k] for k in FIXED}, {k: b[k] for k in FIXED}, (kind, config))

    def test_ablation_isolates_each_layer(self):
        def cost(kind, config):
            r = sb.run_one(kind, config, 1)[0]
            self.assertTrue(r["ok"], (kind, config, r["why"]))
            return r["payload_tokens"]

        self.assertLess(cost("logs", "gh_pushdown"), cost("logs", "gh_base") / 5, "pushdown is the layer that wins on logs")
        self.assertEqual(cost("logs", "gh_zoom"), cost("logs", "gh_pushdown"), "zoom adds nothing there")
        self.assertEqual(cost("refatoracao", "gh_pushdown"), cost("refatoracao", "gh_base"), "pushdown adds nothing here")
        self.assertLess(cost("refatoracao", "gh_zoom"), cost("refatoracao", "gh_pushdown"))

    def test_session_that_fails_its_oracle_is_out_of_the_economy(self):
        def row(config, seed, tokens, ok):
            return {"kind": "debug", "config": config, "seed": seed, "payload_tokens": tokens, "ok": ok}

        rows = [row("competente", 0, 100, True), row("gh_zoom", 0, 50, True),
                row("competente", 1, 100, True), row("gh_zoom", 1, 1, False)]
        self.assertEqual(sb.reductions(rows, "gh_zoom", "competente"), {"debug": [50.0]})

    def test_oracle_looks_at_the_folder_not_at_the_agent(self):
        with mock.patch.object(sb.Gatehouse, "edit", lambda *_a: True):
            self.assertFalse(sb.run_one("debug", "gh_zoom", 0)[0]["ok"])


    def test_a_same_size_edit_in_the_same_second_is_really_tested(self):
        """Python trusts cached bytecode by size and second; the CI machine is that fast."""
        label, make, play = sb.SESSIONS["debug"]
        folder = []

        def freeze():
            for p in folder[0].rglob("*.py"):
                os.utime(p, (1_700_000_000, 1_700_000_000))

        def make_frozen(rng, ws):
            folder[:] = [ws]
            goal = make(rng, ws)
            freeze()
            return goal

        real = sb.Naive.edit

        def edit_frozen(agent, path, pairs):
            done = real(agent, path, pairs)
            freeze()
            return done

        env = {k: v for k, v in os.environ.items() if k != "PYTHONDONTWRITEBYTECODE"}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(sb.Naive, "edit", edit_frozen), \
                mock.patch.dict(sb.SESSIONS, {"debug": (label, make_frozen, play)}):
            self.assertTrue(sb.run_one("debug", "competente", 0)[0]["ok"])
            self.assertNotIn("PYTHONDONTWRITEBYTECODE", os.environ, "the setting does not leak")


class ChaosTest(unittest.TestCase):
    def test_compaction_forces_the_content_to_come_back(self):
        r = chaos.run_session(12, True, "atento", events=("compact",))
        self.assertEqual((r["ok"], r["silent"]), (True, 0))

    def test_the_harness_sees_silent_stale_state(self):
        """Without the sentence this lote added to the delta, seed 12 goes wrong in silence."""
        real = envelope._native_head

        def old_head(tool, payload):
            return re.sub(r"^(Delta de \S+ \(hash \w+\)).*", r"\1.", real(tool, payload), flags=re.S)

        with mock.patch.object(envelope, "_native_head", old_head):
            self.assertGreater(chaos.run_session(12, True, "desatento")["silent"], 0)
        self.assertEqual(chaos.run_session(12, True, "desatento")["silent"], 0)

    def test_flag_rule_is_applied_as_written(self):
        def rows(on_silent=0, on_ok=24, off_ok=24, profile="desatento"):
            out = []
            for p in chaos.PROFILES:
                for flag in (True, False):
                    hit = flag and p == profile
                    out.append({"profile": p, "flag": flag, "steps": 24, "silent": on_silent if hit else 0,
                                "ok_steps": on_ok if hit else off_ok})
            return out

        self.assertTrue(chaos.decide(rows())["promote"])
        self.assertFalse(chaos.decide(rows(on_silent=1))["promote"], "one silent step is enough")
        for p in chaos.PROFILES:
            self.assertFalse(chaos.decide(rows(on_ok=23, profile=p))["promote"], "either profile vetoes")

    def test_flag_stays_off_by_default(self):
        with tempfile.TemporaryDirectory(prefix="gh-") as td:
            self.assertIsNot(store.Store(Path(td)).config.get("conditional_reread"), True)


class PublishedClaimsTest(unittest.TestCase):
    def test_85_percent_is_not_claimed_and_the_losing_comparison_is_shown(self):
        for name in ("README.md", "README.pt-BR.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"\b85 ?%", text), name)
            self.assertIn("session_benchmark", text, name)


if __name__ == "__main__":
    unittest.main()

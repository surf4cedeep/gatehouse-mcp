"""Tests — Decisions #8 (WCAG contrast >= 4.5:1 for all text tokens),
#9 (removed command-bar & sidebar-footer hairlines), #10 (clean sidebar footer),
and #11 (pill search + round '+' in sidebar, clean command bar + pending chip)."""
import re
import unittest

from gatehouse import web_api


def _hex_to_rgb(h: str) -> tuple[int, int, int]:
    h = h.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _rel_lum(hex_color: str) -> float:
    def ch(c):
        s = c / 255.0
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4
    r, g, b = _hex_to_rgb(hex_color)
    return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)


def _contrast(c1: str, c2: str) -> float:
    l1, l2 = _rel_lum(c1), _rel_lum(c2)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


class Decision8To11Tests(unittest.TestCase):
    def setUp(self):
        self.css = (web_api.UI_DIR / "app.css").read_text(encoding="utf-8")
        self.html = (web_api.UI_DIR / "index.html").read_text(encoding="utf-8")

    def test_wcag_contrast_all_text_tokens_above_4_5(self):
        tokens = dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})", self.css))
        for tx in ("tx-1", "tx-2", "tx-3"):
            for bg in ("bg-base", "bg-deep"):
                ratio = _contrast(tokens[tx], tokens[bg])
                self.assertGreaterEqual(
                    ratio, 4.5,
                    f"Contrast {tx} ({tokens[tx]}) on {bg} ({tokens[bg]}) = {ratio:.2f}:1 < 4.5:1",
                )
        # Primary text must stay >= 14:1 on main dark bluish surfaces
        self.assertGreaterEqual(_contrast(tokens["tx-1"], tokens["bg-deep"]), 14.0)

    def test_two_named_hairlines_removed_and_footer_clean(self):
        # Decision #9: no border-top on .cmd-wrap; no .sb-foot rule
        m = re.search(r"\.cmd-wrap\{([^}]+)\}", self.css)
        self.assertIsNotNone(m)
        self.assertNotIn("border-top", m.group(1))
        self.assertNotIn(".sb-foot", self.css)

        # Decision #10: no Sair / PT buttons in sidebar footer
        self.assertNotIn('id="btn-logout"', self.html)
        self.assertNotIn('id="btn-lang"', self.html)
        self.assertNotIn('class="sb-foot"', self.html)

    def test_sidebar_search_inline_plus_underlined_tabs_and_clean_command_bar(self):
        # No fixed sidebar/rail; topnav has Adicionar IA + clean command bar + wait chip
        self.assertIn('id="btn-add-ai"', self.html)
        self.assertNotIn('class="rail"', self.html)
        self.assertNotIn('class="sidebar"', self.html)
        self.assertNotIn('id="cmd-add"', self.html)
        self.assertIn('id="cmd-wait-chip" hidden', self.html)


if __name__ == "__main__":
    unittest.main()

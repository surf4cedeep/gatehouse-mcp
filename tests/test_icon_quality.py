"""Tests (Item 8): multi-resolution vector-rendered Windows ICO."""
from __future__ import annotations

import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_SIZES = {16, 24, 32, 48, 64, 128, 256}


def _parse_ico_entries(ico_path: Path) -> list[tuple[int, int, bool]]:
    data = ico_path.read_bytes()
    reserved, img_type, count = struct.unpack("<HHH", data[:6])
    assert reserved == 0 and img_type == 1
    out = []
    for i in range(count):
        base = 6 + i * 16
        bw, bh, _, _, _, _, size, offset = struct.unpack("<BBBBHHII", data[base:base + 16])
        w = 256 if bw == 0 else bw
        h = 256 if bh == 0 else bh
        blob = data[offset:offset + size]
        is_png = blob[:8] == b"\x89PNG\r\n\x1a\n"
        if is_png:
            pw, ph = struct.unpack(">II", blob[16:24])
            assert (pw, ph) == (w, h), f"PNG header {pw}x{ph} != dir {w}x{h}"
        out.append((w, h, is_png))
    return out


class IconQualityTests(unittest.TestCase):
    def test_vector_svg_source_exists(self):
        svg = (ROOT / "gatehouse" / "ui" / "icon.svg").read_text(encoding="utf-8")
        self.assertIn("<svg", svg)
        self.assertIn("#5E6BFF", svg)

    def test_both_icos_contain_all_seven_windows_resolutions_as_png(self):
        for rel in ("gatehouse/ui/icon.ico", "src-tauri/icons/icon.ico"):
            p = ROOT / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            entries = _parse_ico_entries(p)
            found = {w for (w, h, is_png) in entries if w == h and is_png}
            self.assertEqual(found, EXPECTED_SIZES, f"{rel} sizes={found}")


if __name__ == "__main__":
    unittest.main()

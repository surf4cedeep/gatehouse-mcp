"""Generate crisp multi-resolution Windows ICO (16, 24, 32, 48, 64, 128, 256 px)
directly from vector SVG using Skia/Chromium headless in a single fast pass,
with optical stroke compensation for small sizes (16 & 24 px)."""
from __future__ import annotations

import base64
import json
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EDGE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
SIZES = (16, 24, 32, 48, 64, 128, 256)
EXTRA_PNG_SIZES = (192, 512)

# Optical variant for 16px & 24px: thicker strokes, bolder keyhole, tighter margins
SVG_SMALL = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256" fill="none">
  <rect x="4" y="4" width="248" height="248" rx="60" fill="#101015" stroke="#2c2c35" stroke-width="8"/>
  <path d="M20 128C48 70 86 44 128 44s80 26 108 84c-28 58-66 84-108 84s-80-26-108-84Z"
        fill="#070708" stroke="#6d79ff" stroke-width="24" stroke-linejoin="round"/>
  <circle cx="128" cy="128" r="48" fill="#101016" stroke="#2ad0e2" stroke-width="18"/>
  <circle cx="128" cy="116" r="18" fill="#ffffff"/>
  <path d="M115 126h26l6 32h-38l6-32Z" fill="#d8dcff"/>
</svg>"""


def render_all_sizes_skia(svg_full: str, svg_small: str, tmp_dir: Path) -> dict[int, bytes]:
    """Rasterize every size directly from vector SVG via Chromium/Skia canvas in one pass."""
    b64_full = base64.b64encode(svg_full.encode("utf-8")).decode("ascii")
    b64_small = base64.b64encode(svg_small.encode("utf-8")).decode("ascii")
    all_sizes = list(SIZES) + list(EXTRA_PNG_SIZES)
    sizes_json = json.dumps(all_sizes)
    html = f"""<!doctype html><html><body><pre id="out"></pre><script>
(async () => {{
  const load = b64 => new Promise((res, rej) => {{
    const img = new Image();
    img.onload = () => res(img);
    img.onerror = rej;
    img.src = "data:image/svg+xml;base64," + b64;
  }});
  const imgFull = await load("{b64_full}");
  const imgSmall = await load("{b64_small}");
  const out = {{}};
  for (const sz of {sizes_json}) {{
    const c = document.createElement("canvas");
    c.width = sz; c.height = sz;
    const ctx = c.getContext("2d");
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(sz <= 24 ? imgSmall : imgFull, 0, 0, sz, sz);
    out[String(sz)] = c.toDataURL("image/png").split(",")[1];
  }}
  document.getElementById("out").textContent = JSON.stringify(out);
}})();
</script></body></html>"""
    f = tmp_dir / "raster.html"
    f.write_text(html, encoding="utf-8")
    r = subprocess.run([
        str(EDGE), "--headless=new", "--disable-gpu", "--no-first-run",
        "--virtual-time-budget=2000", "--dump-dom", f.as_uri(),
    ], check=True, capture_output=True, text=True, timeout=30)
    m = re.search(r'<pre id="out">(.*?)</pre>', r.stdout, re.DOTALL)
    if not m or not m.group(1).strip():
        raise RuntimeError("Edge failed to rasterize SVG icons")
    raw_map = json.loads(m.group(1))
    pngs: dict[int, bytes] = {}
    for sz in all_sizes:
        blob = base64.b64decode(raw_map[str(sz)])
        assert blob[:8] == b"\x89PNG\r\n\x1a\n"
        w, h = struct.unpack(">II", blob[16:24])
        assert (w, h) == (sz, sz), f"Expected {sz}x{sz}, got {w}x{h}"
        pngs[sz] = blob
    return pngs


def pack_ico(images: list[tuple[int, bytes]]) -> bytes:
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = []
    blobs = []
    for size, png in images:
        b = 0 if size >= 256 else size
        entries.append(struct.pack("<BBBBHHII", b, b, 0, 0, 1, 32, len(png), offset))
        blobs.append(png)
        offset += len(png)
    return header + b"".join(entries) + b"".join(blobs)


def build_comparison_sheet(pngs: dict[int, bytes], out_png: Path, tmp_dir: Path) -> None:
    def b64(sz: int) -> str:
        return "data:image/png;base64," + base64.b64encode(pngs[sz]).decode("ascii")

    html = f"""<!doctype html><html><head><style>
    body{{margin:0;padding:28px;background:#0b0b0e;color:#f0f0f5;font-family:Segoe UI,sans-serif}}
    h1{{margin:0 0 6px;font-size:20px}}
    p{{margin:0 0 22px;color:#a0a0b2;font-size:13px}}
    .row{{display:flex;gap:28px;align-items:flex-end;flex-wrap:wrap}}
    .card{{background:#16161a;border:1px solid #26262b;border-radius:14px;padding:18px;display:flex;flex-direction:column;align-items:center;gap:12px}}
    .lbl{{font-size:12px;color:#b4b4c6;font-weight:600}}
    .strip{{display:flex;gap:16px;align-items:center;padding:12px 16px;border-radius:10px}}
    .dark{{background:#070708;border:1px solid #26262b}}
    .light{{background:#eef0f4;border:1px solid #d0d4dc}}
    .px{{image-rendering:pixelated}}
    </style></head><body>
    <h1>Gatehouse — Olho-Fechadura (ICO vetorial multi-resolução)</h1>
    <p>Resoluções embutidas no icon.ico: 16, 24, 32, 48, 64, 128 e 256 px (variante óptica reforçada em 16/24 px).</p>
    <div class="row">
      <div class="card">
        <div class="strip dark"><img src="{b64(16)}" width="16" height="16"><img class="px" src="{b64(16)}" width="64" height="64"></div>
        <div class="strip light"><img src="{b64(16)}" width="16" height="16"></div>
        <div class="lbl">16 px (bandeja / barra) · 1× e 4×</div>
      </div>
      <div class="card">
        <div class="strip dark"><img src="{b64(32)}" width="32" height="32"><img class="px" src="{b64(32)}" width="64" height="64"></div>
        <div class="strip light"><img src="{b64(32)}" width="32" height="32"></div>
        <div class="lbl">32 px (Alt-Tab / lista) · 1× e 2×</div>
      </div>
      <div class="card">
        <div class="strip dark"><img src="{b64(256)}" width="256" height="256"></div>
        <div class="lbl">256 px (Explorador / app) · 1×</div>
      </div>
    </div>
    </body></html>"""
    f = tmp_dir / "compare.html"
    f.write_text(html, encoding="utf-8")
    subprocess.run([
        str(EDGE), "--headless=new", "--disable-gpu", "--no-first-run",
        "--window-size=920,470", "--virtual-time-budget=1500",
        f"--screenshot={out_png}", f.as_uri(),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)


def main() -> int:
    svg_full = (ROOT / "gatehouse" / "ui" / "icon.svg").read_text(encoding="utf-8")
    tmp = Path(tempfile.mkdtemp(prefix="gh_ico_"))
    try:
        pngs = render_all_sizes_skia(svg_full, SVG_SMALL, tmp)
        ico_bytes = pack_ico([(sz, pngs[sz]) for sz in SIZES])
        for dst in (ROOT / "gatehouse" / "ui" / "icon.ico", ROOT / "src-tauri" / "icons" / "icon.ico"):
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(ico_bytes)
        # Slim web favicon.ico (16 + 32 only, <16 KB) + crisp PNGs (32, 192, 256, 512)
        slim_ico = pack_ico([(16, pngs[16]), (32, pngs[32])])
        (ROOT / "gatehouse" / "ui" / "favicon.ico").write_bytes(slim_ico)
        (ROOT / "gatehouse" / "ui" / "favicon-32.png").write_bytes(pngs[32])
        (ROOT / "gatehouse" / "ui" / "favicon-192.png").write_bytes(pngs[192])
        (ROOT / "gatehouse" / "ui" / "icon-256.png").write_bytes(pngs[256])
        (ROOT / "gatehouse" / "ui" / "icon-512.png").write_bytes(pngs[512])

        out_dir = ROOT / "teste-zero" / "icon"
        out_dir.mkdir(parents=True, exist_ok=True)
        build_comparison_sheet(pngs, out_dir / "icon_16_32_256_comparison.png", tmp)
        print(f"ICO OK: {len(ico_bytes)} bytes, sizes={list(SIZES)}")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

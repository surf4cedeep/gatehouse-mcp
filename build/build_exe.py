"""Build Gatehouse as a single self-contained executable.

Usage:
  python build/build_exe.py                 # writes teste-zero/Gatehouse.exe
  python build/build_exe.py --core-only     # only the embedded Python core
  python build/build_exe.py --tauri-only    # only the native shell, with the core already built

Build the network sidecar first (net/): `go build -ldflags "-H=windowsgui -s -w" -o bin/gatehouse-net.exe .`

Pipeline:
  1. Check the syntax of the panel script, when node is available.
  2. Build the Python core (`gatehouse-core.exe`, embedding UI/fonts + verified `gatehouse-net.exe`)
     into `src-tauri/embedded/gatehouse-core.exe` + `.sha256`.
  3. Compile the Tauri shell in Rust, embedding `gatehouse-core.exe`.
  4. Copy ONLY the final single-file executable and print its size and SHA-256.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gatehouse import ui_budget

NET_EXE = ROOT / "net" / "bin" / "gatehouse-net.exe"
NET_SHA = ROOT / "net" / "bin" / "gatehouse-net.sha256"
UI_DIR = ROOT / "gatehouse" / "ui"
ICON = UI_DIR / "icon.ico"
DIST = ROOT / "teste-zero"
EMBED_DIR = ROOT / "src-tauri" / "embedded"
CORE_EXE = EMBED_DIR / "gatehouse-core.exe"
CORE_SHA = EMBED_DIR / "gatehouse-core.sha256"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _check_ui_script() -> None:
    node = shutil.which("node")
    if node:
        chk = subprocess.run([node, "--check", str(UI_DIR / "app.js")], capture_output=True, text=True)
        if chk.returncode != 0:
            raise RuntimeError(f"app.js falhou no node --check:\n{chk.stderr}")


def build_core() -> int:
    if not NET_EXE.exists():
        print("ERRO: net/bin/gatehouse-net.exe nao encontrado. Compile o sidecar antes, dentro de net/: "
              'go build -ldflags "-H=windowsgui -s -w" -o bin/gatehouse-net.exe .', file=sys.stderr)
        return 2
    NET_SHA.write_text(sha256_file(NET_EXE) + "\n", encoding="utf-8")
    EMBED_DIR.mkdir(parents=True, exist_ok=True)

    _check_ui_script()
    gz = ui_budget.ui_gzip_breakdown()
    print(f"UI GZIP: total={gz['total_gzip']} B / {gz['budget']} B (folga={gz['headroom']} B) "
          f"html={gz['files']['index.html']['gzip']} css={gz['files']['app.css']['gzip']} js={gz['files']['app.js']['gzip']}")

    entry = ROOT / "build" / "_entry.py"
    entry.parent.mkdir(parents=True, exist_ok=True)
    entry.write_text("import sys\nfrom gatehouse.app import main\nsys.exit(main())\n", encoding="utf-8")

    cmd = [
        "pyinstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name", "gatehouse-core",
        "--icon", str(ICON),
        "--distpath", str(EMBED_DIR),
        "--workpath", str(ROOT / "build" / "out"),
        "--specpath", str(ROOT / "build"),
        "--paths", str(ROOT),
        "--add-data", f"{UI_DIR};gatehouse/ui",
        "--add-binary", f"{NET_EXE};net",
        "--add-data", f"{NET_SHA};net",
        "--add-data", f"{ROOT / 'net' / 'LICENSE-TAILSCALE-BSD3'};net",
        str(entry),
    ]
    r = subprocess.run(cmd, cwd=str(ROOT))
    if r.returncode != 0 or not CORE_EXE.exists():
        return r.returncode or 1
    digest = sha256_file(CORE_EXE)
    CORE_SHA.write_text(digest + "\n", encoding="utf-8")
    print(f"CORE OK (embedded): {CORE_EXE} ({CORE_EXE.stat().st_size} bytes, sha256={digest})")
    return 0


def build_tauri() -> int:
    if not CORE_EXE.exists() or not CORE_SHA.exists():
        print("ERRO: src-tauri/embedded/gatehouse-core.exe nao encontrado. Rode build_core primeiro.", file=sys.stderr)
        return 2
    cargo = Path.home() / ".cargo" / "bin" / "cargo.exe"
    if not cargo.exists():
        cargo = Path(shutil.which("cargo") or "cargo")
    env = os.environ.copy()
    env["PATH"] = str(Path.home() / ".cargo" / "bin") + os.pathsep + env.get("PATH", "")
    r = subprocess.run([str(cargo), "build", "--release"], cwd=str(ROOT / "src-tauri"), env=env)
    if r.returncode != 0:
        return r.returncode
    built = ROOT / "src-tauri" / "target" / "release" / "gatehouse.exe"
    if not built.exists():
        print("ERRO: gatehouse.exe Tauri nao foi gerado.", file=sys.stderr)
        return 1
    DIST.mkdir(parents=True, exist_ok=True)
    stale_core = DIST / "gatehouse-core.exe"
    if stale_core.exists():
        stale_core.unlink()
    out_exe = DIST / "Gatehouse.exe"
    shutil.copy2(built, out_exe)
    print(f"SINGLE-EXE OK: {out_exe} ({out_exe.stat().st_size} bytes, sha256={sha256_file(out_exe)})")
    return 0


def main() -> int:
    args = sys.argv[1:]
    rc = 0
    if "--tauri-only" not in args:
        rc = build_core()
    if rc == 0 and "--core-only" not in args:
        rc = build_tauri()
    return rc


if __name__ == "__main__":
    raise SystemExit(main())

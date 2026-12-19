"""Offline release signer. Run ONLY on the owner's machine.

Reads the private Ed25519 seed from a file that is never committed (default:
.secrets/gatehouse-release-ed25519.seed, git-ignored) and writes the signed
manifest JSON for GitHub Releases.

    python build/sign_release.py --exe teste-zero/Gatehouse.exe --version 1.0.1 \
        --url https://github.com/surf4cedeep/gatehouse-mcp/releases/download/v1.0.1/Gatehouse.exe \
        --out teste-zero/gatehouse-manifest.json

The seed file holds 64 hex characters (32 bytes). Keep a copy offline; whoever
holds it can publish updates that every installed Gatehouse will accept.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gatehouse import crypto_stdlib, updater  # noqa: E402

DEFAULT_KEY = ROOT / ".secrets" / "gatehouse-release-ed25519.seed"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Sign a Gatehouse release manifest")
    ap.add_argument("--exe", required=True, help="release binary to sign")
    ap.add_argument("--version", required=True)
    ap.add_argument("--url", required=True, help="HTTPS download URL of the binary")
    ap.add_argument("--profile", default="core", choices=("core",))
    ap.add_argument("--days", type=int, default=updater.DEFAULT_MANIFEST_VALIDITY_DAYS,
                    help="validity window in days (the manifest expires after it)")
    ap.add_argument("--expires", type=int, default=None, help="explicit expiry (unix seconds)")
    ap.add_argument("--notes", default="")
    ap.add_argument("--key-file", default=str(DEFAULT_KEY))
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)

    key_path = Path(a.key_file)
    if not key_path.is_file():
        print(f"Chave privada não encontrada em {key_path}. Copie o arquivo .seed do seu cofre offline.")
        return 2
    seed = bytes.fromhex(key_path.read_text(encoding="utf-8").strip())
    pub = crypto_stdlib.ed25519_public_from_seed(seed).hex()
    if pub != updater.EMBEDDED_PUBLIC_KEY_HEX:
        print("Esta chave privada não corresponde à chave pública embutida no app. Nada foi assinado.")
        return 3
    if not a.url.startswith("https://") and "127.0.0.1" not in a.url:
        print("O endereço do pacote precisa ser HTTPS.")
        return 4

    data = Path(a.exe).read_bytes()
    man = updater.sign_manifest(
        seed, version=a.version, url=a.url, sha256_hex=hashlib.sha256(data).hexdigest(),
        size=len(data), profile=a.profile, notes=a.notes, expires=a.expires, valid_days=a.days,
    )
    assert updater.verify_manifest_signature(man, expected_profile=a.profile)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(man, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Manifesto assinado: {out} (expira em {man['expires']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

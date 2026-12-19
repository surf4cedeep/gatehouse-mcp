"""Signed updater for Gatehouse.

- Source: GitHub Releases manifest JSON (zero fixed infra cost); URL is purely
  configurable via config.json (`updater.manifest_url`) or GATEHOUSE_UPDATE_URL,
  so tests and private-repo staging run against a local HTTP server with the
  exact same manifest format.
- Mandatory Ed25519 signature (RFC 8032, pure stdlib) + SHA-256 verification.
  Public key is embedded below; private key is NEVER committed or shipped.
- Runs ONLY while the app is open (once on open + manual button; never starts
  anything when closed).
- Never applies without explicit owner confirmation.
- Blocks downgrades (remote version < current version is ignored).
- Automatic backup of current binary + first-boot health self-test + automatic
  rollback with plain-language notice on failure.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

from . import __version__, audit, crypto_stdlib, profile as profile_mod

# Single configurable repository URL.
GITHUB_REPO_URL = "https://github.com/surf4cedeep/gatehouse-mcp"

# Default GitHub Releases manifest URL (configurable without code changes).
DEFAULT_MANIFEST_URL = (
    f"{GITHUB_REPO_URL}/releases/latest/download/gatehouse-manifest.json"
)


def github_target_url(kind: str) -> str | None:
    """Resolve a GitHub UI action ('repo', 'releases', 'issues') from GITHUB_REPO_URL."""
    base = GITHUB_REPO_URL.rstrip("/")
    return {
        "repo": base,
        "releases": f"{base}/releases",
        "issues": f"{base}/issues/new",
    }.get(str(kind or "").strip().lower())

# Official Gatehouse release Ed25519 public key (32 bytes hex).
# A real prime-order-subgroup point (validated at Updater start-up). The matching
# private seed is held offline by the owner and NEVER stored in this repo.
# The Rust shell embeds the very same key (src-tauri/src/update_verify.rs); a test
# keeps both in sync.
EMBEDDED_PUBLIC_KEY_HEX = (
    "3aef89f5306457f4d9db38a6c6afe24b549e532ac03cd842a2ea37d0e9c75710"
)

MAX_MANIFEST_BYTES = 128 * 1024
MAX_PACKAGE_BYTES = 250 * 1024 * 1024  # 250 MB safety cap
DEFAULT_MANIFEST_VALIDITY_DAYS = 30
MAX_MANIFEST_VALIDITY_DAYS = 400


class UpdaterError(Exception):
    def __init__(self, code: str, message: str, next_step: str = ""):
        super().__init__(message)
        self.code = code
        self.message = message
        self.next_step = next_step

    def to_dict(self) -> dict:
        return {
            "ok": False,
            "code": self.code,
            "message": self.message,
            "next_step": self.next_step,
        }


NO_RELEASE = "Nenhuma atualização disponível no momento."


class NoReleaseYet(UpdaterError):
    """The update address answered that no release manifest is published."""


def parse_semver(ver: str) -> tuple[int, int, int]:
    """Parse 'v0.2.0' or '0.2.0-rc1' into (major, minor, patch)."""
    m = re.match(r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?", str(ver or ""))
    if not m:
        raise UpdaterError(
            "GH-UPD-01",
            f"Versão inválida no arquivo de atualização ({ver!r}).",
            "Tente verificar novamente mais tarde.",
        )
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


def canonical_signing_payload(version: str, sha256_hex: str, size: int, profile: str, expires: int) -> bytes:
    """Canonical bytes signed with Ed25519 for a release package.

    Profile and expiry are part of the signed bytes: a manifest cannot be moved to
    another edition, and an old manifest cannot be replayed after it expires.
    The Rust shell rebuilds exactly these bytes before applying a staged update.
    """
    prof = str(profile or "").strip().lower()
    return (
        f"gatehouse-update-v3:{prof}:{str(version).strip()}:"
        f"{str(sha256_hex).strip().lower()}:{int(size)}:{int(expires)}"
    ).encode("utf-8")


def validate_public_key_hex(public_key_hex: str) -> None:
    """Refuse (guided) any update key that is not a valid prime-order Ed25519 point."""
    try:
        raw = bytes.fromhex(str(public_key_hex or "").strip())
    except ValueError:
        raw = b""
    if not crypto_stdlib.ed25519_public_key_is_valid(raw):
        raise UpdaterError(
            "GH-UPD-08",
            "A chave que confere as atualizações oficiais está inválida nesta cópia do Gatehouse.",
            "Nada será baixado nem instalado. Baixe o Gatehouse de novo pela página oficial de "
            "lançamentos no GitHub e substitua este arquivo.",
        )


def sign_manifest(
    private_seed: bytes,
    *,
    version: str,
    url: str,
    sha256_hex: str,
    size: int,
    profile: str | None = None,
    notes: str = "",
    published_at: str = "",
    expires: int | None = None,
    valid_days: int = DEFAULT_MANIFEST_VALIDITY_DAYS,
) -> dict:
    """Release helper (offline signing tool & tests). Never called by the shipped app."""
    prof = profile_mod.normalize_profile(profile) if profile is not None else profile_mod.current_profile()
    exp = int(expires) if expires is not None else int(time.time()) + int(valid_days) * 86400
    payload = canonical_signing_payload(version, sha256_hex, size, prof, exp)
    sig = crypto_stdlib.ed25519_sign(private_seed, payload).hex()
    return {
        "format": 3,
        "profile": prof,
        "version": str(version).strip(),
        "url": str(url).strip(),
        "sha256": str(sha256_hex).strip().lower(),
        "size": int(size),
        "expires": exp,
        "signature": sig,
        "notes": str(notes or "").strip(),
        "published_at": published_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def verify_manifest_signature(
    manifest: dict,
    public_key_hex: str = EMBEDDED_PUBLIC_KEY_HEX,
    *,
    expected_profile: str | None = None,
) -> bool:
    """Verify the Ed25519 signature over profile, version, hash, size and expiry."""
    try:
        version = str(manifest.get("version") or "").strip()
        sha256_hex = str(manifest.get("sha256") or "").strip().lower()
        size = int(manifest.get("size") or 0)
        expires = int(manifest.get("expires") or 0)
        sig_hex = str(manifest.get("signature") or "").strip().lower()
        prof = str(manifest.get("profile") or "").strip().lower()
        if not prof or (expected_profile and prof != expected_profile.strip().lower()):
            return False
        if not version or len(sha256_hex) != 64 or size <= 0 or expires <= 0 or len(sig_hex) != 128:
            return False
        pub = bytes.fromhex(public_key_hex)
        sig = bytes.fromhex(sig_hex)
    except (ValueError, TypeError):
        return False
    if not crypto_stdlib.ed25519_public_key_is_valid(pub):
        return False
    payload = canonical_signing_payload(version, sha256_hex, size, prof, expires)
    return crypto_stdlib.ed25519_verify(pub, payload, sig)


def manifest_expired(manifest: dict, now: float) -> bool:
    try:
        exp = int(manifest.get("expires") or 0)
    except (TypeError, ValueError):
        return True
    return exp <= 0 or exp <= int(now) or exp > int(now) + MAX_MANIFEST_VALIDITY_DAYS * 86400


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _atomic_write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _allowed_url(url: str) -> bool:
    try:
        u = urllib.parse.urlparse(url)
    except ValueError:
        return False
    if u.scheme == "https":
        return bool(u.netloc)
    if u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1"):
        return True
    return False


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only when the new address is HTTPS.

    GitHub release downloads redirect HTTPS -> HTTPS (allowed). Any redirect to
    plain HTTP — even from a local test server — is refused with a guided error.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            scheme = urllib.parse.urlparse(newurl).scheme.lower()
        except ValueError:
            scheme = ""
        if scheme != "https":
            raise UpdaterError(
                "GH-UPD-10",
                "O servidor de atualização tentou desviar o download para um endereço sem proteção (HTTP).",
                "Nada foi baixado. Tente de novo mais tarde; se repetir, baixe pela página oficial de lançamentos.",
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnlyRedirectHandler())


def _urlopen(req, timeout: float):
    return _OPENER.open(req, timeout=timeout)


class DisabledUpdater:
    """Stand-in used when the embedded key fails validation: every action returns the guided error."""

    def __init__(self, error: "UpdaterError", *, current_version: str = __version__):
        self.error = error
        self.current_version = current_version
        self.profile = profile_mod.current_profile()

    def status(self, config: dict | None = None) -> dict:
        return {
            "current_version": self.current_version,
            "profile": self.profile,
            "manifest_url": "",
            "last_checked_ts": 0,
            "update_available": False,
            "latest_version": "",
            "notes": "",
            "status": "error",
            "pending_restart": False,
            "pending_version": "",
            "last_error": self.error.to_dict(),
            "last_rollback_notice": "",
        }

    def check(self, *_a, **_k):
        raise self.error

    def download_and_stage(self, *_a, **_k):
        raise self.error

    def apply_staged(self, *_a, **_k):
        raise self.error


class Updater:
    """Manages signed update checks, downloads, staging, first-boot self-test, and rollback."""

    def __init__(
        self,
        home: Path,
        *,
        current_version: str = __version__,
        profile: str | None = None,
        manifest_url: str | None = None,
        public_key_hex: str = EMBEDDED_PUBLIC_KEY_HEX,
        audit_file: Path | None = None,
        now_fn: Callable[[], float] | None = None,
    ):
        # Refuse at start-up (guided) when the verifying key is not a real
        # prime-order Ed25519 point — otherwise no signed update could ever pass.
        validate_public_key_hex(public_key_hex)
        self._now = now_fn or time.time
        self.home = Path(home)
        self.updates_dir = self.home / "updates"
        self.rollback_dir = self.updates_dir / "rollback"
        self.state_path = self.updates_dir / "state.json"
        self.pending_path = self.updates_dir / "pending_update.json"
        self.current_version = current_version
        self.profile = profile_mod.normalize_profile(profile) if profile is not None else profile_mod.current_profile()
        self._explicit_url = manifest_url
        self.public_key_hex = public_key_hex
        self.audit_file = audit_file or (self.home / "audit" / "audit.jsonl")
        self._state = self._load_state()

    @staticmethod
    def _expired_error() -> UpdaterError:
        return UpdaterError(
            "GH-UPD-09",
            "O aviso de atualização encontrado expirou e não vale mais.",
            "Nada foi baixado nem alterado. Verifique atualizações de novo mais tarde.",
        )

    def get_manifest_url(self, config: dict | None = None) -> str:
        if self._explicit_url:
            return self._explicit_url
        env_url = os.environ.get("GATEHOUSE_UPDATE_URL", "").strip()
        if env_url:
            return env_url
        cfg_url = str(((config or {}).get("updater") or {}).get("manifest_url") or "").strip()
        return cfg_url or DEFAULT_MANIFEST_URL

    def _load_state(self) -> dict:
        if self.state_path.exists():
            try:
                data = json.loads(self.state_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except (OSError, ValueError):
                pass
        return {
            "last_checked_ts": 0,
            "update_available": False,
            "latest_version": "",
            "notes": "",
            "manifest": None,
            "status": "idle",
            "last_error": None,
            "last_rollback_notice": "",
        }

    def _save_state(self) -> None:
        _atomic_write_json(self.state_path, self._state)

    def status(self, config: dict | None = None) -> dict:
        pending = self._load_pending()
        st = dict(self._state)
        if pending and pending.get("state") == "rejected":
            # The Rust shell re-verified the staged package before applying and refused it.
            st["status"] = "rejected"
            st["last_error"] = {
                "ok": False,
                "code": "GH-UPD-02",
                "message": "A atualização preparada não passou na verificação final e não foi instalada"
                + (f" ({pending.get('reject_reason')})." if pending.get("reject_reason") else "."),
                "next_step": "Nada foi alterado. Verifique atualizações de novo para baixar uma cópia oficial.",
            }
        return {
            "current_version": self.current_version,
            "profile": self.profile,
            "manifest_url": self.get_manifest_url(config),
            "last_checked_ts": st.get("last_checked_ts") or 0,
            "update_available": bool(st.get("update_available")),
            "latest_version": st.get("latest_version") or "",
            "notes": st.get("notes") or "",
            "status": st.get("status") or "idle",
            "pending_restart": bool(pending and pending.get("state") == "staged"),
            "pending_version": (pending or {}).get("to_version", ""),
            "last_error": st.get("last_error"),
            "last_rollback_notice": st.get("last_rollback_notice") or "",
        }

    def _load_pending(self) -> dict | None:
        if not self.pending_path.exists():
            return None
        try:
            data = json.loads(self.pending_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def _fetch_json(self, url: str, timeout: float = 8.0) -> dict:
        if not _allowed_url(url):
            raise UpdaterError(
                "GH-UPD-01",
                "Endereço de atualização não permitido.",
                "Use um endereço HTTPS oficial (ou servidor local em testes).",
            )
        req = urllib.request.Request(
            url,
            headers={"User-Agent": f"Gatehouse/{self.current_version}", "Accept": "application/json"},
            method="GET",
        )
        try:
            with _urlopen(req, timeout=timeout) as resp:
                raw = resp.read(MAX_MANIFEST_BYTES + 1)
                if len(raw) > MAX_MANIFEST_BYTES:
                    raise UpdaterError(
                        "GH-UPD-01",
                        "Resposta de atualização maior que o esperado.",
                        "Tente novamente mais tarde.",
                    )
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    raise UpdaterError("GH-UPD-01", "Formato de atualização inválido.", "Tente novamente mais tarde.")
                return data
        except UpdaterError:
            raise
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise NoReleaseYet("GH-UPD-01", NO_RELEASE) from exc
            raise UpdaterError(
                "GH-UPD-01",
                f"Não foi possível consultar atualizações agora (HTTP {exc.code}).",
                "Verifique sua conexão com a internet e tente de novo.",
            ) from exc
        except Exception as exc:
            raise UpdaterError(
                "GH-UPD-01",
                "Não foi possível alcançar o servidor de atualizações.",
                "Verifique sua conexão com a internet e tente novamente.",
            ) from exc

    def check(self, config: dict | None = None, *, timeout: float = 8.0) -> dict:
        """Read-only check for a newer signed release. Never downloads or applies anything."""
        url = self.get_manifest_url(config)
        now = round(time.time(), 3)
        try:
            manifest = self._fetch_json(url, timeout=timeout)
        except NoReleaseYet:
            # No manifest published is an answer, not a failure: nothing to fix, nothing in red.
            self._state.update({
                "last_checked_ts": now,
                "update_available": False,
                "latest_version": "",
                "notes": "",
                "manifest": None,
                "status": "no_release",
                "last_error": None,
            })
            self._save_state()
            audit.record("update_check_ok", who="owner", file=self.audit_file, available=False, version="")
            return {**self.status(config), "message": NO_RELEASE}
        except UpdaterError as err:
            self._state["last_checked_ts"] = now
            self._state["status"] = "error"
            self._state["last_error"] = err.to_dict()
            self._save_state()
            audit.record("update_check_failed", who="owner", file=self.audit_file, code=err.code, url=url)
            raise

        # A package of another build is refused before anything is downloaded.
        remote_profile = str(manifest.get("profile") or "").strip().lower()
        if remote_profile and remote_profile != self.profile:
            err = UpdaterError(
                "GH-UPD-07",
                f"Este pacote é da edição '{remote_profile}' e não pode ser instalado nesta edição ('{self.profile}').",
                "Nada foi baixado ou alterado. Use uma atualização compatível com a sua edição do Gatehouse.",
            )
            self._state.update({
                "last_checked_ts": now,
                "update_available": False,
                "status": "rejected",
                "last_error": err.to_dict(),
                "manifest": None,
            })
            self._save_state()
            audit.record(
                "update_profile_rejected",
                who="owner",
                file=self.audit_file,
                expected_profile=self.profile,
                remote_profile=remote_profile,
            )
            raise err

        # Validate version before anything else
        remote_ver = str(manifest.get("version") or "").strip()
        remote_t = parse_semver(remote_ver)
        cur_t = parse_semver(self.current_version)

        # Downgrade check (Item 8): remote < current is strictly ignored
        if remote_t < cur_t:
            self._state.update({
                "last_checked_ts": now,
                "update_available": False,
                "latest_version": self.current_version,
                "notes": "",
                "manifest": None,
                "status": "up_to_date",
                "last_error": None,
            })
            self._save_state()
            audit.record(
                "update_downgrade_ignored",
                who="owner",
                file=self.audit_file,
                current=self.current_version,
                remote=remote_ver,
            )
            res = self.status(config)
            res["downgrade_ignored"] = True
            return res

        if remote_t == cur_t:
            self._state.update({
                "last_checked_ts": now,
                "update_available": False,
                "latest_version": remote_ver,
                "notes": "",
                "manifest": None,
                "status": "up_to_date",
                "last_error": None,
            })
            self._save_state()
            audit.record("update_check_ok", who="owner", file=self.audit_file, available=False, version=remote_ver)
            return self.status(config)

        # Newer version found: verify signature & profile right away
        if not str(manifest.get("signature") or "").strip():
            err = UpdaterError(
                "GH-UPD-02",
                "A atualização encontrada não tem assinatura oficial válida.",
                "Nada foi baixado ou alterado. Aguarde uma versão oficial verificada.",
            )
            self._state.update({
                "last_checked_ts": now,
                "update_available": False,
                "status": "rejected",
                "last_error": err.to_dict(),
                "manifest": None,
            })
            self._save_state()
            audit.record("update_signature_rejected", who="owner", file=self.audit_file, version=remote_ver)
            raise err
        if not remote_profile:
            err = UpdaterError(
                "GH-UPD-07",
                "A atualização encontrada não informa a edição compatível.",
                "Nada foi baixado ou alterado. Use uma atualização oficial compatível.",
            )
            self._state.update({
                "last_checked_ts": now,
                "update_available": False,
                "status": "rejected",
                "last_error": err.to_dict(),
                "manifest": None,
            })
            self._save_state()
            audit.record("update_profile_rejected", who="owner", file=self.audit_file, expected_profile=self.profile, remote_profile="")
            raise err
        if not verify_manifest_signature(manifest, self.public_key_hex, expected_profile=self.profile):
            err = UpdaterError(
                "GH-UPD-02",
                "A atualização encontrada não tem assinatura oficial válida.",
                "Nada foi baixado ou alterado. Aguarde uma versão oficial verificada.",
            )
            self._state.update({
                "last_checked_ts": now,
                "update_available": False,
                "status": "rejected",
                "last_error": err.to_dict(),
                "manifest": None,
            })
            self._save_state()
            audit.record("update_signature_rejected", who="owner", file=self.audit_file, version=remote_ver)
            raise err
        if manifest_expired(manifest, self._now()):
            err = self._expired_error()
            self._state.update({
                "last_checked_ts": now,
                "update_available": False,
                "status": "rejected",
                "last_error": err.to_dict(),
                "manifest": None,
            })
            self._save_state()
            audit.record("update_manifest_expired", who="owner", file=self.audit_file, version=remote_ver)
            raise err

        pkg_url = str(manifest.get("url") or "").strip()
        if not _allowed_url(pkg_url):
            err = UpdaterError(
                "GH-UPD-01",
                "O endereço do pacote de atualização não é seguro.",
                "Nada foi baixado. Tente novamente mais tarde.",
            )
            self._state["last_error"] = err.to_dict()
            self._save_state()
            raise err

        self._state.update({
            "last_checked_ts": now,
            "update_available": True,
            "latest_version": remote_ver,
            "notes": str(manifest.get("notes") or "").strip()[:800],
            "manifest": manifest,
            "status": "available",
            "last_error": None,
        })
        self._save_state()
        audit.record("update_check_ok", who="owner", file=self.audit_file, available=True, version=remote_ver)
        return self.status(config)

    def download_and_stage(
        self,
        *,
        confirmed: bool = False,
        target_exe: Path | None = None,
        config: dict | None = None,
        timeout: float = 30.0,
    ) -> dict:
        """Download verified update to .gatehouse/updates, back up current binary, and stage for restart."""
        if not confirmed:
            raise UpdaterError(
                "GH-UPD-05",
                "A atualização só acontece com a sua confirmação.",
                "Confirme que deseja atualizar antes de continuar.",
            )

        manifest = self._state.get("manifest")
        if not manifest:
            self.check(config)
            manifest = self._state.get("manifest")
        if not manifest or not self._state.get("update_available"):
            raise UpdaterError(
                "GH-UPD-04",
                "Nenhuma atualização nova disponível para instalar.",
                "Você já está na versão mais recente.",
            )

        remote_ver = str(manifest.get("version") or "").strip()
        if parse_semver(remote_ver) <= parse_semver(self.current_version):
            raise UpdaterError(
                "GH-UPD-04",
                "Versão informada não é mais nova que a instalada.",
                "Nenhuma alteração foi feita.",
            )

        # Re-verify profile & signature before downloading
        remote_profile = str(manifest.get("profile") or "").strip().lower()
        if remote_profile != self.profile:
            audit.record("update_profile_rejected", who="owner", file=self.audit_file, expected_profile=self.profile, remote_profile=remote_profile)
            raise UpdaterError(
                "GH-UPD-07",
                f"Este pacote é da edição '{remote_profile or 'desconhecida'}' e não corresponde à edição '{self.profile}'.",
                "Nada foi alterado. Use uma atualização compatível com a sua edição.",
            )
        if not verify_manifest_signature(manifest, self.public_key_hex, expected_profile=self.profile):
            audit.record("update_signature_rejected", who="owner", file=self.audit_file, version=remote_ver)
            raise UpdaterError(
                "GH-UPD-02",
                "A assinatura oficial da atualização é inválida.",
                "Nada foi alterado. Aguarde uma versão oficial verificada.",
            )
        if manifest_expired(manifest, self._now()):
            raise self._expired_error()

        pkg_url = str(manifest.get("url") or "").strip()
        expected_sha = str(manifest.get("sha256") or "").strip().lower()
        expected_size = int(manifest.get("size") or 0)
        if not _allowed_url(pkg_url):
            raise UpdaterError("GH-UPD-01", "Endereço de download não permitido.", "Tente novamente mais tarde.")

        self.updates_dir.mkdir(parents=True, exist_ok=True)
        self.rollback_dir.mkdir(parents=True, exist_ok=True)
        safe_ver = re.sub(r"[^0-9A-Za-z._-]", "_", remote_ver)
        part_path = self.updates_dir / f"Gatehouse-{safe_ver}.exe.part"
        staged_path = self.updates_dir / f"Gatehouse-{safe_ver}.exe"

        # Stream download to .part
        req = urllib.request.Request(pkg_url, headers={"User-Agent": f"Gatehouse/{self.current_version}"})
        h = hashlib.sha256()
        total = 0
        try:
            with _urlopen(req, timeout=timeout) as resp, open(part_path, "wb") as out_f:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_PACKAGE_BYTES:
                        raise UpdaterError(
                            "GH-UPD-03",
                            "O pacote de atualização excedeu o limite seguro de tamanho.",
                            "Nada foi aplicado. Tente novamente mais tarde.",
                        )
                    h.update(chunk)
                    out_f.write(chunk)
        except UpdaterError:
            part_path.unlink(missing_ok=True)
            raise
        except Exception as exc:
            part_path.unlink(missing_ok=True)
            raise UpdaterError(
                "GH-UPD-01",
                "Falha ao baixar a atualização.",
                "Verifique sua conexão e tente baixar novamente.",
            ) from exc

        actual_sha = h.hexdigest().lower()
        if actual_sha != expected_sha or total != expected_size:
            part_path.unlink(missing_ok=True)
            audit.record(
                "update_hash_rejected",
                who="owner",
                file=self.audit_file,
                version=remote_ver,
                expected_sha=expected_sha[:12],
                actual_sha=actual_sha[:12],
                expected_size=expected_size,
                actual_size=total,
            )
            raise UpdaterError(
                "GH-UPD-03",
                "O arquivo baixado não passou na verificação de integridade.",
                "Nada foi aplicado. Tente baixar novamente mais tarde.",
            )

        # Re-verify Ed25519 signature specifically against the measured (actual_sha, total, profile)
        if not verify_manifest_signature(
            {"version": remote_ver, "profile": self.profile, "sha256": actual_sha, "size": total,
             "expires": manifest.get("expires"), "signature": manifest.get("signature")},
            self.public_key_hex,
            expected_profile=self.profile,
        ):
            part_path.unlink(missing_ok=True)
            raise UpdaterError(
                "GH-UPD-02",
                "A assinatura não confere com o arquivo baixado.",
                "Nada foi aplicado.",
            )

        os.replace(part_path, staged_path)

        # Automatic backup of current executable before applying
        backup_path: Path | None = None
        if target_exe is not None and Path(target_exe).exists():
            backup_path = self.rollback_dir / f"Gatehouse-{self.current_version}.exe"
            shutil.copy2(target_exe, backup_path)

        pending = {
            "state": "staged",
            "profile": self.profile,
            "from_version": self.current_version,
            "to_version": remote_ver,
            "target_exe": str(target_exe) if target_exe else "",
            "staged_exe": str(staged_path),
            "staged_sha256": actual_sha,
            "staged_size": total,
            "expires": int(manifest.get("expires") or 0),
            "signature": str(manifest.get("signature") or ""),
            "backup_exe": str(backup_path) if backup_path else "",
            "staged_ts": round(time.time(), 3),
        }
        _atomic_write_json(self.pending_path, pending)
        self._state["status"] = "staged"
        self._state["last_error"] = None
        self._save_state()
        audit.record(
            "update_staged",
            who="owner",
            file=self.audit_file,
            from_version=self.current_version,
            to_version=remote_ver,
            sha256=actual_sha[:16],
        )
        return {
            "ok": True,
            "staged": True,
            "to_version": remote_ver,
            "staged_exe": str(staged_path),
            "backup_exe": str(backup_path) if backup_path else "",
            "message": f"Versão {remote_ver} pronta. Reinicie o Gatehouse para concluir a atualização.",
        }

    def apply_staged(self, *, health_check_fn: Callable[[], bool] | None = None) -> dict:
        """Apply a staged update onto target_exe, then verify boot health or roll back automatically."""
        pending = self._load_pending()
        if not pending or pending.get("state") != "staged":
            return {"ok": False, "applied": False, "code": "GH-UPD-04", "message": "Nenhuma atualização aguardando reinício."}

        target = Path(pending["target_exe"]) if pending.get("target_exe") else None
        staged = Path(pending["staged_exe"]) if pending.get("staged_exe") else None
        backup = Path(pending["backup_exe"]) if pending.get("backup_exe") else None
        if not target or not staged or not staged.exists():
            raise UpdaterError(
                "GH-UPD-03",
                "Arquivo preparado para atualização não foi encontrado.",
                "Verifique atualizações novamente para baixar de novo.",
            )

        # Re-verify profile, hash and signature immediately prior to replacing target binary
        staged_prof = str(pending.get("profile") or "").strip().lower()
        if staged_prof and staged_prof != self.profile:
            raise UpdaterError(
                "GH-UPD-07",
                f"Pacote preparado é da edição '{staged_prof}' e não corresponde à edição '{self.profile}'.",
                "Nada foi alterado.",
            )
        # Downgrade is blocked at apply time too (never trust pending_update.json).
        try:
            if parse_semver(str(pending.get("to_version") or "")) <= parse_semver(self.current_version):
                raise UpdaterError(
                    "GH-UPD-04",
                    "A versão preparada não é mais nova que a instalada.",
                    "Nada foi alterado. Verifique atualizações novamente.",
                )
        except UpdaterError:
            audit.record("update_downgrade_blocked_at_apply", who="system", file=self.audit_file,
                         current=self.current_version, staged=str(pending.get("to_version") or ""))
            raise
        if manifest_expired({"expires": pending.get("expires")}, self._now()):
            raise self._expired_error()
        actual_sha = _sha256_file(staged)
        actual_size = staged.stat().st_size
        if actual_sha != pending.get("staged_sha256") or not verify_manifest_signature(
            {
                "version": pending.get("to_version"),
                "profile": self.profile,
                "sha256": actual_sha,
                "size": actual_size,
                "expires": pending.get("expires"),
                "signature": pending.get("signature"),
            },
            self.public_key_hex,
            expected_profile=self.profile,
        ):
            raise UpdaterError(
                "GH-UPD-02",
                "A verificação de segurança antes de aplicar falhou.",
                "Nada foi alterado. Baixe a atualização novamente.",
            )

        # Ensure backup exists
        if backup is None or not backup.exists():
            self.rollback_dir.mkdir(parents=True, exist_ok=True)
            backup = self.rollback_dir / f"Gatehouse-{pending.get('from_version', self.current_version)}.exe"
            if target.exists():
                shutil.copy2(target, backup)
            pending["backup_exe"] = str(backup)

        # Replace binary atomically
        tmp_new = target.with_suffix(".new.tmp")
        shutil.copy2(staged, tmp_new)
        os.replace(tmp_new, target)
        pending["state"] = "verifying"
        pending["applied_ts"] = round(time.time(), 3)
        _atomic_write_json(self.pending_path, pending)

        if health_check_fn is not None:
            return self.verify_boot_health(health_check_fn)
        return {"ok": True, "state": "verifying", "to_version": pending.get("to_version")}

    def verify_boot_health(self, health_check_fn: Callable[[], bool]) -> dict:
        """Run on first boot after an update. Failed health check triggers automatic rollback."""
        pending = self._load_pending()
        if not pending or pending.get("state") != "verifying":
            return {"ok": True, "checked": False}

        healthy = False
        try:
            healthy = bool(health_check_fn())
        except Exception:
            healthy = False

        if healthy:
            to_ver = pending.get("to_version", "")
            self.pending_path.unlink(missing_ok=True)
            self._state.update({
                "update_available": False,
                "status": "applied",
                "last_error": None,
                "last_rollback_notice": "",
            })
            self._save_state()
            audit.record("update_applied", who="system", file=self.audit_file, version=to_ver)
            return {"ok": True, "checked": True, "rolled_back": False, "version": to_ver}

        # Rollback automatically to backup_exe
        target = Path(pending["target_exe"]) if pending.get("target_exe") else None
        backup = Path(pending["backup_exe"]) if pending.get("backup_exe") else None
        restored = False
        if target and backup and backup.exists():
            tmp_rb = target.with_suffix(".rb.tmp")
            shutil.copy2(backup, tmp_rb)
            os.replace(tmp_rb, target)
            restored = True

        from_ver = pending.get("from_version", self.current_version)
        to_ver = pending.get("to_version", "")
        notice = (
            f"A atualização para {to_ver} não passou na verificação ao iniciar. "
            f"Voltamos automaticamente para a versão {from_ver} com segurança."
        )
        pending["state"] = "rolled_back"
        pending["rolled_back_ts"] = round(time.time(), 3)
        _atomic_write_json(self.pending_path, pending)
        self._state.update({
            "update_available": False,
            "status": "rolled_back",
            "last_rollback_notice": notice,
            "last_error": {
                "ok": False,
                "code": "GH-UPD-06",
                "message": notice,
                "next_step": "Seus dados foram preservados. Tente atualizar novamente em uma versão futura.",
            },
        })
        self._save_state()
        audit.record(
            "update_rollback",
            who="system",
            file=self.audit_file,
            from_version=from_ver,
            failed_version=to_ver,
            restored=restored,
        )
        return {
            "ok": False,
            "checked": True,
            "rolled_back": restored,
            "code": "GH-UPD-06",
            "message": notice,
            "next_step": "Seus dados foram preservados. Tente atualizar novamente em uma versão futura.",
        }

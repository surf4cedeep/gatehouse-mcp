"""Confined file tools, 1-click snapshots/restore and per-file conflict locks.

Every path operation is strictly confined to the approved root (and optional
identity subfolder). Path traversal ('..'), absolute escapes, symlinks/junctions
pointing outside the root and Gatehouse's own protected data folders are blocked.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import threading
import time
from pathlib import Path

from . import audit, envelope

MAX_READ_BYTES = 1 << 20   # 1 MB per call
MAX_EDITS = 20  # swaps in one edit_file call
MAX_LIST_ENTRIES = 500
_STAT_READ_BYTES = 256 * 1024
_LOCK_NAMES = {"package-lock.json", "pnpm-lock.yaml", "go.sum", "packages.lock.json"}
# Declared retention of the undo copies. The newest copy is never pruned.
MAX_SNAPSHOTS = 200               # copies in all
MAX_COPIES_PER_FILE = 20          # newest ones of each file
MAX_COPIES_BYTES = 500 * 1024 * 1024  # on disk, the newest copy not counted
MAX_NO_UNDO_MARKS = 200           # changes made without a copy (a line of history, no bytes)
ORPHAN_AGE_S = 3600.0
DEFAULT_LOCK_TIMEOUT = 10.0


def _edit_pairs(old_text: str, new_text: str | None, edits, path: str) -> list[tuple[str, str]]:
    """The swaps of one edit_file call: the `edits` list, or the single old/new pair."""
    if isinstance(edits, str):  # some clients send a list argument as JSON text
        try:
            edits = json.loads(edits)
        except ValueError:
            pass
    if edits is None or edits == []:
        edits = [{"old_text": old_text, "new_text": new_text}]
    if not isinstance(edits, list):
        raise FileToolError("invalid_edit", "O campo edits precisa ser uma lista de trocas.",
                            next_step="Envie edits como lista de objetos com old_text e new_text.", file_path=path)
    if len(edits) > MAX_EDITS:
        raise FileToolError("too_many_edits",
                            f"São {len(edits)} trocas numa chamada; o limite é {MAX_EDITS}. Nada foi aplicado.",
                            next_step=f"Divida em chamadas de até {MAX_EDITS} trocas, usando em cada uma o hash da resposta anterior.",
                            file_path=path)
    pairs = []
    for i, e in enumerate(edits, 1):
        old = e.get("old_text") if isinstance(e, dict) else None
        new = e.get("new_text") if isinstance(e, dict) else None
        if not isinstance(old, str) or not old or not isinstance(new, str):
            raise FileToolError("invalid_edit",
                                f"Troca {i} de {len(edits)}: faltou old_text com o trecho atual ou new_text com o novo. Nada foi aplicado.",
                                next_step="Informe old_text com o trecho exato do arquivo e new_text (vazio para apagar) em cada troca.",
                                file_path=path)
        pairs.append((old, new))
    return pairs


def _apply_pairs(text: str, pairs: list[tuple[str, str]]) -> tuple[str, list[int], list[dict]]:
    """Apply the swaps in order. Returns the text, the final position of each swap and, for
    every swap that cannot enter, its number, how often the passage occurs and its line."""
    spots: list[int] = []
    refused: list[dict] = []
    for i, (old, new) in enumerate(pairs, 1):
        count = text.count(old)
        at = text.find(old)
        if count != 1:
            refused.append({"swap": i, "count": count, "line": text[:at].count("\n") + 1 if count else None})
            continue
        text = text[:at] + new + text[at + len(old):]
        spots = [s + len(new) - len(old) if s > at else s for s in spots] + [at]
    return text, spots, refused


class FileToolError(Exception):
    def __init__(self, code: str, message: str, *, next_step: str = "",
                 file_path: str = "", line: int | None = None, details: dict | None = None):
        super().__init__(message)
        self.code = code
        self.next_step = next_step
        self.file_path = file_path
        self.line = line
        self.details = details or {}


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _is_reparse_point(p: Path) -> bool:
    """Detect symlinks and Windows junctions/reparse points."""
    try:
        if p.is_symlink():
            return True
        st = os.lstat(p)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & 0x0400)  # FILE_ATTRIBUTE_REPARSE_POINT
    except OSError:
        return False


_ENC_LABEL = {"utf-8": "UTF-8", "utf-8-sig": "UTF-8 com BOM", "cp1252": "Windows-1252",
              "latin-1": "Latin-1 (ISO-8859-1)"}


def detect_text_encoding(raw: bytes) -> str | None:
    """Text encoding of a file's bytes, or None when it is binary (or UTF-16/32).

    Order: UTF-8 with BOM, UTF-8, Windows-1252, Latin-1. Each is a lossless round trip
    (strict decode → strict encode gives back the same bytes), so editing a span never
    touches the bytes outside it."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return None
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            raw[3:].decode("utf-8")
            return "utf-8-sig"
        except UnicodeDecodeError:
            return None
    head = raw[:65536]
    if b"\x00" in head:
        return None
    ctrl = sum(1 for b in head if b < 32 and b not in (9, 10, 12, 13, 27, 8))
    if head and ctrl / len(head) > 0.05:
        return None
    try:
        raw.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError:
        pass
    try:
        raw.decode("cp1252")
        return "cp1252"
    except UnicodeDecodeError:
        return "latin-1"


def decode_for_reading(raw: bytes, *, at_start: bool = True) -> tuple[str, str]:
    """Text for display (reading only; never used to write). Returns (text, encoding)."""
    enc = detect_text_encoding(raw) or "utf-8"
    if enc == "utf-8-sig" and not at_start:
        enc = "utf-8"
    return raw.decode(enc, errors="replace"), enc


def _binary_refusal(rel: str) -> FileToolError:
    return FileToolError(
        "binary_file",
        "Este arquivo não é texto (é binário ou está em UTF-16) e não pode ser alterado como texto. Nada foi alterado.",
        next_step="Use o programa próprio desse formato. Se for texto em UTF-16, salve-o como UTF-8 e tente de novo.",
        file_path=rel,
    )


def _hash_required(rel: str, what: str) -> FileToolError:
    return FileToolError(
        "expected_hash_required",
        f"{what} precisa de expected_hash: a alteração depende de uma leitura anterior do arquivo. Nada foi alterado.",
        next_step="Leia o arquivo com read_file e reenvie com expected_hash igual ao content_hash recebido.",
        file_path=rel,
    )


def _encode_or_refuse(text: str, enc: str, rel: str) -> bytes:
    try:
        return text.encode(enc)
    except UnicodeEncodeError as exc:
        bad = exc.object[exc.start:exc.end]
        raise FileToolError(
            "encoding_mismatch",
            f"O texto novo tem caractere(s) que a codificação do arquivo ({_ENC_LABEL.get(enc, enc)}) "
            f"não representa: {bad!r}. Nada foi alterado.",
            next_step="Troque esses caracteres por equivalentes que existam nessa codificação, "
                      "ou peça ao dono para converter o arquivo para UTF-8 antes.",
            file_path=rel, details={"encoding": enc},
        ) from None


def atomic_write_bytes(target: Path, data: bytes) -> None:
    """Transactional write: temp file in the same folder + atomic replace. A crash or a
    full disk leaves either the old file or the new one, never half of each."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.gh{secrets.token_hex(4)}.tmp")
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except OSError as exc:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise FileToolError("write_failed", f"Não foi possível gravar o arquivo: {exc.strerror or exc}. Nada foi alterado.",
                            next_step="Confira se o arquivo não está aberto em outro programa e se há espaço em disco; depois tente de novo.",
                            file_path=target.name) from None


def _display_path(target: Path, base: Path) -> tuple[str, bool]:
    if _is_within(target, base):
        rel = "." if target == base else str(target.relative_to(base)).replace("\\", "/")
        return rel, False
    return str(target), True


def resolve_safe(root: str | None, subfolder: str, rel_path: str,
                 protected_dirs: list[Path] | None = None,
                 *, allow_outside_root: bool = False) -> tuple[Path, Path]:
    """Resolve rel_path inside root[/subfolder] (or outside if allow_outside_root=True).
    Protected Gatehouse dirs (.gatehouse except .gatehouse/workspace) are ALWAYS blocked.
    Returns (base_dir, target_path). Raises FileToolError on any escape or protected path."""
    if not root:
        raise FileToolError("no_root", "Nenhuma pasta aprovada foi configurada ainda.")
    root_p = Path(root).resolve()
    if not root_p.is_dir():
        raise FileToolError("no_root", "A pasta aprovada não existe mais.")

    base = root_p
    if subfolder:
        sub_clean = subfolder.strip().strip("\\/")
        if ".." in sub_clean.replace("\\", "/").split("/") or ":" in sub_clean:
            raise FileToolError("path_escape", "Subpasta inválida.")
        base = (root_p / sub_clean).resolve()
        if not _is_within(base, root_p):
            raise FileToolError("path_escape", "Subpasta fora da pasta aprovada.")
        base.mkdir(parents=True, exist_ok=True)

    raw = (rel_path or "").strip()
    if "\x00" in raw:
        raise FileToolError("invalid_path", "Caminho inválido.")

    # Allow empty or "." to refer to base
    if raw in ("", ".", "./", ".\\"):
        target = base
    else:
        p = Path(raw)
        if p.is_absolute() or raw.startswith("\\\\") or (len(raw) >= 2 and raw[1] == ":"):
            cand = p
        else:
            cand = base / p

        if not allow_outside_root:
            # Check every existing ancestor and target for symlinks/junctions escaping base
            check_parts = list(reversed(cand.parents)) + [cand]
            for seg in check_parts:
                if not seg.exists() and not seg.is_symlink():
                    continue
                if _is_reparse_point(seg):
                    real = Path(os.path.realpath(seg))
                    if not _is_within(real, base):
                        raise FileToolError("symlink_escape", "Link aponta para fora da pasta aprovada.")

        target = Path(os.path.realpath(cand))
        if not allow_outside_root and not _is_within(target, base):
            raise FileToolError("path_escape", "Caminho fora da pasta aprovada.")

    for pdir in (protected_dirs or []):
        pr = pdir.resolve()
        ws = (pr / "workspace").resolve()
        # Only the dedicated .gatehouse/workspace subfolder is exempt;
        # .gatehouse root, config.json, chaves.txt, snapshots, audit & runtime remain protected
        # EVEN when allow_outside_root=True.
        if target == ws or _is_within(target, ws):
            continue
        if target == pr or _is_within(target, pr) or _is_within(pr, target):
            raise FileToolError("protected_path", "Pasta protegida do Gatehouse não pode ser acessada.")

    return base, target


class SnapshotManager:
    """Stores pre-edit snapshots so any change can be undone in 1 click."""

    def __init__(self, home: Path) -> None:
        self.dir = home / "snapshots"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.dir / "index.json"
        self.audit_path = home / "audit" / "audit.jsonl"
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self._items: list[dict] = self._load()

    def _load(self) -> list[dict]:
        if not self.index_path.exists():
            return []
        try:
            data = json.loads(self.index_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except ValueError:
            return []

    def _save(self) -> None:
        tmp = self.index_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._items, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.index_path)

    def _unlink_bin(self, snap_id: str) -> None:
        with contextlib.suppress(OSError):  # a file held open stays and is cleaned later
            (self.dir / f"{snap_id}.bin").unlink(missing_ok=True)

    @staticmethod
    def _bytes_of(rec: dict) -> int:
        return 0 if rec.get("kind") == "rename" or not rec.get("existed") else int(rec.get("size") or 0)

    @staticmethod
    def _newest_per_file(copies: list[dict]) -> set[str]:
        return set({str(x["path"]).lower(): x["id"] for x in copies}.values())

    def _drop(self, ids: set[str]) -> None:
        self._items = [x for x in self._items if x["id"] not in ids]
        for snap_id in ids:
            self._unlink_bin(snap_id)

    def _prune(self) -> None:
        """Apply the declared retention. The copy just made always stays; the last copy of a
        file goes only when nothing else is left to remove."""
        marks = [x["id"] for x in self._items if x.get("no_undo")]
        drop = set(marks[:-MAX_NO_UNDO_MARKS])
        copies = [x for x in self._items if not x.get("no_undo")]
        if copies:
            per_file: dict[str, list[str]] = {}
            for x in copies:
                per_file.setdefault(str(x["path"]).lower(), []).append(x["id"])
            for ids in per_file.values():
                drop.update(ids[:-MAX_COPIES_PER_FILE])
            copies = [x for x in copies if x["id"] not in drop]
            last = self._newest_per_file(copies)
            count, total = len(copies), sum(map(self._bytes_of, copies[:-1]))
            # A copy bigger than the whole ceiling goes first: it alone would push out the rest.
            for x in sorted(copies[:-1], key=lambda x: (self._bytes_of(x) <= MAX_COPIES_BYTES, x["id"] in last)):
                if count <= MAX_SNAPSHOTS and total <= MAX_COPIES_BYTES:
                    break
                if total > MAX_COPIES_BYTES and count <= MAX_SNAPSHOTS and not self._bytes_of(x):
                    continue  # removing it would free nothing
                drop.add(x["id"])
                count, total = count - 1, total - self._bytes_of(x)
        if drop:
            self._drop(drop)

    def usage(self) -> dict:
        """What the copies take on disk now, and what cleaning the old ones would free."""
        with self.lock:
            copies = [x for x in self._items if not x.get("no_undo")]
            keep = self._newest_per_file(copies)
            sizes: dict[str, int] = {}
            with contextlib.suppress(OSError), os.scandir(self.dir) as it:
                for e in it:
                    if e.name.endswith(".bin"):
                        sizes[e.name[:-4]] = e.stat().st_size
        return {
            "bytes": sum(sizes.values()), "copies": len(copies),
            "old": len(copies) - len(keep), "old_bytes": sum(n for k, n in sizes.items() if k not in keep),
            "per_file": MAX_COPIES_PER_FILE, "max_copies": MAX_SNAPSHOTS, "max_bytes": MAX_COPIES_BYTES,
        }

    def clean_old(self, *, who: str = "owner") -> dict:
        """Keep only the newest copy of each file. Never touches the files themselves."""
        with self.lock:
            before = self.usage()
            copies = [x for x in self._items if not x.get("no_undo")]
            old = {x["id"] for x in copies} - self._newest_per_file(copies)
            known = {x["id"] for x in copies}
            with contextlib.suppress(OSError):
                for p in self.dir.glob("*.bin"):  # left behind by a crash; a copy being made now is younger
                    if p.stem not in known and time.time() - p.stat().st_mtime > ORPHAN_AGE_S:
                        self._unlink_bin(p.stem)
            self._drop(old)
            self._save()
            freed = max(0, before["bytes"] - self.usage()["bytes"])
        audit.record("snapshots_cleaned", who=who, file=self.audit_path, removed=len(old), freed_bytes=freed)
        return {"removed": len(old), "freed_bytes": freed, "kept": len(copies) - len(old)}

    def history(self, limit: int = 20) -> list[dict]:
        """Newest copies and newest changes without a copy, so one never hides the other."""
        with self.lock:
            out = [x for x in self._items if not x.get("no_undo")][-limit:]
            out += [x for x in self._items if x.get("no_undo")][-limit:]
        return sorted(map(dict, out), key=lambda x: x["ts"], reverse=True)

    def mark_no_undo(self, target: Path, *, who: str, action: str) -> None:
        """The owner turned the copy off for this AI: the history says this change has no undo."""
        with self.lock:
            self._items.append({
                "id": f"chg_{int(time.time())}_{secrets.token_hex(4)}", "no_undo": True, "path": str(target),
                "existed": False, "size": 0, "who": who, "action": action, "ts": round(time.time(), 3)})
            self._prune()
            self._save()

    def _copy_bytes(self, target: Path, snap_id: str) -> tuple[int, str]:
        size, sha = 0, hashlib.sha256()
        try:
            with open(target, "rb") as src, open(self.dir / f"{snap_id}.bin", "wb") as dst:
                while chunk := src.read(1 << 20):
                    dst.write(chunk)
                    sha.update(chunk)
                    size += len(chunk)
        except OSError as exc:
            self._unlink_bin(snap_id)
            raise FileToolError(
                "undo_copy_failed",
                f"Não foi possível guardar a cópia para desfazer: {exc.strerror or exc} (GH-SNP-05). Nada foi alterado.",
                next_step="Libere espaço em disco ou peça ao dono para limpar as cópias antigas em Configurações. Se esta IA "
                          "trabalha com arquivos muito grandes, o dono pode desligar a cópia para desfazer na página dela.",
                file_path=target.name) from None
        return size, sha.hexdigest()

    def take(self, target: Path, *, who: str, action: str) -> dict:
        snap_id = f"snap_{int(time.time())}_{secrets.token_hex(4)}"
        existed = target.exists() and target.is_file()
        size, sha = self._copy_bytes(target, snap_id) if existed else (0, "")
        rec = {
            "id": snap_id,
            "path": str(target),
            "existed": existed,
            "size": size,
            "sha256": sha,
            "who": who,
            "action": action,
            "ts": round(time.time(), 3),
        }
        with self.lock:
            self._items.append(rec)
            self._prune()
            self._save()
        return dict(rec)

    def discard(self, snap_id: str) -> None:
        """Forget a copy whose write never happened: undoing it would erase someone else's save."""
        with self.lock:
            self._drop({snap_id})
            self._save()

    def take_rename(self, src: Path, dst: Path, *, who: str) -> dict:
        """Record a rename so it can be undone (moved back)"""
        snap_id = f"snap_{int(time.time())}_{secrets.token_hex(4)}"
        is_file = src.is_file()
        rec = {
            "id": snap_id,
            "kind": "rename",
            "path": str(dst),
            "from_path": str(src),
            "existed": True,
            "is_dir": not is_file,
            "size": src.stat().st_size if is_file else 0,
            "sha256": "",
            "who": who,
            "action": "rename_file",
            "ts": round(time.time(), 3),
        }
        with self.lock:
            self._items.append(rec)
            self._prune()
            self._save()
        return dict(rec)

    def _restore_rename(self, rec: dict, *, who: str) -> dict:
        cur, back = Path(rec["path"]), Path(rec["from_path"])
        if not cur.exists():
            raise FileToolError("restore_rename_gone",
                                f"Não dá para desfazer: '{cur.name}' não está mais onde a renomeação o deixou (GH-SNP-03).",
                                next_step="Procure o arquivo pelo nome novo; se ele foi movido ou apagado depois, desfaça essa ação primeiro.")
        if back.exists():
            raise FileToolError("restore_rename_taken",
                                f"Não dá para desfazer: já existe '{back.name}' no lugar original (GH-SNP-03). Nada foi alterado.",
                                next_step="Renomeie ou mova o arquivo que está no nome original e tente desfazer de novo.")
        back.parent.mkdir(parents=True, exist_ok=True)
        os.rename(cur, back)
        if not back.exists() or cur.exists():
            raise FileToolError("restore_verify_failed", "A renomeação não foi desfeita por completo (GH-SNP-02).",
                                next_step="Confira a pasta e tente de novo.")
        audit.record("snapshot_restored", who=who, file=self.audit_path, snapshot=rec["id"],
                     path=back.name, renamed_back_from=cur.name, verified=True)
        return {"restored": rec["id"], "path": str(back), "existed": True, "action_done": "renamed_back",
                "verified": True, "bytes": int(rec.get("size") or 0), "from": str(cur)}

    def list_snapshots(self, *, path: str | None = None, limit: int = 50) -> list[dict]:
        with self.lock:
            items = self._items
            if path:
                norm = str(Path(path).resolve())
                items = [x for x in items if x["path"] == norm]
            return list(reversed(items[-limit:]))

    def get(self, snap_id: str) -> dict | None:
        with self.lock:
            for item in self._items:
                if item["id"] == snap_id:
                    return dict(item)
        return None

    def restore(self, snap_id: str, *, who: str = "owner") -> dict:
        with self.lock:
            rec = self.get(snap_id)
            if rec is None:
                raise FileToolError("snapshot_not_found", "Snapshot não encontrado (GH-SNP-01).",
                                    next_step="Atualize a lista de ações que podem ser desfeitas e escolha de novo.")
            if rec.get("no_undo"):
                raise FileToolError("undo_unavailable",
                                    "Não dá para desfazer: a cópia para desfazer estava desligada nesta IA quando ela fez esta alteração (GH-SNP-04). Nada foi alterado.",
                                    next_step="Recupere o arquivo de um backup seu. Para poder desfazer as próximas alterações, ligue Guardar cópia para desfazer na página desta IA.")
            target = Path(rec["path"])
            if rec.get("kind") == "rename":
                return self._restore_rename(rec, who=who)
            if rec["existed"]:
                bin_p = self.dir / f"{snap_id}.bin"
                if not bin_p.exists():
                    raise FileToolError("snapshot_missing_data", "Arquivo do snapshot não encontrado em disco (GH-SNP-01). Nada foi alterado.",
                                        next_step="Essa cópia foi removida da pasta de snapshots; escolha outra ação para desfazer.")
                raw = bin_p.read_bytes()
                expected_sha = rec.get("sha256") or hashlib.sha256(raw).hexdigest()
                # Take a safety snapshot of the current version before restoring
                safety = self.take(target, who=who, action="before_restore")
                target.parent.mkdir(parents=True, exist_ok=True)
                tmp = target.with_name(f".{target.name}.ghrestore.{secrets.token_hex(4)}.tmp")
                try:
                    tmp.write_bytes(raw)
                    os.replace(tmp, target)
                except OSError as exc:
                    tmp.unlink(missing_ok=True)
                    raise FileToolError("restore_write_failed", f"Não foi possível gravar o arquivo restaurado: {exc} (GH-SNP-02). O arquivo atual ficou como estava.",
                                        next_step="Feche o arquivo em outros programas e tente desfazer de novo.")
                # Mandatory on-disk verification before announcing success
                if not target.is_file():
                    raise FileToolError("restore_verify_failed", "O arquivo não apareceu em disco após a restauração (GH-SNP-02).",
                                        next_step="Confira a pasta; a versão anterior continua guardada e pode ser restaurada de novo.")
                disk_bytes = target.read_bytes()
                disk_sha = hashlib.sha256(disk_bytes).hexdigest()
                if disk_sha != expected_sha or len(disk_bytes) != len(raw):
                    raise FileToolError("restore_verify_failed", "O conteúdo gravado em disco não confere com o snapshot (GH-SNP-02).",
                                        next_step="Tente desfazer de novo; a cópia de segurança feita antes da restauração continua disponível.")
                audit.record("snapshot_restored", who=who, file=self.audit_path,
                             snapshot=snap_id, path=target.name, bytes=len(disk_bytes), verified=True)
                return {
                    "restored": snap_id,
                    "path": str(target),
                    "existed": True,
                    "action_done": "restored",
                    "verified": True,
                    "bytes": len(disk_bytes),
                    "sha256": disk_sha,
                    "safety_snapshot": safety["id"],
                }
            else:
                safety = self.take(target, who=who, action="before_restore")
                if target.exists():
                    target.unlink()
                if target.exists():
                    raise FileToolError("restore_verify_failed", "Não foi possível remover o arquivo criado (GH-SNP-02).",
                                        next_step="Feche o arquivo em outros programas e tente desfazer de novo.")
                audit.record("snapshot_restored", who=who, file=self.audit_path,
                             snapshot=snap_id, path=target.name, removed=True, verified=True)
                return {
                    "restored": snap_id,
                    "path": str(target),
                    "existed": False,
                    "action_done": "removed",
                    "verified": True,
                    "bytes": 0,
                    "safety_snapshot": safety["id"],
                }


class FileLockManager:
    """Per-file locks with timeout + conflict tracking between AIs."""

    def __init__(self, timeout: float = DEFAULT_LOCK_TIMEOUT) -> None:
        self.timeout = timeout
        self._guard = threading.Lock()
        self._locks: dict[str, threading.Lock] = {}
        self._owners: dict[str, str] = {}
        self._last_editor: dict[str, dict] = {}
        self.conflicts: list[dict] = []

    @contextlib.contextmanager
    def acquire(self, target: Path, *, who: str, timeout: float | None = None):
        key = str(target.resolve()).lower()
        with self._guard:
            lk = self._locks.setdefault(key, threading.Lock())
        wait = self.timeout if timeout is None else timeout
        got = lk.acquire(timeout=wait)
        if not got:
            holder = self._owners.get(key, "outra IA")
            raise FileToolError("file_locked",
                                f"Arquivo em uso por {holder} (tempo limite de {wait:.0f}s atingido).")
        self._owners[key] = who
        try:
            yield
        finally:
            self._owners.pop(key, None)
            lk.release()

    def record_edit(self, target: Path, *, who: str, before_snap: str, after_hash: str) -> dict | None:
        key = str(target.resolve()).lower()
        now = time.time()
        conflict = None
        with self._guard:
            prev = self._last_editor.get(key)
            if prev and prev["who"] != who and (now - prev["ts"]) <= 60.0:
                conflict = {
                    "id": f"conf_{int(now)}_{secrets.token_hex(3)}",
                    "path": str(target),
                    "first_ai": prev["who"],
                    "second_ai": who,
                    "first_version_snapshot": before_snap,
                    "previous_snapshot": prev["before_snap"],
                    "ts": round(now, 3),
                }
                self.conflicts.append(conflict)
                if len(self.conflicts) > 50:
                    self.conflicts = self.conflicts[-50:]
            self._last_editor[key] = {"who": who, "ts": now, "before_snap": before_snap, "hash": after_hash}
        return conflict


class FileTools:
    def __init__(self, home: Path, *, lock_timeout: float = DEFAULT_LOCK_TIMEOUT,
                 content_cache: envelope.ContentCache | None = None) -> None:
        self.home = home
        self.snapshots = SnapshotManager(home)
        self.locks = FileLockManager(timeout=lock_timeout)
        self.cache = content_cache or envelope.ContentCache()
        self._stats: dict = {}

    def _protected(self) -> list[Path]:
        return [self.home]

    def _changed(self, snap: dict | None, target: Path, *, who: str, action: str) -> dict:
        """After the change: the id that undoes it, or the mark that nothing does."""
        if snap:
            return {"snapshot_id": snap["id"]}
        self.snapshots.mark_no_undo(target, who=who, action=action)
        return {"no_undo": True}

    @staticmethod
    def _verify_step(snap: dict | None) -> str:
        if snap:
            return f"Desfaça pelo painel (snapshot {snap['id']}) e tente de novo."
        return "Confira o arquivo antes de tentar de novo: a cópia para desfazer está desligada nesta IA."

    def restore(self, snap_id: str, *, who: str = "owner") -> dict:
        """Undo one action under the SAME per-file lock the writes use,
        so an undo never interleaves with an AI writing the same file."""
        rec = self.snapshots.get(snap_id)
        if rec is None:
            return self.snapshots.restore(snap_id, who=who)  # raises the guided error
        paths = [Path(rec["path"])]
        if rec.get("from_path"):
            paths.append(Path(rec["from_path"]))
        with contextlib.ExitStack() as stack:
            for p in sorted(paths, key=lambda x: str(x).lower()):
                stack.enter_context(self.locks.acquire(p, who=who))
            return self.snapshots.restore(snap_id, who=who)

    def stat_hint(self, path: Path) -> dict:
        """Estimated tokens, line count and generated/minified/lock mark of one file."""
        try:
            st = path.lstat()
            if _is_reparse_point(path) or not path.is_file():
                return {}
            key = (str(path), st.st_mtime_ns, st.st_size)
            cached = self._stats.get(key)
            if cached is not None:
                return cached
            out: dict = {"tokens_est": (st.st_size + 3) // 4}
            name = path.name.lower()
            if name.endswith(".lock") or name in _LOCK_NAMES:
                out["flag"] = "lock"
            elif ".min." in name:
                out["flag"] = "minificado"
            if st.st_size <= _STAT_READ_BYTES:
                raw = path.read_bytes()
                if b"\0" not in raw[:4096]:
                    lines = raw.count(b"\n") + (1 if raw and not raw.endswith(b"\n") else 0)
                    out["lines"] = lines
                    head = raw[:2048].lower()
                    if "flag" not in out and (b"@generated" in head or b"do not edit" in head
                                              or b"auto-generated" in head):
                        out["flag"] = "gerado"
                    elif "flag" not in out and len(raw) > 2000 and len(raw) / max(1, lines) > 500:
                        out["flag"] = "minificado"
        except OSError:
            return {}
        if len(self._stats) > 2000:
            self._stats.clear()
        self._stats[key] = out
        return out

    def list_directory(self, root: str | None, subfolder: str, path: str = "",
                       *, allow_outside_root: bool = False,
                       if_none_match: str = "", offset: int = 0, limit: int | None = None,
                       who: str = "ia") -> dict:
        base, target = resolve_safe(root, subfolder, path, self._protected(),
                                    allow_outside_root=allow_outside_root)
        if not target.exists():
            raise FileToolError("not_found", "Pasta não encontrada.",
                                next_step="Verifique o caminho com list_directory na pasta raiz.",
                                file_path=path or ".")
        if not target.is_dir():
            raise FileToolError("not_dir", "O caminho informado é um arquivo, não uma pasta.",
                                next_step="Use read_outline ou read_file para ler este arquivo.",
                                file_path=path or ".")
        all_entries = []
        for entry in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if len(all_entries) >= MAX_LIST_ENTRIES:
                break
            try:
                st = entry.lstat()
                all_entries.append({
                    "name": entry.name,
                    "type": "dir" if entry.is_dir() else "file",
                    "size": 0 if entry.is_dir() else st.st_size,
                    "mtime": round(st.st_mtime, 3),
                })
            except OSError:
                continue
        rel, outside = _display_path(target, base)
        etag = envelope.dir_etag(all_entries)
        full_bytes = len(json.dumps({"path": rel, "entries": all_entries}, ensure_ascii=False).encode("utf-8"))
        cache_key = f"dir:{str(target.resolve()).lower()}"
        known = str(if_none_match or "").strip()

        if known:
            if known == etag:
                self.cache.remember_dir(who, cache_key, etag, all_entries)
                out: dict = {
                    "path": rel, "etag": etag, "unchanged": True,
                    "entries_count": len(all_entries),
                    "_baseline_bytes": full_bytes, "_delta_hit": True,
                    "_economy_basis": "dir_delta_unchanged",
                }
                if outside:
                    out["scope"] = "extended"
                    out["_outside_root"] = True
                return out
            prev_entries = self.cache.get_previous_dir(who, cache_key, known)
            if prev_entries is not None:
                diff = self.cache.diff_dir(prev_entries, all_entries)
                self.cache.remember_dir(who, cache_key, etag, all_entries)
                out = {
                    "path": rel, "etag": etag, "delta": True,
                    "entries_count": len(all_entries), **diff,
                    "_baseline_bytes": full_bytes, "_delta_hit": True,
                    "_economy_basis": "dir_delta_diff",
                }
                if outside:
                    out["scope"] = "extended"
                    out["_outside_root"] = True
                return out

        self.cache.remember_dir(who, cache_key, etag, all_entries)
        off = max(0, int(offset or 0))
        lim = min(MAX_LIST_ENTRIES, max(1, int(limit))) if (limit is not None and int(limit) > 0) else MAX_LIST_ENTRIES
        entries = [{**e, **(self.stat_hint(target / e["name"]) if e["type"] == "file" else {})}
                   for e in all_entries[off:off + lim]]
        truncated = (off + len(entries)) < len(all_entries) or len(all_entries) >= MAX_LIST_ENTRIES
        out = {
            "path": rel,
            "etag": etag,
            "entries": entries,
            "total_entries": len(all_entries),
            "truncated": truncated,
        }
        if off > 0 or len(entries) < len(all_entries):
            out["offset"] = off
            out["next_offset"] = (off + len(entries)) if truncated else None
            out["_baseline_bytes"] = full_bytes
            out["_economy_basis"] = "dir_paginated"
        if outside:
            out["scope"] = "extended"
            out["_outside_root"] = True
        return out

    def read_file(self, root: str | None, subfolder: str, path: str,
                  *, offset: int = 0, limit: int | None = None,
                  max_file_bytes: int = MAX_READ_BYTES,
                  allow_outside_root: bool = False,
                  if_none_match: str = "", who: str = "ia", text_ceiling: int = 0) -> dict:
        base, target = resolve_safe(root, subfolder, path, self._protected(),
                                    allow_outside_root=allow_outside_root)
        if not target.exists():
            raise FileToolError("not_found", "Arquivo não encontrado.",
                                next_step="Use list_directory ou search_code para confirmar o caminho.",
                                file_path=path)
        if not target.is_file():
            raise FileToolError("not_file", "O caminho informado é uma pasta, não um arquivo.",
                                next_step="Use list_directory para ver os itens desta pasta.",
                                file_path=path)
        raw_full = target.read_bytes()
        total = len(raw_full)
        cur_hash = envelope.sha256_short(raw_full)
        rel, outside = _display_path(target, base)
        cache_key = f"file:{str(target.resolve()).lower()}"
        known = str(if_none_match or "").strip()
        file_enc = detect_text_encoding(raw_full)

        if known and offset == 0 and (limit is None or int(limit) <= 0):
            if known == cur_hash:
                if total <= MAX_READ_BYTES:
                    self.cache.remember_text(who, cache_key, cur_hash, decode_for_reading(raw_full)[0])
                out_u: dict = {
                    "path": rel, "content_hash": cur_hash, "unchanged": True,
                    "total_bytes": total, "_baseline_bytes": total,
                    "_delta_hit": True, "_economy_basis": "delta_unchanged",
                }
                if outside:
                    out_u["scope"] = "extended"
                    out_u["_outside_root"] = True
                return out_u
            prev_text = self.cache.get_previous_text(who, cache_key, known)
            if prev_text is not None and total <= MAX_READ_BYTES:
                cur_text = decode_for_reading(raw_full)[0]
                diff_str = self.cache.diff_text(prev_text, cur_text, rel)
                self.cache.remember_text(who, cache_key, cur_hash, cur_text)
                if diff_str and len(diff_str.encode("utf-8")) < total * 0.75:
                    out_d: dict = {
                        "path": rel, "content_hash": cur_hash, "base_hash": known, "delta": True,
                        "diff": diff_str, "total_bytes": total,
                        "_baseline_bytes": total, "_delta_hit": True,
                        "_economy_basis": "delta_diff",
                    }
                    if outside:
                        out_d["scope"] = "extended"
                        out_d["_outside_root"] = True
                    return out_d

        off = max(0, int(offset or 0))
        if total > 0 and off >= total:
            raise FileToolError("offset_out_of_range",
                                f"Deslocamento ({off}) além do tamanho do arquivo ({total} bytes).",
                                next_step="Use offset menor que total_bytes ou start_line.",
                                file_path=rel)
        cap = min(MAX_READ_BYTES, max(1, int(max_file_bytes or MAX_READ_BYTES)))
        # Treat limit=None or limit<=0 (e.g. ChatGPT passing limit:0) as full read up to cap
        want = cap if (limit is None or int(limit) <= 0) else min(cap, int(limit))
        chunk = raw_full[off:off + want]
        # A read the ceiling forced (or a plain continuation of one) is a cut, not economy.
        forced = bool(text_ceiling) and len(chunk) > text_ceiling
        cut = forced or (bool(text_ceiling) and total > text_ceiling
                         and (limit is None or int(limit) <= 0))
        if forced:
            chunk = chunk[:text_ceiling]
            last_nl = chunk.rfind(b"\n")
            if last_nl >= len(chunk) // 2:
                chunk = chunk[:last_nl + 1]
            elif file_enc in ("utf-8", "utf-8-sig"):
                while chunk and (raw_full[off + len(chunk)] & 0xC0) == 0x80:
                    chunk = chunk[:-1]
        rd_enc = file_enc or "utf-8"
        if rd_enc == "utf-8-sig" and off > 0:
            rd_enc = "utf-8"
        text = chunk.decode(rd_enc, errors="replace")
        next_off = off + len(chunk)
        if off == 0 and (next_off >= total or forced) and total <= MAX_READ_BYTES:
            self.cache.remember_text(who, cache_key, cur_hash,
                                     decode_for_reading(raw_full)[0] if forced else text)
        out = {
            "path": rel,
            "content": text,
            "content_hash": cur_hash,
            "offset": off,
            "bytes_read": len(chunk),
            "total_bytes": total,
            "truncated": next_off < total,
            "next_offset": next_off if next_off < total else None,
        }
        if file_enc != "utf-8":
            # Said only when it matters: edits keep this encoding; binary is never edited.
            out["encoding"] = _ENC_LABEL.get(file_enc, "binário") if file_enc else "binário"
        if cut:
            out["_cut"] = True
        elif off > 0 or len(chunk) < total:
            out["bytes_saved"] = max(0, total - len(chunk))
        if outside:
            out["scope"] = "extended"
            out["_outside_root"] = True
        return out

    def write_file(self, root: str | None, subfolder: str, path: str, content: str,
                   *, mode: str = "create", who: str = "ia",
                   max_file_bytes: int = MAX_READ_BYTES,
                   allow_outside_root: bool = False,
                   expected_hash: str = "", keep_copy: bool = True) -> dict:
        if mode not in ("create", "overwrite", "append"):
            raise FileToolError("invalid_mode", "Modo deve ser create, overwrite ou append.",
                                next_step="Informe mode como 'create', 'overwrite' ou 'append'.",
                                file_path=path)
        data = (content or "").encode("utf-8")
        if len(data) > min(10 << 20, max(1024, int(max_file_bytes))):
            raise FileToolError("file_too_large", "Conteúdo excede o limite de tamanho configurado para esta IA.",
                                next_step="Divida o conteúdo ou peça ao dono para ampliar o limite de arquivo.",
                                file_path=path)
        base, target = resolve_safe(root, subfolder, path, self._protected(),
                                    allow_outside_root=allow_outside_root)
        rel, outside = _display_path(target, base)
        cache_key = f"file:{str(target.resolve()).lower()}"
        with self.locks.acquire(target, who=who):
            if mode == "create" and target.exists():
                raise FileToolError("already_exists", "O arquivo já existe.",
                                    next_step="Use edit_file para alterar um trecho ou mode='overwrite' para substituir.",
                                    file_path=rel)
            # Freshness guard. Replacing an existing file
            # depends on having read it, so expected_hash is MANDATORY for overwrite.
            exp_h = str(expected_hash or "").strip()
            if mode == "overwrite" and not exp_h and target.exists() and target.is_file():
                raise _hash_required(rel, "write_file mode='overwrite'")
            if exp_h and target.exists() and target.is_file():
                cur_raw = target.read_bytes()
                cur_h = envelope.sha256_short(cur_raw)
                if cur_h != exp_h:
                    cur_txt = decode_for_reading(cur_raw)[0]
                    prev_txt = self.cache.get_previous_text(who, cache_key, exp_h)
                    diff_s = self.cache.diff_text(prev_txt, cur_txt, rel) if prev_txt is not None else ""
                    raise FileToolError(
                        "stale_file",
                        f"O arquivo '{rel}' mudou desde sua última leitura (hash esperado {exp_h}, atual {cur_h}). Nada foi alterado.",
                        next_step="Releia o trecho atualizado com read_file e reenvie com o novo content_hash.",
                        file_path=rel,
                        details={"expected_hash": exp_h, "current_hash": cur_h, "diff": diff_s},
                    )
            # An existing text file keeps its encoding (append and
            # overwrite); binary files are refused; nothing is ever written lossy.
            enc = "utf-8"
            old_raw = b""
            if target.exists() and target.is_file() and mode in ("append", "overwrite"):
                old_raw = target.read_bytes()
                if old_raw:
                    detected = detect_text_encoding(old_raw)
                    if detected is None:
                        raise _binary_refusal(rel)
                    enc = detected
            if enc != "utf-8":
                data = _encode_or_refuse(content or "", "utf-8" if enc == "utf-8-sig" else enc, rel)
                if enc == "utf-8-sig" and mode == "overwrite":
                    data = b"\xef\xbb\xbf" + data
            new_bytes = (old_raw + data) if mode == "append" else data
            snap = self.snapshots.take(target, who=who, action=f"write_{mode}") if keep_copy else None
            atomic_write_bytes(target, new_bytes)
            after_bytes = target.read_bytes()
            if after_bytes != new_bytes:
                raise FileToolError("write_verify_failed",
                                    "O conteúdo gravado não confere com o enviado (GH-FS-09).",
                                    next_step=self._verify_step(snap),
                                    file_path=rel)
            after_full_hash = hashlib.sha256(after_bytes).hexdigest()
            after_short_hash = after_full_hash[:16]
            after_txt = decode_for_reading(after_bytes)[0]
            if len(after_bytes) <= MAX_READ_BYTES:
                self.cache.remember_text(who, cache_key, after_short_hash, after_txt)
            undo = self._changed(snap, target, who=who, action=f"write_{mode}")
            conflict = self.locks.record_edit(target, who=who, before_snap=undo.get("snapshot_id", ""), after_hash=after_full_hash)
            res = {
                "path": rel,
                "mode": mode,
                "bytes_written": len(data),
                "content_hash": after_short_hash,
                **undo,
                "verification": envelope.verification_excerpt(after_txt, (content or "")[:120]),
            }
            if outside:
                res["scope"] = "extended"
                res["_outside_root"] = True
            if conflict:
                res["conflict"] = conflict
            return res

    @staticmethod
    def _edit_refusal(pairs: list, refused: list[dict], rel: str, cur_h: str) -> FileToolError:
        """Nothing was written: say, swap by swap, which could enter and why the others cannot."""
        first = refused[0]
        key = "target_ambiguous" if first["count"] else "target_not_found"
        step = ("Inclua 1 ou 2 linhas de contexto ao redor do trecho para torná-lo único." if first["count"]
                else "Use read_file para conferir o conteúdo exato antes de editar.")
        if len(pairs) == 1:
            msg = (f"O trecho old_text aparece {first['count']} vezes no arquivo e precisa ser único." if first["count"]
                   else "O trecho old_text não foi encontrado no arquivo.")
            return FileToolError(key, msg, next_step=step, file_path=rel, line=first["line"],
                                 details={"current_hash": cur_h})
        why = {r["swap"]: f"recusada: aparece {r['count']} vezes, a primeira na linha {r['line']}" if r["count"]
               else "recusada: trecho não encontrado" for r in refused}
        return FileToolError(
            key, f"Nenhuma troca foi aplicada: {len(refused)} de {len(pairs)} não puderam entrar.",
            next_step=f"Corrija só as recusadas e reenvie a lista inteira com o mesmo hash. {step}",
            file_path=rel, line=first["line"],
            details={"current_hash": cur_h,
                     "edits": [f"troca {i}: {why.get(i, 'confere, não aplicada')}" for i in range(1, len(pairs) + 1)]})

    def edit_file(self, root: str | None, subfolder: str, path: str, old_text: str = "", new_text: str | None = None,
                  *, edits: list[dict] | None = None, who: str = "ia", allow_outside_root: bool = False,
                  expected_hash: str = "", keep_copy: bool = True) -> dict:
        """Swap exact passages, in order and all or nothing: one hash, one snapshot, one undo."""
        pairs = _edit_pairs(old_text, new_text, edits, path)
        base, target = resolve_safe(root, subfolder, path, self._protected(),
                                    allow_outside_root=allow_outside_root)
        rel, outside = _display_path(target, base)
        cache_key = f"file:{str(target.resolve()).lower()}"
        with self.locks.acquire(target, who=who):
            if not target.exists() or not target.is_file():
                raise FileToolError("not_found", "Arquivo não encontrado.",
                                    next_step="Confirme o caminho com list_directory ou search_code.",
                                    file_path=rel)
            cur_raw = target.read_bytes()
            cur_h = envelope.sha256_short(cur_raw)
            enc = detect_text_encoding(cur_raw)
            if enc is None:
                raise _binary_refusal(rel)
            current = cur_raw.decode(enc)  # strict: lossless for the detected encoding
            # Freshness guard — never edit blindly over a stale version.
            # An edit always depends on a prior read → hash mandatory.
            exp_h = str(expected_hash or "").strip()
            if not exp_h:
                raise _hash_required(rel, "edit_file")
            if cur_h != exp_h:
                prev_txt = self.cache.get_previous_text(who, cache_key, exp_h)
                diff_s = self.cache.diff_text(prev_txt, current, rel) if prev_txt is not None else ""
                raise FileToolError(
                    "stale_file",
                    f"O arquivo '{rel}' mudou desde sua última leitura (hash esperado {exp_h}, atual {cur_h}). A edição não foi aplicada.",
                    next_step="Confira o delta do que mudou, releia o trecho com read_file e reenvie edit_file com o content_hash atual.",
                    file_path=rel,
                    details={"expected_hash": exp_h, "current_hash": cur_h, "diff": diff_s},
                )
            updated, spots, refused = _apply_pairs(current, pairs)
            if refused:
                raise self._edit_refusal(pairs, refused, rel, cur_h)
            upd_bytes = _encode_or_refuse(updated, enc, rel)
            snap = self.snapshots.take(target, who=who, action="edit_file") if keep_copy else None
            if target.read_bytes() != cur_raw:  # another program saved it while we prepared
                if snap:
                    self.snapshots.discard(snap["id"])
                raise FileToolError("stale_file",
                                    f"O arquivo '{rel}' mudou durante a edição. Nenhuma troca foi aplicada.",
                                    next_step="Releia o arquivo com read_file e reenvie edit_file com o hash atual.",
                                    file_path=rel)
            atomic_write_bytes(target, upd_bytes)
            if target.read_bytes() != upd_bytes:
                raise FileToolError("write_verify_failed",
                                    "O conteúdo gravado não confere com a edição (GH-FS-09).",
                                    next_step=self._verify_step(snap),
                                    file_path=rel)
            after_full_hash = hashlib.sha256(upd_bytes).hexdigest()
            after_short_hash = after_full_hash[:16]
            if len(upd_bytes) <= MAX_READ_BYTES:
                self.cache.remember_text(who, cache_key, after_short_hash, updated)
            undo = self._changed(snap, target, who=who, action="edit_file")
            conflict = self.locks.record_edit(target, who=who, before_snap=undo.get("snapshot_id", ""), after_hash=after_full_hash)
            from . import economy as _econ
            diff_str = _econ.compact_diff(current, updated, rel)
            res = {
                "path": rel,
                **undo,
                "content_hash": after_short_hash,
                "applied": " · ".join((f"troca {i}: " if len(spots) > 1 else "") + f"linha {updated[:at].count(chr(10)) + 1}"
                                      for i, at in enumerate(spots, 1)),
                "bytes_after": len(upd_bytes),
                "diff": diff_str,
                "verification": envelope.verification_excerpt(updated, pairs[0][1]),
                "bytes_saved": max(0, len(upd_bytes) - len(diff_str.encode("utf-8"))),
            }
            if outside:
                res["scope"] = "extended"
                res["_outside_root"] = True
            if conflict:
                res["conflict"] = conflict
            return res

    def rename_file(self, root: str | None, subfolder: str, src: str, dst: str,
                    *, who: str = "ia", allow_outside_root: bool = False, keep_copy: bool = True) -> dict:
        base, src_p = resolve_safe(root, subfolder, src, self._protected(),
                                   allow_outside_root=allow_outside_root)
        _, dst_p = resolve_safe(root, subfolder, dst, self._protected(),
                                allow_outside_root=allow_outside_root)
        if not src_p.exists():
            raise FileToolError("not_found", "Arquivo de origem não encontrado.",
                                next_step="Verifique o nome de origem com list_directory.",
                                file_path=src)
        if dst_p.exists():
            raise FileToolError("already_exists", "O destino já existe; rename_file não sobrescreve arquivos.",
                                next_step="Escolha outro nome de destino ou peça confirmação antes de substituir.",
                                file_path=dst)
        with contextlib.ExitStack() as held:
            for p in sorted((src_p, dst_p), key=lambda x: str(x).lower()):  # fixed order: no deadlock
                held.enter_context(self.locks.acquire(p, who=who))
            if dst_p.exists():
                raise FileToolError("already_exists", "O destino já existe; rename_file não sobrescreve arquivos.",
                                    next_step="Escolha outro nome de destino.", file_path=dst)
            dst_p.parent.mkdir(parents=True, exist_ok=True)
            # Renames are recorded and can be undone (moved back).
            snap = self.snapshots.take_rename(src_p, dst_p, who=who) if keep_copy else None
            try:
                src_p.rename(dst_p)
            except OSError as exc:
                if snap:
                    self.snapshots.discard(snap["id"])
                raise FileToolError("rename_failed", f"Não foi possível renomear: {exc.strerror or exc}. Nada foi alterado.",
                                    next_step="Feche o arquivo em outros programas e tente de novo.",
                                    file_path=src) from None
            undo = self._changed(snap, dst_p, who=who, action="rename_file")
        from_p, out1 = _display_path(src_p, base)
        to_p, out2 = _display_path(dst_p, base)
        res = {"from": from_p, "to": to_p, **undo}
        if out1 or out2:
            res["scope"] = "extended"
            res["_outside_root"] = True
        return res

    def delete_file(self, root: str | None, subfolder: str, path: str, *, who: str = "ia",
                    allow_outside_root: bool = False, keep_copy: bool = True) -> dict:
        base, target = resolve_safe(root, subfolder, path, self._protected(),
                                    allow_outside_root=allow_outside_root)
        if not target.exists():
            raise FileToolError("not_found", "Arquivo não encontrado.",
                                next_step="Confirme o caminho com list_directory.",
                                file_path=path)
        if target.is_dir():
            raise FileToolError("is_dir", "Apenas arquivos individuais podem ser apagados por esta ferramenta.",
                                next_step="Informe o caminho de um arquivo específico.",
                                file_path=path)
        with self.locks.acquire(target, who=who):
            snap = self.snapshots.take(target, who=who, action="delete_file") if keep_copy else None
            try:
                target.unlink()
            except OSError as exc:
                if snap:
                    self.snapshots.discard(snap["id"])
                raise FileToolError("delete_failed", f"Não foi possível apagar: {exc.strerror or exc}. Nada foi alterado.",
                                    next_step="Feche o arquivo em outros programas e tente de novo.",
                                    file_path=path) from None
            undo = self._changed(snap, target, who=who, action="delete_file")
        rel, outside = _display_path(target, base)
        res = {"path": rel, **undo}
        if outside:
            res["scope"] = "extended"
            res["_outside_root"] = True
        return res

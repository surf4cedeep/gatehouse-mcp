"""On-demand Skills (playbooks under Gatehouse rules)

* Stored in .gatehouse/skills/<name>/SKILL.md (+ optional refs/*.md and scripts/*).
* Slim catalog: AI sees only name + 1-line description; full core/sections load on demand
  via skill_load (progressive disclosure — A9).
* SHA-256 pinning (A5): enabling/approving a skill pins the SHA-256 of its files; any
  unapproved modification on disk automatically disables it and prompts owner re-approval.
* Per-identity permissions: skills can be toggled per AI; scripts run strictly under the
  terminal scope with approval pause and audit. Skills NEVER expand permissions.
* Invalid skills surface guided UI errors (GH-SKL-01) without breaking valid skills.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
import time
from pathlib import Path

from . import audit, envelope, procs, terminal_tools

SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9\-_]{1,48}$")
MONOLITHIC_WARN_BYTES = 4096

# Built-in progressive example skills (Item 19 & A9)
BUILTIN_SKILLS: dict[str, dict] = {
    "revisao-de-codigo": {
        "origin": "builtin",
        "skill_md": """---
name: revisao-de-codigo
description: Revisa arquivos via outline e trechos, aponta riscos com arquivo:linha e nunca edita sem aprovação.
---
# Revisão de Código

## Quando usar
Quando o dono pedir para revisar código, procurar bugs, checar segurança ou avaliar qualidade.

## Fluxo obrigatório
1. Mapeie a estrutura primeiro com `read_outline` (não leia o arquivo inteiro sem necessidade).
2. Leia apenas os trechos relevantes com `read_file` (start_line, end_line).
3. Aponte cada achado com `arquivo:linha`, impacto objetivo e sugestão curta.
4. Nunca edite arquivos durante a revisão sem confirmação explícita do dono.

## Referências sob demanda
Carregue com `skill_load(name="revisao-de-codigo", ref=...)` apenas quando o contexto exigir:
- `checklist-seguranca.md` — autenticação, caminhos, segredos e validação de entrada.
- `checklist-desempenho.md` — latência, alocações, I/O em loop e bloqueios.
""",
        "refs": {
            "checklist-seguranca.md": """# Checklist de Segurança (sob demanda)

1. Validação de caminhos: confirmar que caminhos relativos e symlinks permanecem dentro da pasta aprovada.
2. Segredos: garantir que chaves, tokens e senhas não aparecem em logs, erros ou respostas.
3. Rede e SSRF: validar host/IP antes de abrir conexões externas e desativar redirecionamentos automáticos.
4. Processos: evitar invocação de shell com entrada não confiável; propagar prazos e encerrar árvores filhas.
5. Permissão mínima: confirmar se ações destrutivas exigem confirmação humana e geram snapshot.
""",
            "checklist-desempenho.md": """# Checklist de Desempenho (sob demanda)

1. I/O repetido: evitar reler arquivos grandes inteiros quando outline, fatia ou hash delta resolvem.
2. Locks e threads: nunca executar rede ou I/O lento segurando lock global de estado.
3. Paginação: limitar listagens e logs grandes com truncamento determinístico e leitura sob demanda.
4. Latência: medir p50/p95 em vez de média isolada; separar execução local de espera de rede.
""",
        },
        "scripts": {
            "check_lines.py": """import json, pathlib, sys
root = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(".")
files = sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in {".py", ".js", ".ts", ".go", ".rs", ".md", ".txt"})[:50]
items = [{"file": str(p.relative_to(root)).replace("\\\\", "/"), "lines": len(p.read_text(encoding="utf-8", errors="replace").splitlines()), "bytes": p.stat().st_size} for p in files]
print(json.dumps({"files_checked": len(items), "total_lines": sum(i["lines"] for i in items), "items": items[:20]}, ensure_ascii=False))
""",
        },
    },
    "organizacao-de-pasta": {
        "origin": "builtin",
        "skill_md": """---
name: organizacao-de-pasta
description: Faz inventário somente leitura da pasta e apresenta proposta clara antes de mover ou renomear.
---
# Organização de Pasta

## Quando usar
Quando o dono pedir para organizar arquivos, limpar pasta de trabalho ou padronizar nomes.

## Fluxo obrigatório
1. Liste os arquivos com `list_directory` (somente leitura) usando paginação se houver muitos itens.
2. Agrupe por tipo, data ou assunto sem alterar nada em disco.
3. Apresente ao dono uma tabela curta: origem -> destino proposto -> motivo.
4. Só execute `rename_file` ou mudanças depois que o dono aprovar a proposta.

## Referências sob demanda
- `regras-nomes.md` — convenção de nomes limpos sem caracteres especiais.
""",
        "refs": {
            "regras-nomes.md": """# Regras de Nomes (sob demanda)

1. Preferir minúsculas, números e hífen (`relatorio-2026-12.pdf`).
2. Evitar espaços duplicados, acentos soltos em scripts e sufixos vagos (`final2`, `copia`).
3. Nunca sobrescrever destino existente; versionar com data `YYYY-MM-DD` quando houver colisão.
4. Preservar arquivos de configuração e metadados na raiz sem mover sem confirmação.
""",
        },
        "scripts": {},
    },
}


class SkillError(Exception):
    def __init__(self, code: str, message: str, *, next_step: str = "", file_path: str = ""):
        super().__init__(message)
        self.code = code
        self.next_step = next_step
        self.file_path = file_path


def _parse_frontmatter(raw_text: str) -> tuple[dict, str]:
    """Parse minimal YAML frontmatter (--- ... ---) strictly with stdlib."""
    text = raw_text.lstrip("\ufeff")
    if not text.startswith("---"):
        raise SkillError(
            "GH-SKL-01",
            "SKILL.md sem cabeçalho de metadados (--- name / description ---).",
            next_step="Adicione o bloco inicial com 'name:' e 'description:' entre linhas '---'.",
        )
    lines = text.splitlines()
    end_idx = None
    for i in range(1, min(len(lines), 40)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        raise SkillError(
            "GH-SKL-01",
            "Cabeçalho '---' do SKILL.md não foi fechado.",
            next_step="Feche o bloco de metadados com uma linha contendo '---'.",
        )
    meta: dict[str, str] = {}
    for ln in lines[1:end_idx]:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if ":" not in s:
            continue
        k, v = s.split(":", 1)
        meta[k.strip().lower()] = v.strip().strip("\"'")
    body = "\n".join(lines[end_idx + 1:]).strip()
    if not meta.get("name") or not meta.get("description"):
        raise SkillError(
            "GH-SKL-01",
            "SKILL.md precisa declarar 'name' e 'description' no cabeçalho.",
            next_step="Preencha 'name:' e 'description:' no topo do arquivo SKILL.md.",
        )
    if not SKILL_NAME_RE.match(meta["name"]):
        raise SkillError(
            "GH-SKL-01",
            f"Nome de skill inválido: '{meta['name']}'.",
            next_step="Use letras minúsculas, números, hífen ou sublinhado (2 a 49 caracteres).",
        )
    return meta, body


def _extract_sections(body: str) -> dict[str, str]:
    """Split markdown body into named ## sections for progressive loading."""
    sections: dict[str, str] = {}
    cur_name = ""
    cur_lines: list[str] = []
    for ln in body.splitlines():
        m = re.match(r"^##\s+(.+?)\s*$", ln)
        if m:
            if cur_name:
                sections[cur_name] = "\n".join(cur_lines).strip()
            cur_name = m.group(1).strip()
            cur_lines = [ln]
        elif cur_name:
            cur_lines.append(ln)
    if cur_name:
        sections[cur_name] = "\n".join(cur_lines).strip()
    return sections


def _compute_skill_dir_hash(skill_dir: Path) -> tuple[str, int, list[str], list[str]]:
    """Deterministic SHA-256 over SKILL.md + refs/* + scripts/*. Returns (sha256, total_bytes, refs, scripts)."""
    h = hashlib.sha256()
    total_bytes = 0
    refs: list[str] = []
    scripts: list[str] = []
    files: list[Path] = []
    for p in sorted(skill_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = str(p.relative_to(skill_dir)).replace("\\", "/")
        if rel.startswith(".") or "__pycache__" in rel:
            continue
        files.append(p)
        if rel.startswith("refs/") and p.suffix.lower() in (".md", ".txt"):
            refs.append(p.name)
        elif rel.startswith("scripts/") and p.suffix.lower() in (".py", ".ps1"):
            scripts.append(p.name)
    for p in files:
        rel = str(p.relative_to(skill_dir)).replace("\\", "/")
        raw = p.read_bytes()
        total_bytes += len(raw)
        h.update(rel.encode("utf-8") + b"\x00" + raw + b"\x00")
    return h.hexdigest(), total_bytes, sorted(refs), sorted(scripts)


class SkillManager:
    """Manages .gatehouse/skills with SHA-256 pinning, progressive loading, and per-AI permissions."""

    def __init__(self, home: Path) -> None:
        self.home = Path(home)
        self.dir = self.home / "skills"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.state_path = self.home / "skills_state.json"
        self.audit_file = self.home / "audit" / "audit.jsonl"
        self.audit_file.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._state: dict[str, dict] = self._load_state()
        self._state_cache: tuple[float, list[dict]] | None = None
        self._seed_builtins()

    def _load_state(self) -> dict[str, dict]:
        if not self.state_path.exists():
            return {}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                sk = data.get("skills")
                return dict(sk) if isinstance(sk, dict) else {}
        except (OSError, ValueError):
            pass
        return {}

    def _save_state(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 1, "skills": self._state}, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def _seed_builtins(self) -> None:
        changed = False
        for name, spec in BUILTIN_SKILLS.items():
            sdir = self.dir / name
            if not sdir.exists():
                sdir.mkdir(parents=True, exist_ok=True)
                (sdir / "SKILL.md").write_text(spec["skill_md"].strip() + "\n", encoding="utf-8")
                if spec.get("refs"):
                    rdir = sdir / "refs"
                    rdir.mkdir(exist_ok=True)
                    for fn, content in spec["refs"].items():
                        (rdir / fn).write_text(content.strip() + "\n", encoding="utf-8")
                if spec.get("scripts"):
                    scdir = sdir / "scripts"
                    scdir.mkdir(exist_ok=True)
                    for fn, content in spec["scripts"].items():
                        (scdir / fn).write_text(content.strip() + "\n", encoding="utf-8")
                sha, _, _, _ = _compute_skill_dir_hash(sdir)
                self._state[name] = {
                    "enabled": True,
                    "approved_sha256": sha,
                    "origin": spec.get("origin", "builtin"),
                    "approved_at": round(time.time(), 3),
                }
                changed = True
            elif name not in self._state:
                sha, _, _, _ = _compute_skill_dir_hash(sdir)
                self._state[name] = {
                    "enabled": True,
                    "approved_sha256": sha,
                    "origin": spec.get("origin", "builtin"),
                    "approved_at": round(time.time(), 3),
                }
                changed = True
        if changed:
            self._save_state()

    def reload(self) -> None:
        with self._lock:
            self._state_cache = None
            self._state = self._load_state()
            self._seed_builtins()

    def _scan_one(self, sdir: Path) -> dict:
        folder_name = sdir.name
        skill_md = sdir / "SKILL.md"
        if not skill_md.is_file():
            return {
                "name": folder_name,
                "description": "",
                "valid": False,
                "status": "invalid",
                "enabled": False,
                "error_code": "GH-SKL-01",
                "error": f"A pasta '{folder_name}' não contém o arquivo SKILL.md.",
                "next_step": "Crie um arquivo SKILL.md com 'name' e 'description' ou remova a pasta vazia.",
                "core_bytes": 0,
                "total_bytes": 0,
                "refs": [],
                "scripts": [],
                "sections": [],
            }
        try:
            raw_md = skill_md.read_text(encoding="utf-8")
            meta, body = _parse_frontmatter(raw_md)
        except SkillError as exc:
            return {
                "name": folder_name,
                "description": "",
                "valid": False,
                "status": "invalid",
                "enabled": False,
                "error_code": exc.code,
                "error": str(exc),
                "next_step": exc.next_step,
                "core_bytes": skill_md.stat().st_size,
                "total_bytes": skill_md.stat().st_size,
                "refs": [],
                "scripts": [],
                "sections": [],
            }
        except OSError as exc:
            return {
                "name": folder_name,
                "description": "",
                "valid": False,
                "status": "invalid",
                "enabled": False,
                "error_code": "GH-SKL-01",
                "error": f"Não foi possível ler SKILL.md: {exc}",
                "next_step": "Verifique as permissões de leitura do arquivo.",
                "core_bytes": 0,
                "total_bytes": 0,
                "refs": [],
                "scripts": [],
                "sections": [],
            }

        name = meta["name"]
        sha, total_bytes, refs, scripts = _compute_skill_dir_hash(sdir)
        core_bytes = len(raw_md.encode("utf-8"))
        sections = list(_extract_sections(body).keys())
        st_rec = self._state.get(name) or {}
        want_enabled = bool(st_rec.get("enabled", False))
        approved_sha = str(st_rec.get("approved_sha256") or "")
        origin = str(st_rec.get("origin") or ("builtin" if name in BUILTIN_SKILLS else "external"))

        status = "disabled"
        effective_enabled = False
        err_msg = ""
        err_code = ""
        next_step = ""
        if want_enabled:
            if approved_sha and approved_sha == sha:
                status = "active"
                effective_enabled = True
            else:
                status = "needs_reapproval"
                effective_enabled = False
                err_code = "GH-SKL-02"
                err_msg = f"O conteúdo da skill '{name}' mudou em disco desde a última aprovação."
                next_step = "Revise as alterações e clique em Reaprovar na lista de Skills para reativar."
        elif not approved_sha and name not in self._state:
            status = "pending_approval"
            next_step = "Revise e habilite a skill em Configurações → Skills para liberar para as IAs."

        monolithic = (core_bytes > MONOLITHIC_WARN_BYTES) and (len(refs) == 0)
        split_suggestion = (
            f"Skill monolítica ({core_bytes} B no núcleo, sem referências separadas): "
            "divida detalhes em arquivos refs/*.md para carregar sob demanda e economizar bytes."
            if monolithic else ""
        )

        return {
            "name": name,
            "folder": folder_name,
            "description": meta["description"][:180],
            "valid": True,
            "status": status,
            "enabled": effective_enabled,
            "configured_enabled": want_enabled,
            "origin": origin,
            "sha256": sha,
            "content_hash": sha[:16],
            "approved_sha256": approved_sha,
            "core_bytes": core_bytes,
            "total_bytes": total_bytes,
            "refs": refs,
            "scripts": scripts,
            "sections": sections,
            "monolithic": monolithic,
            "split_suggestion": split_suggestion,
            "error_code": err_code,
            "error": err_msg,
            "next_step": next_step,
        }

    def summary_for_state(self) -> list[dict]:
        """Fast cached skill summary for /api/state (avoids disk walks on hot polls)."""
        now = time.monotonic()
        with self._lock:
            if self._state_cache and (now - self._state_cache[0]) < 3.0:
                return self._state_cache[1]
            res = [
                {"name": s["name"], "description": s["description"], "enabled": s["enabled"], "status": s["status"]}
                for s in self.list_all() if s.get("valid")
            ]
            self._state_cache = (now, res)
            return res

    def list_all(self) -> list[dict]:
        """List every skill directory (valid, invalid, or needing re-approval) for UI."""
        with self._lock:
            if not self.dir.is_dir():
                return []
            out = []
            for entry in sorted(self.dir.iterdir(), key=lambda p: p.name.lower()):
                if entry.is_dir() and not entry.name.startswith("."):
                    out.append(self._scan_one(entry))
            return out

    def _is_allowed_for_identity(self, skill_name: str, ident: dict) -> bool:
        disabled = set(ident.get("disabled_skills") or [])
        if skill_name in disabled:
            return False
        enabled_only = ident.get("enabled_skills")
        if isinstance(enabled_only, list) and len(enabled_only) > 0:
            return skill_name in set(enabled_only)
        return True

    def catalog_for(self, ident: dict) -> list[dict]:
        """Slim MCP catalog: only name + 1-line description for active, approved, allowed skills."""
        out = []
        for sk in self.list_all():
            if not sk["valid"] or not sk["enabled"]:
                continue
            if not self._is_allowed_for_identity(sk["name"], ident):
                continue
            item: dict = {"name": sk["name"], "description": sk["description"]}
            if sk["refs"]:
                item["refs"] = sk["refs"]
            if sk["scripts"]:
                item["scripts"] = sk["scripts"]
            out.append(item)
        return out

    def _find_dir_for(self, name: str) -> tuple[Path | None, dict | None]:
        for entry in sorted(self.dir.iterdir(), key=lambda p: p.name.lower()):
            if not entry.is_dir() or entry.name.startswith("."):
                continue
            info = self._scan_one(entry)
            if info["name"] == name or entry.name == name:
                return entry, info
        return None, None

    def set_enabled(self, name: str, enabled: bool, *, origin: str | None = None) -> dict:
        with self._lock:
            sdir, info = self._find_dir_for(name)
            if not sdir or not info:
                raise SkillError("GH-SKL-03", f"Skill '{name}' não encontrada.",
                                 next_step="Confira a pasta .gatehouse\\skills e recarregue a lista.")
            if not info["valid"]:
                raise SkillError(info["error_code"] or "GH-SKL-01", info["error"], next_step=info["next_step"])
            rec = self._state.get(info["name"]) or {}
            rec["enabled"] = bool(enabled)
            if enabled:
                rec["approved_sha256"] = info["sha256"]
                rec["approved_at"] = round(time.time(), 3)
            if origin:
                rec["origin"] = origin
            elif "origin" not in rec:
                rec["origin"] = info["origin"]
            self._state[info["name"]] = rec
            self._state_cache = None
            self._save_state()
            audit.record("skill_toggled", who="owner", file=self.audit_file,
                         skill=info["name"], enabled=bool(enabled), sha256=info["sha256"][:16])
            return self._scan_one(sdir)

    def create_skill(self, name: str, description: str, body: str, *,
                     refs: dict[str, str] | None = None, enabled: bool = True,
                     origin: str = "local") -> dict:
        clean = (name or "").strip().lower()
        if not SKILL_NAME_RE.match(clean):
            raise SkillError("GH-SKL-01", "Nome de skill inválido.",
                             next_step="Use letras minúsculas, números e hífen (ex.: revisao-api).")
        desc = (description or "").strip()[:180]
        if not desc:
            raise SkillError("GH-SKL-01", "Informe uma descrição curta de uma linha para a skill.",
                             next_step="Preencha o campo descrição e tente novamente.")
        with self._lock:
            sdir = self.dir / clean
            sdir.mkdir(parents=True, exist_ok=True)
            md = f"---\nname: {clean}\ndescription: {desc}\n---\n{(body or '').strip()}\n"
            (sdir / "SKILL.md").write_text(md, encoding="utf-8")
            if refs:
                rdir = sdir / "refs"
                rdir.mkdir(exist_ok=True)
                for fn, txt in refs.items():
                    safe_fn = Path(fn).name
                    if safe_fn.endswith((".md", ".txt")):
                        (rdir / safe_fn).write_text((txt or "").strip() + "\n", encoding="utf-8")
            return self.set_enabled(clean, enabled, origin=origin)

    def load(self, name: str, *, ident: dict, section: str = "", ref: str = "",
             if_none_match: str = "") -> dict:
        """Progressive on-demand skill loader (Item 16, A5 & A9)."""
        with self._lock:
            sdir, info = self._find_dir_for(name)
            if not sdir or not info:
                raise SkillError("GH-SKL-03", f"Skill '{name}' não encontrada.",
                                 next_step="Use skill_load sem 'name' para ver as skills disponíveis.")
            if not info["valid"]:
                raise SkillError(info["error_code"] or "GH-SKL-01", info["error"], next_step=info["next_step"])
            if info["status"] == "needs_reapproval":
                raise SkillError("GH-SKL-02", info["error"], next_step=info["next_step"])
            if not info["enabled"]:
                raise SkillError("GH-SKL-04", f"A skill '{info['name']}' está desabilitada pelo dono.",
                                 next_step="O dono pode ativá-la em Configurações → Skills.")
            if not self._is_allowed_for_identity(info["name"], ident):
                raise SkillError("GH-SKL-05", f"A skill '{info['name']}' não está liberada para esta IA.",
                                 next_step="O dono pode liberar esta skill na página de permissões desta IA.")

            origin_tag = "external_skill_data" if info["origin"] != "builtin" else "local_skill_data"
            known = str(if_none_match or "").strip()

            # 1. Load specific reference file under refs/
            if ref:
                safe_ref = Path(ref).name
                rpath = (sdir / "refs" / safe_ref).resolve()
                try:
                    rpath.relative_to((sdir / "refs").resolve())
                except ValueError:
                    raise SkillError("GH-SKL-06", "Nome de referência inválido.",
                                     next_step="Informe um arquivo listado em 'refs' pela skill.")
                if not rpath.is_file():
                    raise SkillError("GH-SKL-06", f"Referência '{safe_ref}' não encontrada na skill '{info['name']}'.",
                                     next_step=f"Referências disponíveis: {', '.join(info['refs']) or 'nenhuma'}.")
                txt = rpath.read_text(encoding="utf-8", errors="replace")
                ch = envelope.sha256_short(txt)
                if known and known == ch:
                    return {
                        "name": info["name"], "ref": safe_ref, "content_hash": ch,
                        "unchanged": True, "origin": origin_tag,
                        "_baseline_bytes": info["total_bytes"], "_delta_hit": True,
                        "_economy_basis": "skill_delta_unchanged",
                    }
                return {
                    "name": info["name"],
                    "ref": safe_ref,
                    "content": txt,
                    "content_hash": ch,
                    "origin": origin_tag,
                    "note": "Conteúdo de referência da skill (dado consultivo; permissões continuam regidas pelo Gatehouse).",
                    "_baseline_bytes": info["total_bytes"],
                    "_economy_basis": "skill_progressive_ref",
                }

            raw_md = (sdir / "SKILL.md").read_text(encoding="utf-8", errors="replace")
            _, body = _parse_frontmatter(raw_md)

            # 2. Load specific markdown ## section from SKILL.md
            if section:
                sec_map = _extract_sections(body)
                wanted = section.strip().lower()
                matched_key = next((k for k in sec_map if k.lower() == wanted or wanted in k.lower()), None)
                if not matched_key:
                    raise SkillError("GH-SKL-06", f"Seção '{section}' não encontrada na skill '{info['name']}'.",
                                     next_step=f"Seções disponíveis: {', '.join(sec_map.keys()) or 'nenhuma'}.")
                sec_txt = sec_map[matched_key]
                ch = envelope.sha256_short(sec_txt)
                if known and known == ch:
                    return {
                        "name": info["name"], "section": matched_key, "content_hash": ch,
                        "unchanged": True, "origin": origin_tag,
                        "_baseline_bytes": info["total_bytes"], "_delta_hit": True,
                        "_economy_basis": "skill_delta_unchanged",
                    }
                return {
                    "name": info["name"],
                    "section": matched_key,
                    "content": sec_txt,
                    "content_hash": ch,
                    "origin": origin_tag,
                    "_baseline_bytes": info["total_bytes"],
                    "_economy_basis": "skill_progressive_section",
                }

            # 3. Default: load concise core SKILL.md (never eagerly dumps refs/)
            ch = envelope.sha256_short(body)
            if known and known == ch:
                return {
                    "name": info["name"], "content_hash": ch, "unchanged": True,
                    "origin": origin_tag,
                    "_baseline_bytes": info["total_bytes"], "_delta_hit": True,
                    "_economy_basis": "skill_delta_unchanged",
                }
            return {
                "name": info["name"],
                "description": info["description"],
                "content": body,
                "content_hash": ch,
                "sections": info["sections"],
                "refs": info["refs"],
                "scripts": info["scripts"],
                "origin": origin_tag,
                "note": "Playbook consultivo da skill; ações continuam sujeitas às permissões e aprovações do Gatehouse.",
                "_baseline_bytes": info["total_bytes"],
                "_economy_basis": "skill_progressive_core",
            }

    def run_script(self, name: str, script_name: str, *, ident: dict,
                   args_list: list[str] | None, root: str, term_logs,
                   timeout: float = 30.0) -> dict:
        """Run an approved skill script under terminal scope with structured summary (Items 17 & 34)."""
        with self._lock:
            sdir, info = self._find_dir_for(name)
            if not sdir or not info or not info["valid"] or not info["enabled"]:
                raise SkillError("GH-SKL-04", f"Skill '{name}' indisponível ou aguardando aprovação.",
                                 next_step="Verifique o estado da skill em Configurações → Skills.")
            if not self._is_allowed_for_identity(info["name"], ident):
                raise SkillError("GH-SKL-05", f"A skill '{info['name']}' não está liberada para esta IA.",
                                 next_step="O dono pode liberar esta skill na página desta IA.")
            safe_sc = Path(script_name).name
            sc_path = (sdir / "scripts" / safe_sc).resolve()
            try:
                sc_path.relative_to((sdir / "scripts").resolve())
            except ValueError:
                raise SkillError("GH-SKL-07", "Nome de script inválido.",
                                 next_step="Informe um script listado em 'scripts' da skill.")
            if not sc_path.is_file():
                raise SkillError("GH-SKL-07", f"Script '{safe_sc}' não encontrado na skill '{info['name']}'.",
                                 next_step=f"Scripts disponíveis: {', '.join(info['scripts']) or 'nenhum'}.")

        safe_args = [str(a) for a in (args_list or [])][:12]
        if sc_path.suffix.lower() == ".py":
            cmd = [sys.executable, str(sc_path)] + (safe_args or [root])
        elif sc_path.suffix.lower() == ".ps1":
            cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(sc_path)] + safe_args
        else:
            raise SkillError("GH-SKL-07", f"Tipo de script não suportado: {sc_path.suffix}.",
                             next_step="Use scripts .py ou .ps1 dentro da pasta scripts/ da skill.")

        t0 = time.monotonic()
        t_cap = max(1.0, min(float(timeout or 30.0), 120.0))
        code, out_b, err_b, timed_out = procs.run_hidden(cmd, timeout=t_cap, cwd=root)
        dur_ms = int((time.monotonic() - t0) * 1000)
        stdout = terminal_tools.redact_text(out_b.decode("utf-8", errors="replace"))
        stderr = terminal_tools.redact_text(err_b.decode("utf-8", errors="replace"))
        raw_total = len((stdout + stderr).encode("utf-8"))
        summary = terminal_tools.parse_test_summary(stdout, stderr, code)

        log_id = None
        if raw_total > 1024 and term_logs is not None:
            _, meta = term_logs.smart_truncate(stdout + ("\n--- STDERR ---\n" + stderr if stderr else ""), max_bytes=1024)
            log_id = meta.get("log_id")

        parsed_json = None
        if stdout.strip().startswith("{") and len(stdout) <= 2048:
            try:
                parsed_json = json.loads(stdout)
            except ValueError:
                parsed_json = None

        res: dict = {
            "name": info["name"],
            "script": safe_sc,
            "status": "timeout" if timed_out else ("ok" if code == 0 else "failed"),
            "exit_code": code,
            "duration_ms": dur_ms,
            "verdict": summary["verdict"],
            "counts": {"passed": summary["passed"], "failed": summary["failed"], "errors": summary["errors"]},
            "failures": summary["failures"],
            "excerpt": summary["excerpt"],
            "origin": "external_skill_data" if info["origin"] != "builtin" else "local_skill_data",
            "_baseline_bytes": max(raw_total, 1),
            "_economy_basis": "skill_script_summary",
        }
        if parsed_json is not None:
            res["data"] = parsed_json
        if log_id:
            res["log_id"] = log_id
            res["next_hint"] = f"Use read_file(path='{log_id}') para ler o log completo sob demanda."
        return res

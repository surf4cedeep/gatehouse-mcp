"""CI budgets for the PUBLISHED profile.

Prints and enforces:
- UI gzip: total <= 40,960 B with >= 2,048 B of headroom;
- tool catalog definition tax: <= 4,110 B (50% of the original 8,220 B);
- catalog + server instructions with read, write and terminal on: <= 1,200 tokens (gh-lextok-1);
- English dictionary (ui/i18n-en.json, fetched only when English is on): <= 32,768 B gzip.

Exit code 1 with cause + next step when a budget is exceeded.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gatehouse import economy, mcp_server, session_benchmark, store, ui_budget  # noqa: E402

UI_GZIP_MAX = 40960
UI_GZIP_HEADROOM = 2048
CATALOG_MAX = 4110
FIXED_TOKENS_MAX = 1200
I18N_EN_GZIP_MAX = 32768


def main() -> int:
    br = ui_budget.ui_gzip_breakdown()
    with tempfile.TemporaryDirectory(prefix="gh_ci_budget_") as td:
        st = store.Store(Path(td))
        st.create_identity("web-claude", preset="web", kind="key", label="Claude")
        disp = mcp_server.MCPDispatcher(st)
        rep = economy.definition_tax_report(disp._tools_for("web-claude"))
        st.update_identity("web-claude", scopes=["read", "write", "terminal"])
        fixed = (session_benchmark.tokens(json.dumps(disp._tools_for("web-claude"), ensure_ascii=False))
                 + session_benchmark.tokens(mcp_server.FRIENDLY_INSTRUCTIONS))
    print(f"UI gzip: {br['total_gzip']} B de {UI_GZIP_MAX} B (folga {br['headroom']} B; mínimo {UI_GZIP_HEADROOM} B)")
    print(f"catálogo: {rep['total_bytes']} B de {CATALOG_MAX} B")
    print(f"catálogo + instruções (leitura, escrita e terminal): {fixed} tokens de {FIXED_TOKENS_MAX}")
    import gzip
    en_gz = len(gzip.compress((ROOT / "gatehouse" / "ui" / "i18n-en.json").read_bytes(), compresslevel=6))
    print(f"dicionário EN (só carrega com inglês ligado): {en_gz} B gzip de {I18N_EN_GZIP_MAX} B")
    fails = []
    if en_gz > I18N_EN_GZIP_MAX:
        fails.append("Dicionário EN acima do orçamento. Próximo passo: remova entradas que não chegam mais à tela "
                     "(gatehouse/i18n_scan.py lista as chaves vivas).")
    if br["total_gzip"] > UI_GZIP_MAX - UI_GZIP_HEADROOM or br["headroom"] < UI_GZIP_HEADROOM:
        fails.append("UI gzip sem a folga de 2 KB. Próximo passo: reduza app.js/app.css "
                     "(veja ui_budget.ui_gzip_breakdown).")
    if rep["total_bytes"] > CATALOG_MAX:
        fails.append("Catálogo acima do orçamento. Próximo passo: encurte descrições/esquemas em "
                     "mcp_server.BUILTIN_TOOLS.")
    if fixed > FIXED_TOKENS_MAX:
        fails.append("Catálogo + instruções acima de 1.200 tokens: toda conversa paga isso. Próximo passo: leve o "
                     "detalhe para TOOL_DESCRIPTIONS_DETAIL (tool_describe) em vez de aumentar BUILTIN_TOOLS.")
    for f in fails:
        print("FALHOU:", f)
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())

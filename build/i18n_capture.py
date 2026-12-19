"""English captures of every section.

Starts a throw-away core (home inside teste-zero/), opens it in headless
Edge with an English system language and, for every proof size, captures every section
and scans the visible text (and placeholder/title/aria-label) for Portuguese.

Checks, in order:
1. first open follows the system: no saved language + English system -> English;
2. the first-use steps (onboarding 1-3) in English;
3. every section (Home, AIs, one AI, Settings and all its tabs, with a pending approval
   card on screen) in English at 960x640, 1200x820, 971x980 and 1600x900;
4. the login pages in English;
5. a manual change persists (PT then EN again, read back from /api/state);
6. the content policy refuses nothing of the panel and refuses an injected script.

Output: teste-zero/i18n-en/*.png and report.json. Exit 1 with cause + next step when any
Portuguese text is left or a check fails.

    python build/i18n_capture.py
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

OUT = ROOT / "teste-zero" / "i18n-en"
RUN = ROOT / "teste-zero" / "i18n-run"
SIZES = [(960, 640), (1200, 820), (971, 980), (1600, 900)]
SECTIONS = ["home", "ais", "ai/web-claude", "settings", "control", "economy", "network",
            "clients", "memory", "skills", "guide"]
EDGE = [Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Microsoft/Edge/Application/msedge.exe"]
PORT_CORE = 19434
PORT_CDP = 19333

# Portuguese residue: accented letters or common Portuguese words. User data on screen
# (the AI label, paths, the file name used by the pending approval) is not text to translate.
_PT = re.compile(
    r"[ãõçÃÕÇáéíóúâêôÁÉÍÓÚÂÊÔ]|\b(?:de|da|dos|das|para|com|sem|não|você|seu|sua|uma|na|ao|"
    r"em|por|que|ou|já|está|pasta|arquivo|arquivos|rede|tente|nenhum|nenhuma|ligado|desligado|"
    r"salvar|abrir|fechar|conectar|aprovar|negar|desfazer|início|sair|copiar|endereço|chave|"
    r"pronto|erro|falha|hoje|semana|agora|ontem|IAs|é|mil|pendentes?|esperando|ativas?|outros|teto)\b",
    re.I)
# built-in skill names are identifiers, like MCP tool names: they do not change
_ALLOWED = re.compile(r"(?:[A-Za-z]:\\\S*|\.gatehouse\S*|nota-de-teste\.txt|organizacao-de-pasta|revisao-de-codigo)")

COLLECT_JS = r"""
(() => {
  const out = [];
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let n;
  while ((n = w.nextNode())) {
    const p = n.parentElement;
    if (!p || p.closest('pre,code,script,style,textarea,[data-no-i18n]')) continue;
    const r = p.getClientRects();
    if (!r.length) continue;
    const cs = getComputedStyle(p);
    if (cs.visibility === 'hidden' || cs.display === 'none') continue;
    const t = n.nodeValue.trim();
    if (t) out.push(t);
  }
  document.querySelectorAll('[placeholder],[title],[aria-label],[alt]').forEach(e => {
    for (const a of ['placeholder', 'title', 'aria-label', 'alt']) { const v = e.getAttribute(a); if (v) out.push(v); }
  });
  out.push(document.title);
  return JSON.stringify({lang: document.documentElement.lang, wait: document.documentElement.classList.contains('gh-wait'), text: out});
})()
"""


def _words(s: str) -> set[str]:
    return set(re.findall(r"[a-zà-ú]{3,}", s.lower()))


def _pt_only_words() -> set[str]:
    """Words that exist only on the Portuguese side of the dictionary: any of them on an
    English screen is a text that escaped translation."""
    d = json.loads((ROOT / "gatehouse" / "ui" / "i18n-en.json").read_text(encoding="utf-8"))
    pt, en = set(), set()
    for k, v in d["exact"].items():
        pt |= _words(k)
        en |= _words(v)
    for k, v in d["tpl"]:
        pt |= _words(k)
        en |= _words(v)
    for x in d.get("same", []):
        en |= _words(x)
    return pt - en


PT_ONLY = _pt_only_words()


def pt_residue(texts: list[str]) -> list[str]:
    bad = []
    for t in texts:
        probe = _ALLOWED.sub(" ", t)
        if _PT.search(probe) or (_words(probe) & PT_ONLY):
            bad.append(t)
    return sorted(set(bad))


class CDP:
    def __init__(self, ws):
        self.ws, self.n, self.refused = ws, 0, []

    async def call(self, method, **params):
        self.n += 1
        my = self.n
        await self.ws.send(json.dumps({"id": my, "method": method, "params": params}))
        while True:
            msg = json.loads(await self.ws.recv())
            entry = (msg.get("params") or {}).get("entry") or {}
            if entry.get("level") == "error" and "Content Security Policy" in entry.get("text", ""):
                self.refused.append(entry["text"])
            if msg.get("id") == my:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})

    async def js(self, expr, await_promise=False):
        r = await self.call("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=await_promise)
        return r.get("result", {}).get("value")

    async def goto(self, url, settle=0.9):
        await self.call("Page.navigate", url=url)
        for _ in range(60):
            await asyncio.sleep(0.15)
            ready = await self.js("document.readyState")
            if ready == "complete":
                break
        # wait for the translator (gh-wait removed) and the first render
        for _ in range(60):
            st = await self.js("(document.documentElement.classList.contains('gh-wait')?'w':'')+(document.querySelector('#stage,main,.card')?'r':'')")
            if st == "r":
                break
            await asyncio.sleep(0.1)
        await asyncio.sleep(settle)

    async def shot(self, path: Path, w, h):
        await self.call("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=False)
        await asyncio.sleep(0.35)
        r = await self.call("Page.captureScreenshot", format="png")
        path.write_bytes(base64.b64decode(r["data"]))


def start_core(home: Path):
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    p = subprocess.Popen([sys.executable, "-c", "import sys; from gatehouse.app import main; sys.exit(main())",
                          "--core-mode", "--no-network",
                          "--port", str(PORT_CORE), "--home", str(home)],
                         cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    line = p.stdout.readline()
    return p, json.loads(line)


def seed(home: Path) -> str:
    from gatehouse import store
    st = store.Store(home)
    _ident, key = st.create_identity("web-claude", preset="web", kind="key", label="Claude")
    return key


def pending_approval(port: int, key: str, root: Path):
    """Leave one approval card on screen: an AI asks to delete a test file."""
    (root / "nota-de-teste.txt").write_text("ok\n", encoding="utf-8")

    def post(body, sid=None):
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
             "Authorization": f"Bearer {key}"}
        if sid:
            h["Mcp-Session-Id"] = sid
        req = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", data=json.dumps(body).encode(), headers=h)
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.headers.get("Mcp-Session-Id"), r.read()

    def run():
        try:
            sid, _ = post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                      "clientInfo": {"name": "i18n-capture", "version": "1"}}})
            post({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                  "params": {"name": "delete_file", "arguments": {"path": "nota-de-teste.txt"}}}, sid)
        except Exception:
            pass
    threading.Thread(target=run, daemon=True).start()


async def main_async(base: str, boot: str, report: dict) -> None:
    import websockets
    tabs = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{PORT_CDP}/json/list", timeout=10).read())
    page = next(t for t in tabs if t.get("type") == "page")
    async with websockets.connect(page["webSocketDebuggerUrl"], max_size=64 * 1024 * 1024) as ws:
        c = CDP(ws)
        await c.call("Page.enable")
        await c.call("Runtime.enable")
        await c.call("Log.enable")
        await c.call("Emulation.setDeviceMetricsOverride", width=1200, height=820, deviceScaleFactor=1, mobile=False)
        await c.goto(boot, settle=1.5)

        # 1. first open follows the system (no saved language, English system)
        st = await c.js("fetch('/api/state',{cache:'no-store'}).then(r=>r.json()).then(d=>JSON.stringify({lang:d.prefs.lang,ob:d.onboarding_needed}))", True)
        st = json.loads(st)
        first = json.loads(await c.js(COLLECT_JS))
        report["first_open"] = {"saved_lang": st["lang"], "html_lang": first["lang"]}
        if st["lang"] or first["lang"] != "en":
            report["failures"].append("Primeira abertura não seguiu o sistema (esperado inglês sem idioma salvo).")

        async def capture(name: str, url: str):
            for w, h in SIZES:
                await c.call("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=False)
                await c.goto(url)
                snap = json.loads(await c.js(COLLECT_JS))
                fn = f"{name.replace('/', '-')}_{w}x{h}.png"
                await c.shot(OUT / fn, w, h)
                res = pt_residue(snap["text"])
                report["captures"].append({"section": name, "size": f"{w}x{h}", "file": fn,
                                           "html_lang": snap["lang"], "pt_residue": res})
                if snap["lang"] != "en":
                    report["failures"].append(f"{name} {w}x{h}: página não ficou em inglês.")
                if res:
                    report["failures"].append(f"{name} {w}x{h}: texto em português: {res[:6]}")

        # 2. first use (onboarding steps)
        if st["ob"]:
            for step in (1, 2, 3):
                await capture(f"onboarding-{step}", f"{base}/?s={step}#onboarding/{step}")
        else:
            report["failures"].append("Primeiro uso não apareceu numa casa nova.")
        csrf_post = ("(async()=>{const s=await (await fetch('/api/state',{cache:'no-store'})).json();"
                     "const r=await fetch('/api/prefs',{method:'POST',headers:{'Content-Type':'application/json',"
                     "'X-Gatehouse-CSRF':s.csrf_token||''},body:JSON.stringify(%s)});return r.status;})()")
        await c.js(csrf_post % json.dumps({"onboarding_done": True}), True)

        # 3. every section, with a pending approval card on Home
        for i, sec in enumerate(SECTIONS):
            await capture(sec, f"{base}/?n={i}#{sec}")

        # 4. login pages (no session needed)
        await capture("login", f"{base}/login")
        await capture("ts-login", f"{base}/ui/ts-login.html?url=")

        # 5. manual change persists
        await c.goto(f"{base}/#home")
        await c.js(csrf_post % json.dumps({"lang": "pt"}), True)
        await c.goto(f"{base}/?p=1#home")
        pt_lang = await c.js("document.documentElement.lang")
        await c.js(csrf_post % json.dumps({"lang": "en"}), True)
        await c.goto(f"{base}/?p=2#home")
        en_lang = await c.js("document.documentElement.lang")
        saved = json.loads(await c.js("fetch('/api/state',{cache:'no-store'}).then(r=>r.json()).then(d=>JSON.stringify(d.prefs.lang))", True))
        report["manual_switch"] = {"after_pt": pt_lang, "after_en": en_lang, "saved": saved}
        if pt_lang != "pt-BR" or en_lang != "en" or saved != "en":
            report["failures"].append(f"Troca manual não persistiu: {report['manual_switch']}")

        # 6. the page policy refuses what does not belong and nothing of the panel's own
        report["policy_refused_own"] = list(c.refused)
        if c.refused:
            report["failures"].append(f"A política de conteúdo recusou algo do próprio painel: {c.refused[:3]}")
        report["injected_script_ran"] = await c.js(
            "(async()=>{const s=document.createElement('script');s.textContent='window.__x=1';document.body.append(s);"
            "const i=document.createElement('div');i.innerHTML='<img src=/nao-existe onerror=window.__x=2>';document.body.append(i);"
            "const o=await fetch('https://example.invalid/').then(()=>1,()=>0);"
            "await new Promise(r=>setTimeout(r,500));return (window.__x||0)+o;})()", True)
        if report["injected_script_ran"] != 0 or len(c.refused) < 3:
            report["failures"].append("A política de conteúdo deixou passar script injetado ou outro endereço.")


def main() -> int:
    edge = next((p for p in EDGE if p.exists()), None)
    if edge is None:
        print("FALHOU: Microsoft Edge não encontrado. Próximo passo: instale o Edge (WebView2 já o traz no Windows 11).")
        return 1
    for d in (RUN, OUT):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
    home = RUN / "home"
    home.mkdir()
    key = seed(home)
    core, ann = start_core(home)
    base = f"http://127.0.0.1:{ann['port']}"
    from gatehouse import store
    root = Path(store.Store(home).root)
    root.mkdir(parents=True, exist_ok=True)
    pending_approval(ann["port"], key, root)
    browser = subprocess.Popen([str(edge), "--headless=new", f"--remote-debugging-port={PORT_CDP}",
                                f"--user-data-dir={RUN / 'edge'}", "--lang=en-US", "--accept-lang=en-US",
                                "--no-first-run", "--disable-extensions", "--hide-scrollbars", "about:blank"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    report: dict = {"profile": "core", "sizes": [f"{w}x{h}" for w, h in SIZES], "captures": [], "failures": []}
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT_CDP}/json/version", timeout=1)
                break
            except Exception:
                time.sleep(0.2)
        asyncio.run(main_async(base, ann["bootstrap_url"], report))
    finally:
        browser.terminate()
        core.terminate()
        for p in (browser, core):
            try:
                p.wait(timeout=10)
            except Exception:
                p.kill()
    (OUT / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    n = len(report["captures"])
    print(f"capturas: {n} em {OUT}")
    for f in report["failures"]:
        print("FALHOU:", f)
    if report["failures"]:
        print("Próximo passo: acrescente as frases que faltam em gatehouse/ui/i18n-en.json "
              "(ou corrija a origem) e rode de novo.")
        return 1
    print("inglês completo: nenhuma frase em português nas capturas; primeira abertura segue o sistema; troca manual persiste.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

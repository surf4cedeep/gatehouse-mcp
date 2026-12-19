"""Visual proof of the Home cards with a very long command.

Starts a throw-away core (home inside teste-zero/), lets one AI run a command of more than
300 characters and another one ask approval for a command just as long, then opens Home in
headless Edge at the four proof sizes. For each size it measures the three cards before and
after the long text: same height, one line each, full text in the tooltip.

It also captures the connection cards (the client already linked to an AI, and two new ones that
claim its name, one of them with its address too), which must offer the owner the choice in words.

Output: teste-zero/ui-proof/*.png and report.json. Exit 1 with the cause when a card grows.

    python build/ui_proof.py
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import threading
import time
import urllib.parse
import urllib.request

import i18n_capture as cap

OUT = cap.ROOT / "teste-zero" / "ui-proof"
RUN = cap.ROOT / "teste-zero" / "ui-proof-run"
CALLBACK = "https://claude.ai/api/mcp/auth_callback"
LONG = "echo " + " ".join(f"passo-{i:02d}-do-comando-bem-comprido" for i in range(1, 12))
MEASURE = r"""JSON.stringify([...document.querySelectorAll('.v11-panel')].map(p=>{
  const r=p.getBoundingClientRect(),s=p.querySelector('.v11-p-sub'),lh=parseFloat(getComputedStyle(s).lineHeight);
  return {h:Math.round(r.height*10)/10,w:Math.round(r.width),lines:Math.round(s.clientHeight/lh),
    cut:s.scrollWidth>s.clientWidth,inside:s.getBoundingClientRect().bottom<=r.bottom,chars:s.title.length,
    page:document.documentElement.scrollWidth<=innerWidth}}))"""


def call(port: int, key: str, tool: str, args: dict) -> str:
    req = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {key}", "Accept": "application/json"},
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}).encode())
    with urllib.request.urlopen(req, timeout=130) as r:
        return r.read().decode("utf-8")


def wait_quietly(*args) -> None:
    try:
        call(*args)
    except OSError:
        pass  # the core closes at the end with the request still waiting: expected


def ask_connection(port: int, name: str, uri: str, cid: str = "") -> None:
    """What a web AI does when it connects: registers itself and opens the approval page."""
    cid = cid or register(port, name, uri)
    q = urllib.parse.urlencode({"response_type": "code", "client_id": cid, "redirect_uri": uri,
                                "code_challenge": "A" * 43, "code_challenge_method": "S256"})
    urllib.request.urlopen(f"http://127.0.0.1:{port}/oauth/authorize?{q}", timeout=10).read()


def register(port: int, name: str, uri: str) -> str:
    req = urllib.request.Request(f"http://127.0.0.1:{port}/oauth/register", headers={"Content-Type": "application/json"},
                                 data=json.dumps({"client_name": name, "redirect_uris": [uri]}).encode())
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())["client_id"]
FIND = "const k=[...document.querySelectorAll('.approval-card')].find(x=>x.querySelector('[data-apr-pg]'));"
PARTS = ("(()=>{" + FIND + "if(!k)return 'null';const y=k.querySelector('[data-apr-yes]'),n=k.querySelector('[data-apr-no]'),"
         "b=k.querySelectorAll('[data-apr-pg]');return JSON.stringify({locked:y.disabled,deny_locked:n.disabled,last:b[1].disabled,"
         "warns:k.innerText.includes('Falta ver o resto'),where:(k.innerText.match(/trecho \\d+ de \\d+/)||[''])[0]})})()")


async def shoot(base: str, boot: str, port: int, keys: dict, report: dict) -> None:
    import websockets
    tabs = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{cap.PORT_CDP}/json/list", timeout=10).read())
    page = next(t for t in tabs if t.get("type") == "page")
    async with websockets.connect(page["webSocketDebuggerUrl"], max_size=64 << 20) as ws:
        c = cap.CDP(ws)
        await c.call("Page.enable")
        await c.call("Runtime.enable")
        await c.goto(boot, settle=1.0)
        await c.js("(async()=>{const s=await (await fetch('/api/state',{cache:'no-store'})).json();"
                   "await fetch('/api/prefs',{method:'POST',headers:{'Content-Type':'application/json','X-Gatehouse-CSRF':s.csrf_token},"
                   "body:JSON.stringify({onboarding_done:true,lang:'pt'})});})()", True)

        async def measure(tag: str) -> dict:
            got = {}
            for w, h in cap.SIZES:
                await c.call("Emulation.setDeviceMetricsOverride", width=w, height=h, deviceScaleFactor=1, mobile=False)
                await c.goto(f"{base}/?t={tag}{w}#home")
                got[f"{w}x{h}"] = json.loads(await c.js(MEASURE))
                await c.shot(OUT / f"{tag}_{w}x{h}.png", w, h)
            return got

        short = await measure("curto")
        answer = await asyncio.to_thread(call, port, keys["runs"], "run_terminal", {"command": LONG})
        if "passo-11" not in answer:
            report["failures"].append(f"O comando comprido não rodou: {answer[:200]}")
        threading.Thread(target=wait_quietly, args=(port, keys["asks"], "run_terminal", {"command": LONG}), daemon=True).start()
        await asyncio.sleep(1.0)
        long_ = await measure("comprido")
        for uri, cid in ((CALLBACK, keys["client"]), (CALLBACK, ""), ("https://outro-lugar.example/cb", "")):
            await asyncio.to_thread(ask_connection, port, "Claude", uri, cid)
        await c.call("Emulation.setDeviceMetricsOverride", width=1200, height=1500, deviceScaleFactor=1, mobile=False)
        await c.goto(f"{base}/?t=conexoes#clients")
        cards = json.loads(await c.js("JSON.stringify([...document.querySelectorAll('.approval-card')].map(x=>x.innerText))"))
        await c.shot(OUT / "conexoes.png", 1200, 1500)
        # A card with more than one part: Approve opens only after the last one, Deny always works.
        threading.Thread(target=wait_quietly, args=(port, keys["asks"], "write_file",
                                                    {"path": "longo.txt", "content": "linha\n" * 60_000}), daemon=True).start()
        await asyncio.sleep(1.5)
        await c.goto(f"{base}/?t=trechos#ais")
        steps = []
        for n in range(12):
            card = json.loads(await c.js(PARTS))
            steps.append(card)
            if n == 0:
                await c.shot(OUT / "trechos_primeiro.png", 1200, 1500)
            if not card or card["last"]:
                break
            await c.js(f"(()=>{{{FIND}k.querySelectorAll('[data-apr-pg]')[1].click()}})()")
            await asyncio.sleep(0.7)
        await c.shot(OUT / "trechos_ultimo.png", 1200, 1500)
        report["parts"] = steps
        if (len(steps) < 2 or not steps[-1] or not steps[-1]["last"] or steps[-1]["locked"] or steps[-1]["warns"]
                or not all(s and s["locked"] and s["warns"] for s in steps[:-1]) or any(s["deny_locked"] for s in steps if s)):
            report["failures"].append(f"Cartão de vários trechos: {steps}")
        text = "\n".join(cards)
        for piece in ("quer se reconectar", "web-claude-web", "Um cliente novo diz ser Claude", "registrado há", "outro-lugar.example",
                      "Criar nova", "Usar a existente"):
            if piece not in text:
                report["failures"].append(f"Cartão de conexão sem '{piece}': {text[:600]}")
    for size in short:
        for i, (a, b) in enumerate(zip(short[size], long_[size])):
            name = ("IA", "pendentes", "economia")[i]
            if a["h"] != b["h"] or b["lines"] != 1 or not b["inside"] or not b["page"]:
                report["failures"].append(f"{size} card {name}: {a} -> {b}")
        if len({x["h"] for x in long_[size]}) != 1 or not all(x["cut"] and x["chars"] > 300 for x in long_[size][:2]):
            report["failures"].append(f"{size}: alturas diferentes na fileira ou texto completo ausente: {long_[size]}")
    report.update(command_chars=len(LONG), short=short, long=long_)


def main() -> int:
    edge = next((p for p in cap.EDGE if p.exists()), None)
    if edge is None:
        print("FALHOU: Microsoft Edge não encontrado. Próximo passo: instale o Edge (WebView2 já o traz no Windows 11).")
        return 1
    for d in (RUN, OUT):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
    from gatehouse import oauth, store
    st = store.Store(RUN / "home")
    (RUN / "ws").mkdir()
    st.set_root(str(RUN / "ws"))
    st.set_session_profile("total")
    keys = {}
    for who, label, mode in (("runs", "Claude", "none"), ("asks", "Gemini", "always")):
        _, keys[who] = st.create_identity(f"web-{label.lower()}", preset="dev", kind="key", label=label)
        st.update_identity(f"web-{label.lower()}", approval=mode)
    st.create_identity("web-claude-web", preset="web", kind="oauth", label="Claude")
    oa = oauth.OAuthServer(st)
    keys["client"] = oa.register_client({"client_name": "Claude", "redirect_uris": [CALLBACK]})[0]["client_id"]
    oa._clients[keys["client"]]["identity"] = "web-claude-web"
    oa._save()
    st.bind_oauth_client("web-claude-web", client_id=keys["client"], client_name="Claude", origins=["https://claude.ai"])
    core, ann = cap.start_core(RUN / "home")
    browser = subprocess.Popen([str(edge), "--headless=new", f"--remote-debugging-port={cap.PORT_CDP}",
                                f"--user-data-dir={RUN / 'edge'}", "--lang=pt-BR", "--no-first-run",
                                "--disable-extensions", "--hide-scrollbars", "about:blank"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    report: dict = {"failures": []}
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{cap.PORT_CDP}/json/version", timeout=1)
                break
            except OSError:
                time.sleep(0.2)
        asyncio.run(shoot(f"http://127.0.0.1:{ann['port']}", ann["bootstrap_url"], ann["port"], keys, report))
    finally:
        for p in (browser, core):
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        for _ in range(20):
            shutil.rmtree(RUN, ignore_errors=True)
            if not RUN.exists():
                break
            time.sleep(0.3)
    (OUT / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    for size in report.get("long", {}):
        print(size, "altura", [x["h"] for x in report["short"][size]], "->", [x["h"] for x in report["long"][size]],
              "· texto no tooltip", [x["chars"] for x in report["long"][size]])
    for f in report["failures"]:
        print("FALHOU:", f)
    return 1 if report["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

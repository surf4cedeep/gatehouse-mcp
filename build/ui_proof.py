"""Visual proof of the Home cards with a very long command.

Starts a throw-away core (home inside teste-zero/), lets one AI run a command of more than
300 characters and another one ask approval for a command just as long, then opens Home in
headless Edge at the four proof sizes. For each size it measures the three cards before and
after the long text: same height, one line each, full text in the tooltip.

It also captures the connection cards (the client already linked to an AI, and two new ones that
claim its name, one of them with its address too), which must offer the owner the choice in words.

A request with several parts can be approved or denied from the first one; while a part was not
seen, the card says so. Every part opens at the top with its first line whole, also when the
page was being scrolled with the pointer over the card. The card of a command that runs a script
shows that script, or the reason why it cannot (only then Approve stays closed).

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
         "warns:/Há trechos que você ainda não viu|There are parts you have not seen yet/.test(k.innerText),"
         "where:(k.innerText.match(/(trecho|part) \\d+ (de|of) \\d+/)||[''])[0],undo_off:/não poderá ser desfeita|cannot be undone: the undo copy is off/.test(k.innerText)})})()")
# The content box of that card: is its first line whole, and does it end at the end of a line?
BOX = ("(()=>{" + FIND + "const e=k.querySelector('[data-apr-args]'),r=e.getBoundingClientRect(),g=document.createRange();"
       "g.setStart(e.firstChild,0);g.setEnd(e.firstChild,1);const l=g.getBoundingClientRect(),s=document.querySelector('#stage');"
       "return JSON.stringify({scrolled:e.scrollTop,first_whole:l.top>=r.top&&l.bottom<=r.bottom,"
       "cut_below:Math.round((e.clientHeight-8)%18),page:s.scrollTop,page_max:s.scrollHeight-s.clientHeight})})()")

SCRIPT = ("(()=>{const k=[...document.querySelectorAll('.approval-card')].find(x=>x.innerText.includes('NAME'));if(!k)return 'null';"
          "const y=k.querySelector('[data-apr-yes]'),n=k.querySelector('[data-apr-no]'),b=[...k.querySelectorAll('[data-apr-pg]')].slice(-2);"
          "if(b[1]&&!b[1].disabled&&STEP)b[1].click();return JSON.stringify({locked:y.disabled,deny_locked:n.disabled,"
          "last:!b[1]||b[1].disabled,warns:/Há trechos que você ainda não viu|There are parts you have not seen yet/.test(k.innerText),text:k.innerText.slice(0,1500),end:k.innerText.slice(-600)})})()")


async def set_lang(c, lang: str) -> None:
    await c.js("(async()=>{const s=await (await fetch('/api/state',{cache:'no-store'})).json();"
               "await fetch('/api/prefs',{method:'POST',headers:{'Content-Type':'application/json','X-Gatehouse-CSRF':s.csrf_token},"
               f"body:JSON.stringify({{lang:'{lang}'}})}});}})()", True)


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
        # A card with more than one part: Approve and Deny work from the first, and the card says
        # what was not seen until the last one shows up.
        threading.Thread(target=wait_quietly, args=(port, keys["asks"], "write_file",
                                                    {"path": "longo.txt", "content": "linha\n" * 60_000}), daemon=True).start()
        await asyncio.sleep(1.5)
        await c.goto(f"{base}/?t=trechos#ais")
        steps = []
        for n in range(12):
            card = json.loads(await c.js(PARTS))
            steps.append(card)
            if not card:
                break
            card.update(json.loads(await c.js(BOX)))
            if card["last"]:
                break
            # Leave this part scrolled: the next one has to open at the top all the same.
            await c.js(f"(()=>{{{FIND}k.querySelector('[data-apr-args]').scrollTop=77}})()")
            await c.js(f"(()=>{{{FIND}k.querySelectorAll('[data-apr-pg]')[1].click()}})()")
            await asyncio.sleep(0.7)
        await c.shot(OUT / "trechos_ultimo.png", 1200, 1500)
        report["parts"] = steps
        if (len(steps) < 2 or not all(steps) or not steps[-1]["last"] or steps[-1]["warns"] or not all(s["warns"] for s in steps[:-1])
                or any(s["locked"] or s["deny_locked"] for s in steps)):
            report["failures"].append(f"Cartão de vários trechos: {steps}")
        if not all(s and s["undo_off"] for s in steps):
            report["failures"].append("IA nova: o cartão não avisou que a ação fica sem desfazer")
        if not all(s and s["first_whole"] and s["scrolled"] == 0 and s["cut_below"] == 0 for s in steps):
            report["failures"].append(f"Trecho aberto com linha cortada: {steps}")
        # A fresh page at part 1, in both languages, reached with the wheel over the card.
        for lang in ("pt", "en"):
            await set_lang(c, lang)
            await c.call("Emulation.setDeviceMetricsOverride", width=1200, height=820, deviceScaleFactor=1, mobile=False)
            await c.goto(f"{base}/?t=trecho1-{lang}#ais", settle=1.5)
            for _ in range(60):
                await c.call("Input.dispatchMouseEvent", type="mouseWheel", x=450, y=450, deltaX=0, deltaY=24)
                await asyncio.sleep(0.06)
                box = json.loads(await c.js(BOX))
                if box["scrolled"] or box["page"] >= box["page_max"] - 1:
                    break
            await c.js(f"(()=>{{{FIND}k.scrollIntoView({{block:'center'}})}})()")
            await asyncio.sleep(0.4)
            first = {**box, **json.loads(await c.js(PARTS)), "after": json.loads(await c.js(BOX))}
            await c.shot(OUT / f"trecho1_{lang}.png", 1200, 820)
            report[f"first_part_{lang}"] = first
            if (not box["page"] or box["scrolled"] or not first["after"]["first_whole"] or first["locked"] or not first["warns"]
                    or " 1 " not in first["where"] or not first["undo_off"]):
                report["failures"].append(f"Trecho 1 ({lang}): {first}")
            # The page of an AI that was just created: copy off, and what turning it on does and costs.
            await c.call("Emulation.setDeviceMetricsOverride", width=1200, height=1300, deviceScaleFactor=1, mobile=False)
            await c.goto(f"{base}/?t=copia-{lang}#ai/web-claude", settle=1.5)
            undo = json.loads(await c.js("(()=>{const e=document.querySelector('[data-ai-undo]');if(!e)return 'null';"
                                         "e.scrollIntoView({block:'center'});let r=e;while(r&&!r.innerText?.includes('500 MB'))r=r.parentElement;"
                                         "return JSON.stringify({on:e.checked,text:r?r.innerText.slice(0,900):''})})()"))
            await asyncio.sleep(0.3)
            await c.shot(OUT / f"copia_{lang}.png", 1200, 1300)
            report[f"undo_page_{lang}"] = undo
            said = {"pt": ("Sem desfazer", "permite desfazer", "sem criptografia"), "en": ("No undo", "lets you undo", "unencrypted")}[lang]
            if not undo or undo["on"] or not all(w in undo["text"] for w in said):
                report["failures"].append(f"Página da IA, cópia para desfazer ({lang}): {undo}")
        await c.call("Emulation.setDeviceMetricsOverride", width=1200, height=1500, deviceScaleFactor=1, mobile=False)
        # The script that a command runs is on the card.
        for name in ("curto.py", "comprido.py", "ausente.py"):
            threading.Thread(target=wait_quietly, args=(port, keys["asks"], "run_terminal", {"command": f"python {name}"}), daemon=True).start()
        await asyncio.sleep(1.5)
        for lang in ("pt", "en"):
            await set_lang(c, lang)
            await c.goto(f"{base}/?t=scripts-{lang}#ais", settle=1.5)
            seen = {}
            for name in ("curto.py", "comprido.py", "ausente.py"):
                seen[name] = [json.loads(await c.js(SCRIPT.replace("NAME", name).replace("STEP", "0")))]
                while seen[name][-1] and not seen[name][-1]["last"] and len(seen[name]) < 9:
                    await c.js(SCRIPT.replace("NAME", name).replace("STEP", "1"))
                    await asyncio.sleep(0.7)
                    seen[name].append(json.loads(await c.js(SCRIPT.replace("NAME", name).replace("STEP", "0"))))
            await c.shot(OUT / f"scripts_{lang}.png", 1200, 2600)
            report[f"scripts_{lang}"] = seen
            short_, full, gone = (seen[n] for n in ("curto.py", "comprido.py", "ausente.py"))
            why = {"pt": "não existe neste momento", "en": "does not exist at this moment"}[lang]
            if not short_[0] or short_[0]["locked"] or "conteudo curto" not in short_[0]["text"] or "SHA-256" not in short_[0]["text"]:
                report["failures"].append(f"Cartão do script curto ({lang}): {short_}")
            if (len(full) != 3 or any(s["locked"] for s in full) or [s["warns"] for s in full] != [True, True, False]
                    or "fim do script" not in full[-1]["end"]):
                report["failures"].append(f"Cartão do script comprido ({lang}): {[(s['locked'], s['warns'], s['end'][-200:]) for s in full if s]}")
            if not gone[0] or not gone[0]["locked"] or why not in gone[0]["text"] or any(s["deny_locked"] for x in seen.values() for s in x):
                report["failures"].append(f"Cartão do script ausente ({lang}): {gone}")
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
    (RUN / "ws" / "curto.py").write_text("print('conteudo curto')\n", encoding="utf-8")
    (RUN / "ws" / "comprido.py").write_text("# linha\n" * 20_000 + "print('fim do script')\n", encoding="utf-8")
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

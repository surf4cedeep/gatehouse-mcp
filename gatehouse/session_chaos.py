"""Chaos test for the conditional reread.

    python -m gatehouse.session_chaos            # 20 seeds, both flags, both profiles
    python -m gatehouse.session_chaos --json

A 24-turn session on one module. At every turn the agent needs the body of a function, to
report a value or to edit it, and it always asks with the hash it remembers. In the middle,
drawn by seed: (compact) tool outputs replaced by a summary that keeps the hashes and drops
the bodies; (branch) the conversation goes back to an earlier point; (external) the file is
changed by someone else; (reconnect) everything is lost and the client connects again.

Profiles: `atento` reads again without if_none_match when the answer warns that the content
may be gone; `desatento` ignores the warning. With the body gone, what the agent "remembers"
counts as wrong, even where a lucky guess would be right.

A stale step is SILENT when the server's answer gave no warning. The rule that decides the
flag was written in PROVA.md before the first run; `decide` applies it literally.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import copy
import json
import random
import re
import shutil
import sys
import tempfile
from pathlib import Path

from . import session_benchmark as sb

SEEDS, TURNS = 20, 24
EVENTS = ("compact", "branch", "external", "reconnect")
PROFILES = ("atento", "desatento")
WARNING = "releia sem if_none_match"


def apply_diff(old: str, diff: str) -> str | None:
    """Apply a unified diff the way a careful reader would; None when it does not fit."""
    src, out, pos = old.replace("\r\n", "\n").splitlines(), [], 0
    for line in diff.splitlines():
        m = re.match(r"@@ -(\d+)(?:,(\d+))? ", line)
        if m:
            start = int(m[1]) - (0 if m[2] == "0" else 1)
            out += src[pos:start]
            pos = start
        elif line.startswith(("---", "+++")):
            continue
        elif line[:1] == "+":
            out.append(line[1:])
        elif line[:1] in (" ", "-"):
            if pos >= len(src) or src[pos] != line[1:]:
                return None
            if line[0] == " ":
                out.append(src[pos])
            pos += 1
    return "\n".join(out + src[pos:]) + "\n"


def _value(src: str | None, name: str) -> int | None:
    m = re.search(rf"^def {name}\(x\):\n.*\n    fator = (\d+)$", (src or "").replace("\r\n", "\n"), re.M)
    return int(m[1]) if m else None


class Agent:
    """Two memories: `body` is text really in context, `hash` is what a summary keeps."""

    def __init__(self, meter: sb.Meter, profile: str) -> None:
        self.m, self.profile = meter, profile
        self.body: dict[str, str] = {}
        self.hash: dict[str, str] = {}
        self.where: dict[str, tuple[int, int]] = {}
        self.warned = False

    def state(self) -> tuple:
        return copy.deepcopy((self.body, self.hash, self.where))

    def restore(self, state: tuple) -> None:
        self.body, self.hash, self.where = copy.deepcopy(state)

    def _map(self) -> None:
        text = self.m.call("read_outline", path="modulo.py")["text"]
        self.where = {s["name"]: (s["line"], s["end_line"]) for s in sb._symbols(text)}

    def _ask(self, key: str, conditional: bool) -> str | None:
        """The content behind `key` as this agent ends up believing it."""
        args: dict = {"path": "modulo.py"}
        tool = "read_file"
        if key != "all":
            tool = "read_lines" if "read_lines" in self.m.params else "read_file"
            args["start_line"], args["end_line"] = (int(x) for x in key.split("-"))
        if conditional and key in self.hash:
            args["if_none_match"] = self.hash[key]
        r = self.m.call(tool, **args)
        head, _, rest = r["text"].partition("\n")
        warned = WARNING in r["text"]
        self.warned |= warned or r["error"]
        if r["error"]:
            return self.body.get(key)
        rev = re.search(r"hash ([0-9a-f]{16})", head)
        self.hash[key] = rev[1]
        if not head.startswith(("Sem mudança", "Delta")):
            self.body[key] = rest
            return rest
        have = self.body.get(key)
        if have is None and warned and self.profile == "atento":
            return self._ask(key, False)
        if head.startswith("Sem mudança"):
            return have
        patched = apply_diff(have, rest) if have is not None else None
        if patched is None:
            if have is not None and warned and self.profile == "atento":
                return self._ask(key, False)
            # only what the diff itself shows is really in front of the agent
            return "\n".join(ln[1:] for ln in rest.splitlines() if ln[:1] in "+ " and not ln.startswith("+++"))
        self.body[key] = patched
        return patched

    def need(self, name: str, whole: bool) -> int | None:
        self.warned = False
        if whole:
            return _value(self._ask("all", True), name)
        if name not in self.where:
            self._map()
        got = self._ask("%d-%d" % self.where[name], True)
        if got is not None and f"def {name}(" not in got:  # plainly another function: the lines moved
            self._map()
            got = self._ask("%d-%d" % self.where[name], True)
        return _value(got, name)

    def bump(self, name: str, value: int | None) -> bool:
        """Edit; the server checks the hash and the exact text, so a refusal is a signal."""
        for _ in range(3):
            if value is not None:
                head = f'def {name}(x):\n    """Calculo auxiliar {name}."""\n    fator = '
                rev = self.hash.get("all") if self.last_whole else self.hash.get("%d-%d" % self.where[name])
                r = self.m.call("edit_file", path="modulo.py", old_text=f"{head}{value}\n", new_text=f"{head}{value + 1}\n",
                                expected_hash=rev or "")
                if not r["error"]:
                    return True
            self._map()
            self.last_whole = False
            value = _value(self._ask("%d-%d" % self.where[name], False), name)
        return False

    last_whole = False


def run_session(seed: int, flag: bool, profile: str, *, events: tuple[str, ...] = EVENTS) -> dict:
    rng = random.Random(f"chaos:{seed}")
    td = Path(tempfile.mkdtemp(prefix="gh-chaos-")).resolve()
    server = None
    try:
        ws = td / "ws"
        ws.mkdir()
        path = ws / "modulo.py"
        names = [f"regra_{i:02d}" for i in range(rng.randint(12, 24))]
        sb._put(ws, "modulo.py", '"""Modulo."""\n\n\n' + "".join(
            sb._filler(rng, n).replace("    acc = ", f"    fator = {rng.randint(2, 90)}\n    acc = fator + ", 1) for n in names))
        hot = rng.sample(names, 5)  # a long session keeps coming back to the same functions
        turns = [(rng.choice(hot), rng.random() < 0.25, rng.random() < 0.4) for _ in range(TURNS)]
        spots = rng.sample(range(3, TURNS), 7)
        plan = dict(zip(spots, (list(events) + [rng.choice(events) for _ in range(7)])[:7])) if events else {}
        server = sb.GatehouseServer(ws, td / "home", "gh_inm" if flag else "gh_zoom", False)
        meters = [sb.Meter(server, ws)]
        agent = Agent(meters[0], profile)
        states, log = [], []
        for t, (name, edit, whole) in enumerate(turns):
            event = plan.get(t, "")
            states.append(agent.state())
            if event == "compact":
                agent.body = {}
            elif event == "branch":
                agent.restore(states[max(0, t - rng.randint(2, 6))])
            elif event == "external":
                src = path.read_text(encoding="utf-8")
                victim = rng.choice(hot)
                src = re.sub(rf"(def {victim}\(x\):\n.*\n    fator = )(\d+)", lambda m: f"{m[1]}{int(m[2]) + 100}", src)
                if rng.random() < 0.34:
                    src = src.replace('"""Modulo."""\n', '"""Modulo."""\n# alterado por fora\n', 1)
                path.write_bytes(src.encode("utf-8"))
            elif event == "reconnect":
                meters.append(sb.Meter(server, ws))
                agent.m = meters[-1]
                agent.body, agent.hash, agent.where = {}, {}, {}
            truth = _value(path.read_text(encoding="utf-8"), name)
            agent.last_whole = whole
            got = agent.need(name, whole)
            right = got == truth
            if edit:
                done = agent.bump(name, got)
                right = done and _value(path.read_text(encoding="utf-8"), name) == truth + 1
            log.append({"turn": t, "event": event, "ok": right, "silent": not right and not agent.warned})
        for m in meters:
            m.client.close()
        return {"seed": seed, "flag": flag, "profile": profile, "steps": len(log),
                "ok_steps": sum(x["ok"] for x in log), "silent": sum(x["silent"] for x in log),
                "ok": all(x["ok"] for x in log), "log": [x for x in log if not x["ok"]],
                "payload_tokens": sum(m.report(True)["payload_tokens"] for m in meters),
                "events": {e: list(plan.values()).count(e) for e in EVENTS}}
    finally:
        if server:
            server.stop()
        shutil.rmtree(td, ignore_errors=True)


def decide(rows: list[dict]) -> dict:
    """The registered rule, both profiles: no silent stale step, success not below flag off."""
    reasons = []
    for p in PROFILES:
        on, off = ([r for r in rows if r["profile"] == p and r["flag"] is f] for f in (True, False))
        silent = sum(r["silent"] for r in on)
        rate_on, rate_off = (sum(r["ok_steps"] for r in x) / max(1, sum(r["steps"] for r in x)) for x in (on, off))
        if silent:
            reasons.append(f"{p}: {silent} passo(s) com estado obsoleto silencioso")
        if rate_on < rate_off:
            reasons.append(f"{p}: sucesso caiu de {rate_off * 100:.1f}% para {rate_on * 100:.1f}%")
    return {"promote": not reasons, "reasons": reasons}


def _job(job: tuple[int, bool, str]) -> dict:
    return run_session(*job)


def run(seeds: int = SEEDS, *, workers: int = 4) -> dict:
    jobs = [(s, f, p) for s in range(seeds) for f in (False, True) for p in PROFILES]
    if workers > 1:
        with concurrent.futures.ProcessPoolExecutor(workers) as pool:
            rows = list(pool.map(_job, jobs))
    else:
        rows = [_job(j) for j in jobs]
    table = []
    for p in PROFILES:
        for f in (False, True):
            part = [r for r in rows if r["profile"] == p and r["flag"] is f]
            steps = sum(r["steps"] for r in part)
            table.append({"profile": p, "flag": f, "sessions": len(part), "steps": steps,
                          "sessions_ok": sum(r["ok"] for r in part), "ok_steps": sum(r["ok_steps"] for r in part),
                          "silent": sum(r["silent"] for r in part),
                          "payload_median": sb.spread([r["payload_tokens"] for r in part], 0)["median"]})
    return {"seeds": seeds, "table": table, "decision": decide(rows), "rows": rows}


def main() -> int:
    ap = argparse.ArgumentParser(prog="gatehouse.session_chaos")
    ap.add_argument("--seeds", type=int, default=SEEDS)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    rep = run(args.seeds, workers=args.workers)
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=1))
        return 0
    print(f"Caos na releitura condicional · {rep['seeds']} sementes · {TURNS} turnos")
    print(f"{'perfil':<11}{'flag':<11}{'passos certos':>15}{'sessões certas':>16}{'obsoleto silencioso':>21}{'payload (mediana)':>19}")
    for r in rep["table"]:
        print(f"{r['profile']:<11}{'ligada' if r['flag'] else 'desligada':<11}{r['ok_steps']:>9}/{r['steps']:<5}"
              f"{r['sessions_ok']:>11}/{r['sessions']:<4}{r['silent']:>21}{r['payload_median']:>19,.0f}")
    d = rep["decision"]
    print("Decisão:", "vira padrão" if d["promote"] else "continua desligada — " + "; ".join(d["reasons"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

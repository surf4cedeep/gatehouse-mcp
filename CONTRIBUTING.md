# Contributing to Gatehouse

Thanks for wanting to help. Gatehouse is a local gateway that lets web AIs work on the owner's PC with the owner in command, so every change is judged first by one question: **does the owner stay in control and informed?**

## Ground rules (not up for debate in a PR)

- **Nothing starts by itself.** No service, scheduled task, startup entry or background process. Closing the app ends the core, the network sidecar and the watchdog. The tray is opt-in.
- **No bare errors.** Every failure shows the cause and the next step in plain language. Success is only announced after it was verified.
- **Public numbers need a reproducible proof.** If a PR changes a number in the README or `PROVA.md`, it changes the code that measures it (`python -m gatehouse.benchmark`) in the same PR.
- **The MCP server name is always `Gatehouse`.** Tool names and internal error codes do not change between languages.
- **Clean workspace.** Builds, logs and test data stay inside the repository folder; nothing is written to the user's home during tests (use `GATEHOUSE_HOME` / temp dirs).
- **Child processes** are spawned only through `gatehouse/procs.py` (hidden, inside the kill-on-close Job Object).

## Setup

Requirements: Windows 10/11, Python 3.13, Go (version in `net/go.mod`), Rust stable, Node (for `node --check`).

```powershell
git clone https://github.com/surf4cedeep/gatehouse-mcp.git
cd gatehouse-mcp
```

## Run the three suites (what CI runs)

```powershell
python -W ignore -m unittest discover -s tests -t .
```

```powershell
Push-Location net; go test ./...; go build -ldflags "-H=windowsgui -s -w" -o bin/gatehouse-net.exe .; Pop-Location
```

```powershell
python build/build_exe.py
```

```powershell
Push-Location src-tauri; cargo test; Pop-Location
```

```powershell
python build/ci_budgets.py
```

`build_exe.py` needs the sidecar from the Go step (`net/bin/gatehouse-net.exe`) and PyInstaller (`pip install pyinstaller`). The Rust tests need `src-tauri/embedded/gatehouse-core.exe`, which `build/build_exe.py` produces. `build_exe.py` writes `Gatehouse.exe` to `teste-zero\` and prints its size and SHA-256.

## Pull requests

- One topic per PR; keep unrelated refactors out.
- Add or update a **named test** for the behaviour you change (see `tests/test_security_honesty.py` for the style).
- UI text: add the string in **both** `pt` and `en` (the translation-key scan fails on a missing key).
- Keep the UI gzip budget (≤ 40,960 B with ≥ 2 KB headroom) and the catalog budget (≤ 4,110 B); `build/ci_budgets.py` prints both.
- Fill in the PR template checklist.

## Security issues

Never in a public issue or PR. See [SECURITY.md](SECURITY.md).

## Code of conduct

Participation follows our [Code of Conduct](CODE_OF_CONDUCT.md).

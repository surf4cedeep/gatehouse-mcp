<p align="center">
  <img src="docs/img/logo.svg" alt="Gatehouse" width="120" height="120">
</p>

<h1 align="center">Gatehouse</h1>

<p align="center"><strong>Your web AIs working on your PC.</strong><br><em>The eye that guards the key.</em></p>

<p align="center">
  English / <a href="README.pt-BR.md">Português (BR)</a>
</p>

<p align="center">
  <a href="PROVA.md">Proof</a> · <a href="https://github.com/surf4cedeep/gatehouse-mcp/issues">Issues</a> · <a href="SECURITY.md">Security</a> · <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/release-v1.0.0-5E6BFF" alt="release">
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="license">
  <a href="https://github.com/surf4cedeep/gatehouse-mcp/actions/workflows/ci.yml"><img src="https://github.com/surf4cedeep/gatehouse-mcp/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
</p>

Gatehouse lets the AIs you already use in the browser — Claude, ChatGPT, Gemini — work on your files, with you in command. Each AI gets its own permissions. Destructive actions wait for your click. And if you turn on the undo copy for an AI, what it changes through Gatehouse can be undone.

One file, one HTTPS address, no fixed cost from Gatehouse. (Your AI's plan is yours: ChatGPT may ask for a paid one, such as Plus, to add a custom MCP server.) The core is free and complete.

I built Gatehouse because I use Claude, ChatGPT and Gemini in the browser every day and I was tired of copy-pasting code between them and my editor. I wanted them working on my real files — but on my terms: each AI sees only what I allow, anything destructive waits for my click, and I can undo what they change. I use it on my own PC daily; the numbers below are measured on it, including the ones where Gatehouse loses.

— Bruno, Surface Group


![Gatehouse home](docs/img/home_en_frame.png)

![Approval flow: the AI asks to delete a file and Gatehouse waits for the decision](docs/img/aprovacao.gif)

*The Home counter compares against re-sending whole files every time; against a competent MCP server the measured session median is −27.6%. Both baselines are in [PROVA.md](PROVA.md).*

*The approval pause, recorded on a real PC: ChatGPT asks to delete a file and Gatehouse waits for the decision before anything runs.*

## Contents

- [What it does](#what-it-does)
- [Measured numbers](#measured-numbers)
- [Install and first use](#install-and-first-use)
- [Integrations](#integrations)
- [How it works](#how-it-works)
- [When something goes wrong](#when-something-goes-wrong)
- [Privacy](#privacy)
- [Status](#status)

## What it does
- **One address for every AI.** Claude, ChatGPT and Gemini connect to the same HTTPS address and see only the tools you enabled for each of them — files, memory and the MCP servers you aggregate.
- **Permissions per AI.** Read, edit, terminal and control are separate switches per AI, with an approved folder, call limits and approval modes (always, sensitive only, or none — audit always on; undo copies off by default, switched on per AI).
- **Approve, deny, undo.** Denying leaves the file untouched. Undo is a switch per AI, **off by default**: turn on *Keep a copy to undo* on the AI's page and Gatehouse keeps a copy before each change, which you restore in one click. The cost is disk space, in unencrypted copies inside Gatehouse's internal folder (up to 20 per file, 200 in all and 500 MB). While it is off, what that AI changes cannot be undone, and the approval card, its page and the history say so. Undo covers exactly the files changed by Gatehouse's file tools (create, edit, rename, delete). It does not cover terminal commands, aggregated MCP servers or anything outside your PC (messages sent, uploads, remote changes).
- **The same AI stays the same AI.** When it comes back through the registration you already approved, it keeps its permissions, folder, limits and history, and the previous access ends. A new registration with the same name waits for your choice, even if it claims the same address: name and address are what a client says about itself.
- **Aggregates your MCPs.** Local and remote MCP servers sit in one registry, with per-tool on/off, read or write, and a sensitive flag. The web AI connects once and reaches everything.
- **Skills on demand.** Guides and playbooks in `.gatehouse/skills/` load in layers: the AI sees the lean catalog and pulls only the section it needs.
- **Measured economy.** Reading by map, receiving only what changed, and a lean catalog. The home panel shows the economy in tokens (declared estimate); Settings shows the measured bytes and the method.

![Your AIs, one list](docs/img/ais_en_frame.png)

![Permissions per AI, with the undo-copy switch](docs/img/ai_en_frame.png)

![Memory and aggregated MCPs](docs/img/mcps_en_frame.png)

![Token economy per flow](docs/img/economy_flows_en.png)

![Token economy per session](docs/img/economy_sessions_en.png)

*Both charts are from the 2026-12-18 measurement, with the undo copy on. The tables are from 2026-12-19, with it off, the current default; the two differ by at most 1.6 points.*

## Measured numbers
The benchmark is in this repository and you can run it: `python -m gatehouse.benchmark`. It starts Gatehouse and a plain reference MCP server that always returns whole files, and measures both the same way — request + response, the same gzip rule, latency call by call. Two bases: uncompressed, which is what the model reads, and gzip, which is what crosses the network. Full method, every flow and the floors in [PROVA.md](PROVA.md).

| Flow | Reduction, uncompressed | Reduction, gzip |
|---|---:|---:|
| Find and read a function in a 100 KB file | **96.3%** | **71.3%** |
| Re-read 25 KB that did not change (conditional reread on; off by default) | **97.0%** | **69.9%** |
| Find a symbol in the project | **99.5%** | **93.7%** |
| Composite session (find, re-read, search, edit) | **86.3%** | **68.1%** |
| Aggregated MCP, query and re-query | **44.5%** | −4.2% |
| Tool catalog (one listing) | **48.9%** | **52.8%** |
| Re-read 25 KB unchanged (default) | −0.6% | −6.9% |
| List a folder of 40 files (first time) | −83.2% | −34.0% |
| Read and edit a 5 KB file | −1.1% | −9.1% |
| Create a 500 B file | −17.1% | −17.1% |

**Whole sessions, against a competent server.** The table above compares with a plain server. `python -m gatehouse.session_benchmark` runs complete work sessions also against an MCP server with line reads, grep and symbol search. Median token reduction per session, catalog and instructions included (negative = Gatehouse uses more):

| Session | vs plain server | vs competent server |
|---|---:|---:|
| Large logs, JSON and CI output | **97.7%** | **91.2%** |
| Long session on one module (15–25 turns) | **91.4%** | −27.9% |
| Rename across 8–11 files | **79.3%** | −45.4% |
| Debug across 4–6 files | **55.4%** | −32.4% |
| Worst case: aggregated MCP, files under 5 KB | −13.7% | −9.3% |
| All sessions | **79.3%** | −27.6% |

Against a competent server, Gatehouse saves tokens only on large outputs. Everywhere else, what it adds is permissions, approvals, undo and one address for every AI — and that costs tokens. These are scripted sessions. Real ones were also run: 45 tasks (log analysis, debugging, long multi-turn edits) against ChatGPT, Gemini and Claude on the web on 2026-12-18, each checked against a hidden answer key. 44 of 45 completed correctly, counting retries. Every failed attempt — including one model that edited files without being asked — and the defects the sessions exposed are named in [PROVA.md](PROVA.md). One benchmark session in fifty also had an edit that did not land, cause unconfirmed and not reproduced in 472 further sessions; it is named there too.

Where Gatehouse loses is measured too: every conversation pays about 1,200 tokens of catalog and instructions and each response about 51 of metadata (22–56 depending on the tool), so creating a file, editing a small file and listing a small folder still cost more than on the direct server. Responses cut for size never count as economy.

![Measured economy and Wire Inspector](docs/img/economy_en_frame.png)

## Install and first use
**What you need first**

- **Windows 10 or 11, 64-bit, with Microsoft Edge WebView2.** Windows 11 already has it, and so does nearly every updated Windows 10.
- **For web AIs, a Tailscale account** (the free one is enough). Gatehouse uses it to give your PC a private HTTPS address; you do not need to install Tailscale. Expect two one-time settings in that account: **HTTPS certificates** and **Funnel**. Gatehouse tells you which one is missing and opens the right page. Local programs need none of this.
- **An AI account that accepts custom MCP servers.** It depends on the plan and the country; each [guide](#integrations) says what is required.

**Step by step**

1. **Download** `Gatehouse.exe` from the [latest release](https://github.com/surf4cedeep/gatehouse-mcp/releases/latest). It is a single file: no installer, no admin rights. The release notes print a SHA-256 if you want to check the file is the original.
2. **Open it.** If Windows SmartScreen warns you, choose *More info → Run anyway* (the app is not signed by Microsoft yet). On the first open Gatehouse creates its home in `%USERPROFILE%\.gatehouse` and opens a 3-step setup:
   - **Welcome** → *Start*.
   - **Network** → *Sign in to my network* opens your own private network login (Tailscale) inside the app and closes by itself when done; the screen then shows your HTTPS address. *Use only on this PC* skips this (local AIs only).
   - **Verification** → a self-test lists each check; a failed one shows its own fix button. Then *Go to Home*.
3. **Connect your first AI.** Click **Add AI**, copy the HTTPS address and paste it in your AI as a remote MCP server (custom connector) — Claude, ChatGPT or Gemini. When the AI signs in, Gatehouse shows *New web AI wants to connect*: approve it and that AI appears in the sidebar with its own permissions.
4. **Choose the approved folder** in *Settings → Preferences → Approved folder* and what this AI may do (read, edit, terminal) on its page. Destructive actions pause for your decision on the Home screen, for up to 120 seconds.

Closing the window ends every Gatehouse process, unless you turned on *Minimize to tray*; then the tray's *Quit* is what ends it. Nothing starts with Windows.

## Integrations
Setup guides for each integration:

<table>
  <tr>
    <td align="center" width="25%"><img src="docs/img/icons/claude.svg" width="34" height="34"><br><a href="docs/guias/claude.en.md"><strong>Claude</strong></a><br>OAuth · MCP</td>
    <td align="center" width="25%"><img src="docs/img/icons/openai.svg" width="34" height="34"><br><a href="docs/guias/chatgpt.en.md"><strong>ChatGPT</strong></a><br>OAuth · MCP</td>
    <td align="center" width="25%"><img src="docs/img/icons/gemini.svg" width="34" height="34"><br><a href="docs/guias/gemini.en.md"><strong>Gemini</strong></a><br>OAuth · MCP</td>
    <td align="center" width="25%"><img src="docs/img/icons/openviking.svg" width="34" height="34"><br><a href="docs/guias/openviking.en.md"><strong>OpenViking</strong></a><br>Aggregated MCP · memory</td>
  </tr>
  <tr>
    <td align="center"><img src="docs/img/icons/mcp.svg" width="34" height="34"><br><a href="docs/guias/mcp-generico.en.md"><strong>Any MCP server</strong></a><br>stdio · HTTP</td>
    <td align="center"><a href="docs/guias/programas-locais.en.md"><strong>Local programs</strong></a><br>Manual key · MCP</td>
    <td align="center"><a href="docs/guias/skills.en.md"><strong>Skills</strong></a><br>Progressive loading</td>
    <td align="center"><a href="docs/guias/openviking.en.md"><strong>Your memory</strong></a><br>Aggregated, governed</td>
  </tr>
</table>

The web AIs connect once, at the single Gatehouse address. Memory (OpenViking) and any other MCP server come along on the same connection, under the same permissions, approvals and economy.

## How it works
- **A single file.** `Gatehouse.exe` (Windows) with core and network embedded. On first open it creates its home in `.gatehouse`, brings up its own node with HTTPS and shows the single address to connect your AIs.
- **Nothing starts by itself.** With the app closed, no Gatehouse process exists: no service, no scheduled task, no startup entry. Closing ends everything — or, if you enable it, minimizes to the tray, and the tray's *Quit* ends everything.
- **Approval modes are explicit.** Destructive actions pause for your decision by default. The per-AI "None" mode is your deliberate choice and also skips those pauses — the audit log keeps running, undo copies too if you turned them on, and elevation still pauses. It is never the default for a new AI. Edits flow without a pause, and without an undo copy unless you turn it on for that AI; deletes and overwrites pause. To see every edit first, choose *Always*.
- **No embedded model.** Approvals and summaries are deterministic. Semantic search, when you want it, comes from your external memory — never from a hidden model.
- **Signed updates and restorable backup.** Update manifests are signed (Ed25519) and hash-verified, with automatic rollback if a new version fails its self-test. v1.0.0 ships without an update manifest — in-app updates turn on with the first CI-built release. Versioned backup: with a password, keys and connections go in encrypted (ChaCha20-Poly1305); without one, they are left out, and after restoring you reconnect your AIs.

![Network and route](docs/img/network_en_frame.png)

### The paradigm: Live Bridge + Efficiency Envelope
Everything that crosses Gatehouse goes through the same envelope — files, memory, aggregated MCPs and skills:

1. **A connection that stays.** Persistent sessions with transparent resume: no tunnel rebuilt on every call.
2. **Reference instead of repetition.** Every read has a revision and a handle: the AI queries the part it needs without reading the whole again.
3. **Events for those who listen.** Long jobs and approvals send a notification when they finish, which helps clients that listen to them. Today's web clients mostly do not: they check a long job with `job_status`.
4. **Budget and brake.** Every session has a byte budget and a loop circuit breaker — economy is invisible infrastructure, always on.

What the AI sees is welcoming on purpose: plain descriptions, refusals that name the exact switch you can turn on, and no bypass vocabulary.

![Skills on demand](docs/img/skills_en_frame.png)

## When something goes wrong

- **Windows SmartScreen warns on first open.** The app is not signed by Microsoft yet. Choose *More info → Run anyway*, and check the SHA-256 in the release notes if you want to be sure the file is the original.
- **The app does not open.** Check that Windows is 10 or 11, 64-bit, and install the [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/) from Microsoft, which draws the window. If it still does not open, look in the tray: an instance may already be running. Otherwise open an [issue](https://github.com/surf4cedeep/gatehouse-mcp/issues) with your Windows version and what appears on the screen.
- **The AI says a tool is missing after you changed permissions.** Web clients fix their tool list per conversation. Start a new conversation in that AI — no need to disconnect and reconnect the connector. Gatehouse also shows the exact fix on that AI's page.
- **First connection asks for Tailscale setup.** Web AIs need HTTPS certificates and Funnel allowed on your Tailscale account, a one-time account setting. Gatehouse's verification step names what is missing and links the exact Tailscale page.
- **The AI cannot use the terminal.** Terminal starts off for new AIs. Turn on the *Terminal* switch on that AI's page in Gatehouse; in ChatGPT, also check that `run_terminal` is on in the plugin's own tool list.
- **A call seems stuck.** It is probably waiting for your decision: destructive actions pause on the Home screen, and the taskbar icon flashes while one is pending. Approve or deny there and the AI continues. After 120 seconds without a decision the request is refused and nothing runs; ask the AI again.
- **Memory tools refuse to write.** In the default Web preset memory can read and write, and forgetting still pauses for your approval. If a write is refused, check the memory mode on the AI's page.

## Privacy

Gatehouse runs on your PC and sends no telemetry. Your files, keys and audit log stay in `.gatehouse` on your machine; what leaves or enters is the MCP connection between your AIs and your PC, the Tailscale connection that carries it, the remote MCP servers you register and the update check. What an AI reads goes to that AI's provider, under its terms. Web AIs reach it through Tailscale Funnel: a public HTTPS address that serves only the MCP and sign-in routes, always behind your Gatehouse login and per-AI permissions; the panel, your files and everything else are never exposed. Details and the threat model: [SECURITY.md](SECURITY.md).

## Status
Version 1.0.0 is available. The core is free and complete under Apache-2.0; Premium (support and convenience) comes later, without locking anything essential — it is support, not closed code.

Still to be proven, and named here until they are: the first use on a PC that is not mine, and the panel on a phone through the QR code.

![Settings](docs/img/settings_en_frame.png)

## Code signing policy

Only artifacts built by GitHub Actions from a tagged release of this repository go for signing. Binaries built locally never do. The maintainer approves every release manually before it is signed. Until the SignPath Foundation application is approved, releases are unsigned and the SHA-256 in the release notes is the integrity check.

Team roles: Bruno ([@surf4cedeep](https://github.com/surf4cedeep)) is the author, reviewer and approver for code signing. Contributions from non-committers are reviewed by the maintainer before merging.

Once approved: Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

---

*Gatehouse.*

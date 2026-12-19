# Changelog

All notable changes to Gatehouse. Format based on [Keep a Changelog](https://keepachangelog.com/); versions follow [Semantic Versioning](https://semver.org/).

## [1.0.0] — 2026-12-19

First public release. One file, `Gatehouse.exe` (Windows), free and complete.

### Connection and permissions
- **One HTTPS address for every web AI** (Claude, ChatGPT, Gemini) through the owner's own private network node (Tailscale), with OAuth 2.1 sign-in approved inside the app, plus local programs with keys.
- **Permissions per AI:** read, edit, terminal and screen control as separate switches; approved folder; call limits; approval modes (always / sensitive only / none — never the default).
- **The same AI stays the same AI:** a client already linked to an AI reconnects with its permissions, folder, limits and history, and the new access replaces the old one. A new client that claims the same name (and even the same address), or an AI you revoked, waits for an explicit choice; the card separates fact from claim and says how old the registration is.
- **Live tool catalog:** a change to an AI's permissions or tools sends `notifications/tools/list_changed` to that AI only. A client that keeps the old list gets a guided fix on its page in the panel.

### Approvals and undo
- **Approvals in real time:** the card shows the AI, server, tool, full arguments (long ones in pages, up to the 2 MiB a call may carry) and whether the action can be undone. Deny keeps the file untouched.
- You can approve from the first part; the card says when there are parts you have not seen, and every part opens at the top.
- **Undo in one click** for files changed by Gatehouse's file tools (create, edit, rename, delete), with transactional writes. The copy that makes it possible is a switch per AI, off by default for a new AI (existing AIs keep their setting); while it is off, that is named on the approval card, on the AI's page, in the history and in the answer the AI gets.
- **Alerts outside the window** while something waits for you: taskbar flash, mark on the tray icon and Windows notification, each with its own switch.
- **Long waits do not drop:** while a call waits for your decision the client receives `notifications/progress`, SSE comments or JSON whitespace, whichever it accepts. An action approved after the AI gave up does not run, and the log says so.

### Tools
- Files: read by outline or line range, search with path, line number and passage, and edits of up to 20 swaps in one call: applied in order, all or none, with one undo.
- `context_query`: up to 6 read-only operations in one call (find, symbol, lines, slice, filter, group, json) over an immutable snapshot, with named limits and the origin of every result.
- Terminal with background jobs, paged output, and elevated commands only through the real Windows UAC prompt.
- **Aggregated MCP servers** (local stdio and remote) in one registry, per-tool on/off, read/write and sensitive flag; tools without annotations are treated as destructive.
- **Memory** through an external MCP (e.g. OpenViking) with namespace limits per AI, checked in every argument at any depth.
- **Skills on demand** from `.gatehouse/skills/`, loaded in layers.
- Every tool puts its content in the text block, because some web clients never show `structuredContent` to the model.

### Economy, measured
- 13 tools listed; catalog and instructions cost 1,199 tokens per conversation, kept under 1,200 by a CI budget. Metadata per response: median of 51 tokens.
- `python -m gatehouse.benchmark` compares each flow with a plain MCP server. `python -m gatehouse.session_benchmark` runs whole sessions, also against a competent server, where Gatehouse uses more tokens in 4 of 5 session types and saves on large logs and JSON (91.2%). `python -m gatehouse.session_chaos` drops the context in the middle of a session. See [PROVA.md](PROVA.md).
- Conditional reread (`if_none_match`) sits behind the owner flag `conditional_reread`, **off by default**: in the chaos test an agent that ignores the warning drops from 100% to 96.2% correct steps.
- Panel: tokens in plain language on Home (declared estimate), measured bytes and method in Settings. Cut responses never count as economy.

### App
- **Signed updates**: Ed25519 manifest with expiry, verified again by the native shell right before applying, automatic rollback if the first boot self-test fails. v1.0.0 ships without an update manifest, so in-app updates turn on with the first CI-built release. **Versioned backup**: with a password, secrets go in encrypted; without one, they are left out.
- Optional tray ("closing hides to tray"), single instance, guided first use in 3 steps, self-test with a fix button per check.
- English and Portuguese (Brazil) everywhere the owner looks. The language follows Windows on first open and a manual choice persists. MCP tool names and `GH-` error codes never change.

### Security
- Panel: CSRF token, same-origin `Origin`/`Referer`, JSON only, `Host` validation (DNS rebinding) and `SameSite=Strict` session cookie. The window keeps no previous page and refuses any page that is not the panel.
- Approvals bound to the SHA-256 of the exact arguments shown; expired approvals refused; what runs is the frozen copy the owner saw.
- OAuth: PKCE S256 mandatory for every client; exact `redirect_uri` comparison; refresh tokens only with `offline_access`; requests for another address refused; unapproved registrations expire after 24 h.
- MCP sessions belong to the AI that opened them. The public door closes silent connections and caps simultaneous requests.
- `expected_hash` mandatory for writes that depend on a previous read; `edit_file` keeps the file's encoding (UTF-8 with/without BOM, Windows-1252, Latin-1) and refuses binary files.
- Terminal guard resolves paths (junctions, links, wildcards, `cd`, 8.3 short names) and refuses any operation on Gatehouse's internal folder, delete/move/copy/write outside the approved folder, and commands the owner cannot read on the card — declared a filter, never a sandbox.
- A recursive search that reaches the internal folder from above is refused, and the approval card shows the script a command runs: if the file changes, the approval is void.
- The window only opens the panel, on the panel's port, and the panel carries a content security policy.
- `chaves.txt`, `sessions.json`, `oauth.json` and `aggregates.json` open only for the Windows user who owns them; the audit log masks passwords and tokens before writing.
- Signatures with small-order points are refused in the core as in the Rust shell; new password-encrypted blobs use at least 200,000 PBKDF2 iterations.
- Per-session byte budget reserved atomically before execution, and a brake for repeated identical calls.
- Network proxy never repeats a request after an ambiguous failure (`GH-SRV-502`).
- Audit, terminal history and backups store URLs without credentials or query strings; declared retention (audit 10 MB + 1 file, terminal 2 MB + 1 file).

### Known limits
- Undo does not cover terminal commands, aggregated MCP servers or actions outside the PC.
- The terminal guard is a pattern filter, not a sandbox: an allowed command runs with the owner's privileges.
- Not yet proven: first use on someone else's PC, and the panel on a phone.
- The executable is not yet signed by Microsoft (SmartScreen may warn on first open).

[1.0.0]: https://github.com/surf4cedeep/gatehouse-mcp/releases/tag/v1.0.0

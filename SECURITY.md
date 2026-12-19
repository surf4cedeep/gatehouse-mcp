# Security Policy / Política de segurança

## Reporting / Como reportar

Report vulnerabilities privately through a GitHub **private security advisory** on this repository ("Security" tab → "Report a vulnerability", or <https://github.com/surf4cedeep/gatehouse-mcp/security/advisories/new>). Do not open public issues for security problems. I answer within 7 days. For confirmed issues, a fix or a mitigation plan within 30.

Reporte vulnerabilidades em privado pelo **aviso de segurança privado** do GitHub neste repositório (aba "Security" → "Report a vulnerability", ou <https://github.com/surf4cedeep/gatehouse-mcp/security/advisories/new>). Não abra issues públicas para problemas de segurança. Respondo em até 7 dias. Para problemas confirmados, correção ou plano de mitigação em até 30.

Supported version: the latest `1.x` release. / Versão suportada: a última versão `1.x`.

---

Undo snapshots sit unencrypted inside `.gatehouse`, protected like the files they copy. They never leave your machine, and they exist only for the AIs where you turned the undo copy on: it is off by default.

## Threat model / Modelo de ameaça

### Assets / O que protegemos
- The owner's files inside and outside the approved folder.
- Credentials: AI keys (`chaves.txt`), OAuth tokens and client secrets, the network node state (`tsnet-state/`).
- The integrity of the Gatehouse executable itself (updates).
- The owner's decisions: what an approval means must be exactly what runs.

### Surfaces / Superfícies
| Surface | Who can reach it | Serves |
|---|---|---|
| Public port (Funnel :443) | Internet | only `/mcp`, `/.well-known/oauth-*`, public `/oauth/*` endpoints and icons — everything else is 404 in the Go sidecar allowlist **and** in the core (defense in depth) |
| Private port (tailnet) | devices in the owner's tailnet | app panel + MCP |
| Local (127.0.0.1) | processes on this PC | app panel + MCP |

---

### 1. Updater / Atualizador

**Mechanism.** A release is described by a signed manifest (format v3: version, size, SHA-256, download URL, **expiry**). The signature is Ed25519; the public key is embedded in the app, checked to be a valid prime-order point, and verified with strict verification (`verify_strict` in the Rust shell, an equivalent stdlib check in the core). The private key is kept **offline by the owner** and never enters the repository.

| Threat | Defense |
|---|---|
| Compromised download host or CDN serves a malicious binary | Size and SHA-256 must match the signed manifest, whose Ed25519 signature must verify; otherwise nothing is installed and the owner sees a guided error. |
| Attacker replays an old, vulnerable but validly signed release | Downgrade refused (version must be greater); the manifest carries an expiry and an expired notice is rejected (`GH-UPD-09`). |
| Redirect to another address during download | Only HTTPS → HTTPS redirects are followed (release downloads on GitHub need them); any other is refused (`GH-UPD-10`). What arrives still has to match the signed size and SHA-256. |
| Staged file swapped between download and apply (TOCTOU) | The Rust shell re-verifies signature, size, hash and downgrade on the staged file **immediately before** replacing the executable; failure marks the update `rejected`. |
| Broken update bricks the app | First boot after an update runs a self-test; on failure the previous executable is restored automatically with a plain-language notice. |
| Embedded key replaced by an invalid/weak point | Invalid key disables the updater with a guided error (`GH-UPD-08`); nothing is installed. |
| Signing key compromise | Out of the updater's control: the owner rotates the key and ships a new release; users must download that release manually. |

Updates are never applied silently: the owner sees the new version and confirms.

### 2. Panel (local and tailnet) / Painel

| Threat | Defense |
|---|---|
| Cross-site request forgery from a page open in the owner's browser | A state-changing request whose `Origin` or `Referer` is another site is refused. When the browser sends neither, the per-session HMAC token in `X-Gatehouse-CSRF` is required instead. Every one also needs `Content-Type: application/json`. The session cookie is `HttpOnly; SameSite=Strict`, and `Secure` on the private HTTPS address. |
| DNS rebinding (an attacker domain resolving to 127.0.0.1) | The `Host` header must be one of the panel's own names (localhost / the node's tailnet name); anything else is refused. |
| Panel reached from the internet | The public port answers 404 for every panel and API route, in two independent layers. |
| Approval card shows one thing and something else runs | The card shows identity, server, tool, **full arguments** and real reversibility; long arguments come in parts, every part reachable, and the card says when there are parts you have not seen (you can approve without opening them all); approving requires the exact SHA-256 of those arguments; what executes is the frozen copy the owner saw; changed arguments need a new approval. A terminal command that runs a script file shows the script too, with its path, size and hash; if the file changes before it runs, the approval is void, and a script that cannot be shown cannot be approved. |
| Late approval of an expired request | `decide()` refuses approvals after `expires_at`; the waiting call is denied (race-tested). |
| Undo restores over a concurrent AI write | Restore takes the same per-file lock as writes; writes are transactional (temp file + atomic replace). |

### 3. MCP and OAuth

- OAuth 2.1 with **PKCE S256 mandatory for every client** (confidential ones included) and **exact** `redirect_uri` comparison (no prefix matching). Access tokens live 1 h; refresh tokens rotate and are issued only when `offline_access` was asked for; codes live 5 min. A token without the `mcp` scope opens nothing, and a request whose `resource` is another address is refused.
- A reconnection keeps an AI's permissions only through a client already linked to it. A new client that claims the same name and address waits for the owner's choice.
- The public door has limits: connections that open and say nothing are closed, there is a ceiling of simultaneous requests, up to 3 pending sign-ins per client, and a registration nobody approved expires after 24 h.
- An MCP session belongs to the AI that opened it: another AI can neither take it over nor close it.
- Tools aggregated from other MCP servers without annotations are treated as **destructive** and pause for approval. Annotations are what the server says about itself: Gatehouse **trusts** a `readOnlyHint` and cannot check it. Register only servers you trust, or mark the tool as sensitive so it always pauses.
- Writes that depend on a previous read require `expected_hash`; a stale file is never overwritten.
- Per-session byte budget is reserved atomically before execution.
- The Go proxy never repeats a non-idempotent request after an ambiguous failure (connection lost after the request was sent): it returns `GH-SRV-502` and lets the owner/AI check first.

### 4. Data at rest / Dados em repouso

- Keys in plaintext only in `chaves.txt` inside the Gatehouse home; configuration stores hashes. `chaves.txt`, `sessions.json`, `oauth.json` and `aggregates.json` are readable only by the Windows user who owns them, and so is every file of a full backup folder (on a disk without per-user permissions, such as FAT, this is not possible and the log says so).
- Audit, terminal history and backups never contain file contents or secret-named fields; known token shapes in free text are masked before writing; URLs are stored without `user:password@` and without query strings.
- **Retention:** audit log up to 10 MB plus one previous file; terminal history up to 2 MB plus one previous file. All of it stays on this PC.
- A backup with a password carries keys and connections encrypted (ChaCha20-Poly1305). Without a password it leaves them out. Log entries written by older versions are masked again in the copy.

---

## Declared limits / Limites declarados

- The terminal guard is a **filter of known patterns, never a sandbox**. It refuses: (1) any operation, reading included, whose named path resolves to Gatehouse's internal folder, following junctions, symbolic links, wildcards, `cd` and 8.3 short names, and any recursive listing that reaches that folder from above, alone or feeding a pipeline; (2) delete, move, copy or write outside the approved folder; (3) formatting or partitioning disks; (4) commands the owner cannot read on the card: encoded, put together only when they run, or searching from a folder that is only known at that moment. It does **not** look inside the programs a command starts: a Python script or a build tool can reach whatever the Windows user can. That is why the approval card shows the script a command names (Python, Node, PowerShell and batch files inside the approved folder) before you approve. What that script imports or calls, and what `npm run`, `python -m unittest` or a build tool loads by itself, is not shown. Listings written in WSL form (`wsl find /mnt/c/Users ...`) are outside the pattern coverage and rely on that same approval barrier. The terminal runs with the permissions of the Windows user, and approving each call is the main barrier. Terminal is off by default for web AIs.
- Undo covers only files changed by Gatehouse's file tools (create, edit, rename, delete). Terminal commands, aggregated MCP servers and anything outside this PC cannot be undone by Gatehouse.
- `edit_file` can replace the whole content of a file and, as an edit, it **flows without pausing**. The undo copy is off by default, so by default nothing brings the previous content back; turn on *Keep a copy to undo* on the AI's page to have it. `write_file` over an existing file and `delete_file` pause. To pause every edit, set the AI's approval mode to *Always*.
- Screen control (computer use) is off by default.
- Elevation only through the real Windows UAC prompt; never bypassed.
- Nothing starts by itself: no service, scheduled task or startup entry. Closing the app ends the core, the network sidecar and the watchdog.

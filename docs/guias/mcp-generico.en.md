# Integration guide — Any MCP server

**Type:** stdio · HTTP

1. In Settings → Memory & MCPs, click Add server.
2. Local (stdio): enter the server's command. It runs under a Job Object, without a shell, and starts only when called — and Gatehouse warns that the process runs with your Windows user's privileges.
3. Remote (HTTP): enter the address. Gatehouse protects against SSRF (pinned DNS, private networks and metadata blocked; Tailscale range optional).
4. Adjust per tool: on/off, read or write, sensitive flag. The web AI sees only what you enabled.

---

[← All integrations](../../README.md#integrations)

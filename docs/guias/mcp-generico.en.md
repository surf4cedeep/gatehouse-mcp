# Integration guide — Any MCP server

**Type:** stdio · HTTP

1. In **Settings → Memory & MCPs**, click **+ Register MCP**. Fill in the prefix (it becomes the start of the tool names, as in `docs__`) and the name.
2. **Server on this PC, by command:** choose **Local stdio** and enter the command. It runs without a shell, starts only when called and has your Windows user's privileges: register only what you trust.
3. **Server by address:** choose **HTTP / Tailnet** and enter the URL. Gatehouse blocks private networks and metadata addresses; the Tailscale range is a separate switch.
4. Click **Save and test**.
5. Open **Tools** on the server and set each one: on or off, **Read** or **Write**, **Sensitive** (pauses for your approval). The web AI sees only what you enabled.

What each tool does is what the server itself declares. A tool that declares nothing is treated as destructive and pauses; if the server lies, Gatehouse has no way to know. When in doubt, mark it as sensitive.

---

[← All integrations](../../README.md#integrations)

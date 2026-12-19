# Integration guide — OpenViking (memory)

**Type:** Aggregated MCP · memory

Gatehouse aggregates [OpenViking](https://github.com/volcengine/OpenViking) as an MCP server: your web AIs read and write memory through the same single address, under Gatehouse's permissions and economy.

1. Install and start OpenViking following its own repository (it listens on port 1933 by default). With it running, open Settings → Memory & MCPs in Gatehouse.
2. OpenViking is already in the registry: turn on its switch and check the `ov__*` tools.
3. Per AI, choose which memory tools each one sees (read/write, sensitive).
4. Test: in a new conversation, ask the AI to remember something and then retrieve it.

With OpenViking behind Gatehouse, it can listen on localhost only: Gatehouse is what exposes it, with approval and audit.

---

[← All integrations](../../README.md#integrations)

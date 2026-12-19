# Integration guide — OpenViking (memory)

**Type:** Aggregated MCP · memory

Gatehouse aggregates [OpenViking](https://github.com/volcengine/OpenViking) as an MCP server: your web AIs read and write memory through the same single address, under Gatehouse's permissions.

1. Install and start OpenViking following its own repository (the default port is 1933).
2. **Give Gatehouse the key.** If your OpenViking runs in `dev` mode (no key), skip this step. In key mode, Gatehouse reads the key from OpenViking's own file, `%USERPROFILE%\.openviking\ovcli.conf`. The `ov config` command creates that file; you can also write it by hand:

   ```json
   {"url": "http://127.0.0.1:1933", "api_key": "YOUR-USER-KEY"}
   ```

   Use the key of a **user** (or admin), not the root key: root only administers and is refused for memory. Gatehouse only reads the key and does not copy it into its own files.
3. In Gatehouse, open **Settings → Memory & MCPs**. OpenViking is already in the registry: turn on its switch, click **Test** and check the `ov__*` tools. An `HTTP 401` there means a missing or wrong key: go back to step 2.
4. On each AI's page, under **Memory and approval**, choose **No access**, **Read only** or **Read + write**.
5. Test: in a new conversation, ask the AI to save something to memory and, in another conversation, to retrieve it.

With OpenViking behind Gatehouse, keep it listening on `127.0.0.1` only: Gatehouse is what exposes it, with approval and audit.

Key and file checked against [OpenViking's documentation](https://github.com/volcengine/OpenViking/blob/main/docs/en/reference/config/client.md) on 2026-12-19.

---

[← All integrations](../../README.md#integrations)

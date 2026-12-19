# Integration guide — Local programs

**Type:** manual key · MCP

For a program on this PC that speaks MCP over HTTP: a terminal agent, an editor, a script of yours. It needs no network and no Tailscale account.

1. Open Gatehouse, click **Add AI** and the **Program with a key** tab.
2. Give it a name (lowercase letters, numbers and hyphen), choose the starting permissions and click **Create in 1 click**. Copy the key that appears.
3. In the program, add an MCP server of type HTTP with:
   - address: `http://127.0.0.1:1934/mcp`
   - header: `Authorization: Bearer YOUR-KEY`

   Many programs take a file like this (field names vary; check your program's documentation):

   ```json
   {"mcpServers": {"gatehouse": {"type": "http", "url": "http://127.0.0.1:1934/mcp", "headers": {"Authorization": "Bearer YOUR-KEY"}}}}
   ```

4. In Gatehouse, under **AIs**, open that program's page and set what it may do and when to pause.
5. Test by asking the program to list the files in the approved folder.

**It did not connect?** With Gatehouse closed the address does not exist: open the app. A `401` answer means a wrong or revoked key.

The key is as good as a password. It is also kept in `%USERPROFILE%\.gatehouse\chaves.txt`, which only your Windows user can open. To cut the access, use **Revoke access** on the program's page.

---

[← All integrations](../../README.md#integrations)

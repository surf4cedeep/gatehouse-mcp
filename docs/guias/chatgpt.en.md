# Integration guide — ChatGPT

**Type:** OAuth · MCP

**Plans:** OpenAI's help names Business and Enterprise/Edu for custom MCP servers and says nothing about personal accounts. Expect to need a paid plan (Plus or above), and that the option may not show up in your account. It works only in ChatGPT on the web.

1. Open Gatehouse. The address comes up with the app; there is no button to turn it on. Click **Add AI** and copy the HTTPS address, which ends in `/mcp`. If it says *Network not connected*, click **Connect my network** and sign in to your Tailscale account.
2. In ChatGPT on the web, open **Plugins** (<https://chatgpt.com/plugins>), click the **+** and **Add custom MCP server**.
3. Name it Gatehouse, paste the address in **Server URL**, choose **OAuth** for authentication, tick **I understand and want to continue** and click **Create as a plugin**.
4. **Approve it in Gatehouse.** The app shows *New web AI* with the name and address of who is asking. Check it and click **Approve**.
5. **Turn Gatehouse on in each conversation.** Start a new conversation, type `@` and choose Gatehouse. Without this step ChatGPT answers without using the tools. Use `@` again in later messages that need it.
6. In Gatehouse, under **AIs**, choose what ChatGPT may do. On the plugin's page in ChatGPT, check which tools are on (for example `run_terminal`) and click **Refresh** when you change permissions.
7. Test: "@Gatehouse list the files in my approved folder."

**No "Add custom MCP server"?** Some accounts still have the earlier path, through developer mode: in **Settings**, look for **Developer mode** (under *Security and login* or *Apps & Connectors → Advanced*), turn it on and create the app with the same address. In those accounts, turn Gatehouse on per conversation in **+ → Developer mode → Gatehouse**.

ChatGPT also asks for its own confirmation of write actions. It is separate from Gatehouse's approval.

Paths checked against OpenAI's documentation ([add an MCP server](https://developers.openai.com/api/docs/guides/developer-mode), [plans](https://help.openai.com/en/articles/12584461-developer-mode-apps-and-full-mcp-connectors-in-chatgpt-beta)) on 2026-12-19. The developer mode path no longer appears there.

---

[← All integrations](../../README.md#integrations)

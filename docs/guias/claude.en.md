# Integration guide — Claude (claude.ai / Claude Desktop)

**Type:** OAuth · MCP

**Plans:** every plan has custom connectors; Free is limited to one. On Team and Enterprise plans the organization's owner adds it.

1. Open Gatehouse. The address comes up with the app; there is no button to turn it on. Click **Add AI** and copy the HTTPS address, which ends in `/mcp`. If it says *Network not connected*, click **Connect my network** and sign in to your Tailscale account.
2. In Claude, open **Customize → Connectors** (direct link: <https://claude.ai/customize/connectors>). Click **+ Add**, then **Add custom connector**.
3. Paste the Gatehouse address, click **Continue**, leave the sign-in method on **OAuth** and click **Add**. If Claude shows **Connect**, click it.
4. **Approve it in Gatehouse.** The app shows *New web AI* with the name and address of who is asking. Check it and click **Approve**.
5. In Gatehouse, under **AIs**, open Claude's page and choose what it may do (read, edit, terminal) and the approval mode.
6. In a new conversation, check under **+ → Connectors** that Gatehouse is on, and ask: "Use Gatehouse to list the files in my approved folder."

If a tool you just enabled does not appear, start a new conversation: Claude fixes its tool list per conversation. No need to disconnect the connector.

Paths checked against [Claude's help](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp) on 2026-12-19.

---

[← All integrations](../../README.md#integrations)

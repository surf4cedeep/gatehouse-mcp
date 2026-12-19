# Integration guide — Gemini

**Type:** OAuth · MCP

**Before you start, check that your account has custom apps.** Google's help asks for: a personal account (not work or school), 18 or over, being in the United States, Gemini in English and History on. Availability varies: the option may not show up in free accounts or outside the US. If it does not, it is not a Gatehouse fault, and no setting in Gatehouse fixes it.

1. Open Gatehouse. The address comes up with the app; there is no button to turn it on. Click **Add AI** and copy the HTTPS address, which ends in `/mcp`. If it says *Network not connected*, click **Connect my network** and sign in to your Tailscale account.
2. In Gemini on the web (<https://gemini.google.com>), open **Settings → Connected Apps** and go to **Custom apps**. If *Connected Apps* is not in the menu, open **Personal Intelligence** first. In some accounts the same place appears as **Customize → Connectors → + Custom**.
3. Paste the Gatehouse address and click **Next**. Leave the credentials under *Show more* empty: Gatehouse registers Gemini by itself.
4. **Approve it in Gatehouse.** The app shows *New web AI* with the name and address of who is asking. Check it and click **Approve**.
5. In Gatehouse, under **AIs**, choose what Gemini may do.
6. **Call it with `@`.** In a new conversation, type `@`, choose Gatehouse and ask: "list the files in my approved folder".

You can only connect from Gemini on the web; once connected, the app also works in Gemini on the phone. Gemini asks for its own confirmation of write actions, separate from Gatehouse's approval.

Paths and requirements checked against [Gemini's help](https://support.google.com/gemini/answer/17209137?hl=en&co=GENIE.Platform%3DDesktop) on 2026-12-19.

---

[← All integrations](../../README.md#integrations)

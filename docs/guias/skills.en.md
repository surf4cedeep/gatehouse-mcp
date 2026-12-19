# Integration guide — Skills

**Type:** progressive loading

A skill is a playbook of yours that the AI looks up when it needs it: how to review code, how to name files, the steps of a task. The AI sees only the name and the description; the text comes when it asks. A skill grants no permission at all.

1. Open **Settings → Skills** and click **+ New skill**.
2. Fill in the name (lowercase, numbers and hyphen), a one-line description that says **when** to use it, and the text. Split long parts with `##` headings: the AI can ask for just one of them. Click **Create**.
3. It starts on. On each AI's page, under **This AI's skills**, turn it off for those that should not see it.
4. Test in a new conversation: "Use the Gatehouse skill api-review to review this folder."

**With files.** The **Open folder** button takes you to `%USERPROFILE%\.gatehouse\skills`. Each skill is a folder:

```text
api-review/
  SKILL.md          starts with --- name: … description: … ---
  refs/rules.md     texts the AI opens only if it needs them
  scripts/count.py  runs only with Terminal on, under the approval rules
```

A skill copied into the folder comes in turned off: check its content and turn on the switch. If a file of a skill that is on changes, it stops until you click **Approve again**. A skill with an error shows the cause and what to do right there.

---

[← All integrations](../../README.md#integrations)

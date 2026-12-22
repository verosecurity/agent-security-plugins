---
name: agent-security-review
description: Checks this computer's AI coding agent setup (Claude Code, Cursor, Codex, GitHub Copilot, Claude Desktop, MCP servers, hooks, skills, org-managed settings) for security problems, and reports a status with the main issues to fix. Use when the user asks to review, audit, scan or check the security of their AI agents, agent settings, MCP servers, hooks or skills.
---

# Agent security review

A read-only scan of the local agent configuration. A bundled script reads the config
files, masks every secret, and prints a short report. Nothing is changed. To find known
security bugs, it sends Claude Code's and Codex's versions to OSV, and downloads NVD's list
of Cursor CVEs to compare the Cursor version locally. Nothing else is sent.

## Run it

`<skill-dir>` is the folder that holds this SKILL.md. Claude Code shows it as the skill's
base directory; in Cursor or Codex, it is the folder of the SKILL.md you opened. From the
user's current project folder, run:

```bash
python3 "<skill-dir>/scripts/scan.py"
```

On Windows use `py -3` instead of `python3`.

Options, only when the user asks for them:

- `--current-project-only`: skip the other projects the user's agents remember.
- `--top N`: show N issues in full instead of 3.
- `--json`: every finding with its file path, for answering follow-up questions.

## Show the result

1. Show the script's output exactly as printed, in a code block. Do not reword it, reorder
   it, or add issues it did not report.
2. Under it, write at most three short lines: why issue 1 matters, then offer to help fix
   it. Refer to issues by their number in the report.
3. If STATUS is GOOD, say so in one line and stop.
4. If STATUS is NOTHING CHECKED, or the agent you are running in is missing from the
   "Agents:" line, say the scan could not see that agent's settings. Never call that safe.
5. If the report ends with "COULDN'T CHECK", mention that the result may be incomplete.

## Rules

- **Never open a file listed under the "API keys" issue.** Those files hold the keys the
  report masks; reading one puts the key into this conversation. To fix one, either use
  the agent's own command (for example `claude mcp remove <name> -s user`, then add it
  back the right way), or run a short `python3` script that changes only that entry and
  prints only what it changed, never the value.
- Other flagged files may be opened. Before changing anything, show the exact change and
  get a yes.
- **Never print, repeat or guess a secret value**, even partly.
- A flagged key is stored in plain text. That does not prove it leaked. Say "treat it as
  exposed and rotate it", and explain that rotating means creating a new key at the
  vendor and deleting the old one.
- For details, run the script with `--json` and summarize it. Do not paste the JSON.
- The scan covers agent configuration only: not `.env` files in projects, shell history,
  code or chat transcripts. Say so if the user asks whether they are "clean".
- Issues under "SET BY YOUR ORGANIZATION" come from IT-managed settings. The user cannot
  change them; tell them to contact IT or security.
- If `python3` is missing, say so and stop. On a Mac, `xcode-select --install` installs
  it. Do not fall back to reading the files by hand.

## Helping with a fix

`<skill-dir>/reference/checks.md` explains every issue: what it looks at, why it matters,
whether it can wait, and how to fix it in each agent. Read only the section for the issue
the user wants to fix.

If these skills are installed next to this one, use them for fixes in their area:

- `add-mcp-server`: re-adding an MCP server with sign-in or a key reference.
- `allow-commands`: narrowing or removing pre-approved commands and no-approval modes.
- `install-skill`: replacing a risky skill with a reviewed one.

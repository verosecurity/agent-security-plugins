# Agent security skills

Four skills that keep your AI coding agents (Claude Code, Cursor, Codex, GitHub Copilot)
set up safely. Your agent uses them on its own when you ask for one of these things.

| Skill                   | Ask your agent                 | What it does                                                                                         |
| ----------------------- | ------------------------------ | ---------------------------------------------------------------------------------------------------- |
| `agent-security-review` | "run an agent security review" | Checks your agents' settings, MCP servers, hooks and skills, and lists what to fix first.            |
| `add-mcp-server`        | "add the Linear MCP"           | Uses the vendor's official server with sign-in, keeps API keys out of config files, then checks.     |
| `install-skill`         | "install this skill: <link>"   | Downloads the skill without running it and checks it. Installs it if clean, asks first if not.       |
| `allow-commands`        | "stop asking me for npm test"  | Allows exact commands, keeps risky ones on ask, and offers safer options than turning approvals off. |

## What it runs and sends

Everything runs on your computer with `python3`. Nothing is sent to Vero.

- **`agent-security-review`** only reads: your agents' settings, MCP configs, hooks and skills.
  It runs `claude --version` and `codex --version` to learn which versions you have, and `git`
  to find the project folder. To find known security bugs, it sends Claude Code's and Codex's
  versions to [OSV](https://osv.dev), and downloads the list of Cursor CVEs from
  [NVD](https://nvd.nist.gov) to compare the Cursor version on your computer. Nothing else
  leaves your computer.
- **`install-skill`** downloads the skill from the link you give it (`git clone`, or `curl`
  for a zip) into a temporary folder, checks it without running it, then copies it into your
  agent's skills folder.
- **`add-mcp-server`** adds the server you ask for to your agent's settings, with the agent's
  own command or the bundled `edit_config.py`. Your agent then connects to that server.
- **`allow-commands`** adds the rule you ask for to your agent's settings.

The last three then rerun the review's checks on their change, locally.

## Install

**Claude Code:** in a session, run:

```
/plugin marketplace add verosecurity/agent-security-plugins
/plugin install vero-agent-security@verosecurity
```

From a downloaded copy of the repo, put its folder's path in place of
`verosecurity/agent-security-plugins`.

Then start a new session. The skills appear as `/vero-agent-security:<skill>`.

**Cursor, Codex, GitHub Copilot:** copy the four folders in `skills/` into
`~/.agents/skills/` (or `~/.cursor/skills/`, `~/.codex/skills/`), then restart the agent.
Keep the four folders together: the other three use the review's scanner.

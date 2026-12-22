---
name: add-mcp-server
description: Adds an MCP server to Claude Code, Cursor, Codex or VS Code / GitHub Copilot the safe way, using the vendor's official server, sign-in (OAuth) instead of pasted API keys, and keys kept out of config files, with a quick security check afterwards. Use whenever the user asks to add, install, connect, set up or configure an MCP server or an integration through MCP (for example "add the Linear MCP", "connect GitHub to Claude", "install this MCP server", "set up the Notion MCP in Cursor"), or pastes an MCP config snippet or an API key meant for one.
---

# Add an MCP server safely

Three shortcuts cause most MCP problems: an API key pasted into a config file, a server
reached through someone else's relay, and a package from an unofficial mirror. This skill
avoids them.

`<skill-dir>` is the folder that holds this SKILL.md. Claude Code shows it as the skill's
base directory; in Cursor or Codex, it is the folder of the SKILL.md you opened. On
Windows, use `py -3` wherever this skill says `python3`.

## 1. Pick the server

Add it for the agent you are running in, unless the user names another. If they pasted a
config snippet, rebuild it with the steps below rather than copying it.

First check whether the service is already connected: look for its tools among yours
(claude.ai connectors show up as `claude_ai_<Name>`). If it is, say so and stop, unless
the user wants a second one.

1. **The vendor's own remote server, with sign-in (OAuth).** No key to leak.

   | Vendor   | Remote MCP URL                       |
   | -------- | ------------------------------------ |
   | GitHub   | `https://api.githubcopilot.com/mcp/` |
   | Linear   | `https://mcp.linear.app/mcp`         |
   | Notion   | `https://mcp.notion.com/mcp`         |
   | Sentry   | `https://mcp.sentry.dev/mcp`         |
   | Supabase | `https://mcp.supabase.com/mcp`       |

   For other vendors, use the remote URL from the vendor's docs. GitHub's sign-in works in
   VS Code; other agents need a GitHub token (step 2), stored as `GITHUB_MCP_TOKEN`.

2. **The vendor's own package** from npm or PyPI, if there is no remote server.
3. **A community server**, if neither exists. Tell the user in one line that it isn't from
   the vendor.

Never use:

- **Relays** between the user and the vendor: `mcp.pipedream.net`, `smithery.ai` hosted
  URLs, `agentpass.ai`, or `mcp-proxy.` / `mcprelay.` / `mcpgateway.` hosts. If the user
  asked for one, explain that their data would pass through a third party, and offer the
  vendor's server instead.
- **Package mirrors:** drop `--registry`, `--index-url` and similar flags, and
  `npm_config_registry`, `PIP_INDEX_URL` and similar variables. Tell the user you did.

## 2. Keep keys out of config files

Skip this with sign-in.

- **Never write a key into a config file, a command or the chat.** If the user pasted one,
  don't repeat it or use it. Tell them to rotate it (make a new one at the vendor) once the
  server works, since it is now in the chat history.
- **VS Code:** use the password prompt in step 3. VS Code keeps the key itself.
- **Other agents:** the user adds `export DOCS_API_KEY=...` to `~/.zshrc` (or `~/.bashrc`;
  on Windows, `setx DOCS_API_KEY ...`) in their own editor, then restarts the agent. The
  config only references the variable. Name it after the service, and avoid names other
  tools use, such as `GITHUB_TOKEN` or `NPM_TOKEN`.
- Add servers for the user (Claude Code `-s user`, `~/.cursor/mcp.json`), not in a project
  file such as `.mcp.json`, which gets committed.

## 3. Add it

Prefer the agent's own command. For a JSON config file, use the bundled helper. It adds
the one entry and prints only that, so other servers' keys stay out of the chat:

```bash
python3 "<skill-dir>/../agent-security-review/scripts/edit_config.py" set <file> --key <top-level key> --key <name> --value '<JSON entry>'
```

In Windows PowerShell, which drops the quotes inside arguments, write the JSON entry to a
file and pass `--value-file <file>` instead of `--value`. If it prints "NOT CHANGED"
because the file has comments, give the user the lines it printed to paste in. Don't use
`claude mcp get` or `claude mcp list` to check your work: they start the server.

**Claude Code**

- Sign-in: `claude mcp add -s user --transport http linear https://mcp.linear.app/mcp`.
  The user then runs `/mcp` and signs in.
- Key in a header (single quotes keep the reference):
  `claude mcp add -s user --transport http docs https://mcp.example.com/mcp --header 'Authorization: Bearer ${DOCS_API_KEY}'`
- Package with a key (name before `-e`):
  `claude mcp add -s user docs -e 'DOCS_API_KEY=${DOCS_API_KEY}' -- npx -y @vendor/mcp-server`

**Cursor** (`~/.cursor/mcp.json`, key `mcpServers`): `{"url": "https://mcp.linear.app/mcp"}`.
Cursor asks the user to sign in. With a key: `"headers": {"Authorization": "Bearer ${env:DOCS_API_KEY}"}`,
or `"env": {"DOCS_API_KEY": "${env:DOCS_API_KEY}"}` for a package.

**Codex** (`~/.codex/config.toml`): `codex mcp add linear --url https://mcp.linear.app/mcp`,
then the user runs `codex mcp login linear`. With a key, under `[mcp_servers.<name>]` use
`bearer_token_env_var = "DOCS_API_KEY"` for a URL, or `env_vars = ["DOCS_API_KEY"]` for a
package. Never an `env` table with the key in it.

**VS Code / GitHub Copilot** (user `mcp.json`, key `servers`): `{"type": "http", "url": "https://mcp.linear.app/mcp"}`.
VS Code runs the sign-in. With a key, add a password prompt and reference it:

- `append <file> --key inputs --value '{"type": "promptString", "id": "docs-key", "description": "Docs API key", "password": true}'`
- `set <file> --key servers --key docs --value '{"type": "http", "url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer ${input:docs-key}"}}'`

## 4. Check your work

From the user's project folder:

```bash
python3 "<skill-dir>/../agent-security-review/scripts/scan.py" --only mcp --current-project-only
```

If an issue names the server you added, fix it. Other issues were there before: mention
them in one line, and don't change them unasked.

Then tell the user in one or two lines what you added, and how to sign in or which
variable to set.

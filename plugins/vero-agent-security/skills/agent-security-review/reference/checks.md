# Issues and how to fix them

Read only the section for the issue you are fixing.

## API keys are saved in plain text (high)

**Looks at:**

- Every MCP server's `args`, `env`, `headers` and URL, in every agent.
- The `env` block of Claude Code settings.
- Strings in VS Code and Copilot CLI settings.
- Allow / deny rules. Clicking "always allow" on a command that had a key in it saves the key.

**It flags:** known key formats (GitHub, OpenAI, Slack, AWS...), long random-looking values
(not plain words) under names like `*_TOKEN`, `*_API_KEY` or `--api-key`, and `Authorization` headers.
References like `${VAR}` are fine.

**Can it wait?** No. Fix this first.

**Fix:** never open the file to look at the key. For an MCP server:

1. **Best:** use the vendor's sign-in (OAuth) version and delete the key entirely.
   Verify these URLs in the vendor's docs:

   | Vendor   | Remote MCP URL                       |
   | -------- | ------------------------------------ |
   | GitHub   | `https://api.githubcopilot.com/mcp/` |
   | Linear   | `https://mcp.linear.app/mcp`         |
   | Notion   | `https://mcp.notion.com/mcp`         |
   | Sentry   | `https://mcp.sentry.dev/mcp`         |
   | Supabase | `https://mcp.supabase.com/mcp`       |

   In Claude Code: `claude mcp remove <name> -s user`, then `claude mcp add --transport http <name> <url>`.
   The agent asks you to sign in the first time.

2. **Otherwise,** keep the key in your shell profile (`export GITHUB_TOKEN=...` in
   `~/.zshrc`) and reference it. The syntax differs per agent:
   - Claude Code (`~/.claude.json`, `.mcp.json`): `"GITHUB_TOKEN": "${GITHUB_TOKEN}"`
   - Cursor (`mcp.json`): `"GITHUB_TOKEN": "${env:GITHUB_TOKEN}"`
   - VS Code / Copilot (`mcp.json`): `"${env:GITHUB_TOKEN}"`, or an `inputs` entry of type
     `promptString` with `"password": true`
   - Codex (`config.toml`): remove the key from `env` and add `env_vars = ["GITHUB_TOKEN"]`.
     For HTTP servers, use `bearer_token_env_var = "GITHUB_TOKEN"`.
3. **Then rotate the key:** create a new one at the vendor and delete the old one.

For a settings `env` value: move it to your shell profile and rotate it. For a
permission rule: delete the rule and rotate the key.

## (Agent) runs commands without asking you (high; some cases medium)

**Looks at:**

- **Claude Code:**
  - `defaultMode` set to `bypassPermissions`, or `auto` (medium: it checks each action first)
  - `Bash`, `Bash(*)` or `PowerShell(*)` in `permissions.allow`
  - the VS Code extension's `claudeCode.initialPermissionMode`
  - subagents with `permissionMode: bypassPermissions`
- **Cursor:** Auto-Run set to "Run Everything"; `Shell(*)` in
  the Cursor CLI config.
- **Codex:**
  - `approval_policy` set to `never` or `on-failure` (in any profile)
  - `sandbox_mode = "danger-full-access"`
  - an empty-pattern allow rule
- **Copilot:** `chat.tools.global.autoApprove`, `chat.permissions.default` set to
  `autoApprove` or `autopilot`, and `chat.autopilot.enabled`. Medium when auto-approve is
  on without the agent sandbox.
- **Copilot CLI:** `defaultPermissionMode = "allow-all"`; `defaultMode = "autopilot"`
  (medium).

**Can it wait?** No.

**Fix:** each report line says what to change.

- If you need some commands to run unattended, allow those exact commands, e.g.
  `Bash(npm test)`.
- Stop launching Claude Code with `--dangerously-skip-permissions`.

## A hook starts the agent with approvals turned off (high)

**Looks at:** hook commands that run `claude --dangerously-skip-permissions` or
`--permission-mode bypassPermissions`.

**Fix:** remove that flag from the hook, or remove the hook.

## Your agent can read credential files without asking (high)

**Looks at:**

- **Claude Code:** `Read(...)`, `Edit(...)` and `Write(...)` rules covering SSH keys,
  `~/.aws`, gcloud / Azure / kube configs, `~/.npmrc`, `~/.netrc`, `~/.git-credentials`,
  shell history or `.env` files. Broad rules count too, like `Read(~/**)` or `Read(//**)`.
- **Copilot:** `chat.tools.edits.autoApprove` covering `.env`, `.vscode`, `package.json`,
  lock files and similar (medium).

**Fix:**

- Delete those rules.
- For extra safety, add `Read(**/.env)` and `Read(~/.ssh/**)` to `permissions.deny`.

## MCP server is set up unsafely (high)

**Looks at:**

- **A middleman gateway:** server URLs on `mcp.pipedream.net`, `smithery.ai`,
  `agentpass.ai`, or `mcp-proxy.` / `mcprelay.` / `mcpgateway.` hosts.
- **An unofficial package mirror:** `--registry` / `--index-url` flags and
  `npm_config_registry` / `PIP_INDEX_URL` / `UV_INDEX_URL` pointing at public mirrors
  outside your org's control, such as npmmirror, Tsinghua, Aliyun or Tencent.
- **Admin-level access:** a server named or configured as admin / root / sudo, on an agent
  that runs without approvals.

**Fix:**

- Use the vendor's own MCP server.
- Drop the mirror so packages come from npmjs.org / pypi.org, and pin the version.
- For admin servers, turn approvals back on.

## A skill can run risky commands (high, or the severity of what it allows)

**Looks at:**

- `` !`command` `` lines and ` ```! ` blocks that run `curl`, `wget`, `rm`, `ssh`,
  `git push`, `gh api`, `base64`, package installs and similar. These run the moment the
  skill loads.
- `allowed-tools: Bash` with no limits.
- `allowed-tools` entries that pre-approve risky commands.

**Fix:** delete the skill unless you know who wrote it. Otherwise remove the inline
command and limit `allowed-tools` to exact commands, e.g. `Bash(git status)`.

## Cursor Privacy Mode is off (medium)

**Fix:** Cursor Settings > General > Privacy Mode: on.

## Risky commands are pre-approved (high, medium or low)

**Looks at:** allow lists matched against a list of risky commands:

- Claude Code: `permissions.allow`
- Cursor: Command Allowlist, plus the CLI's `permissions.allow`
- Codex: `rules/*.rules`
- Copilot: `chat.tools.terminal.autoApprove`, and `chat.tools.urls.autoApprove` entries for
  every site (like `*`); Copilot CLI: `allowedUrls` entries for every site

The issue takes the severity of the riskiest category found:

| Lets the agent               | Examples                                           | Severity |
| ---------------------------- | -------------------------------------------------- | -------- |
| run code                     | `python3`, `node`, `bash -c`, `npx`                | high     |
| open remote shells           | `ssh`, `telnet`                                    | high     |
| copy files to other machines | `scp`, `sftp`                                      | high     |
| reconfigure your agents      | `claude mcp add`, `codex mcp add`                  | high     |
| turn off security controls   | `csrutil disable`, `iptables -F`                   | high     |
| run as root                  | `sudo`, `su`, `doas`                               | high     |
| run cloud commands           | `aws s3 cp`, `kubectl exec`, `vault read`          | high     |
| install packages             | `npm install`, `pip install`, `brew install`       | medium   |
| delete files                 | `rm -rf`, `shred`                                  | medium   |
| download from the internet   | `curl`, `wget`, URLs approved for every site       | medium   |
| run risky git commands       | `git push --force`, `gh auth token`, `gh pr merge` | medium   |
| query databases              | `psql`, `mongosh`                                  | medium   |
| run abusable system tools    | `certutil`, `rundll32`                             | medium   |
| open raw network connections | `nc`, `socat`                                      | low      |

A broad rule covers everything under it. `Bash(python3:*)` also allows
`python3 -m pip install`, and `Bash(git push:*)` also allows `git push --force`.
A rule with more words still counts, since the wildcard takes any arguments after them:
`Bash(sudo -E bash:*)`, `Bash(npx -y:*)`, `Bash(curl -s *)`. A code runner narrowed to one
tool, like `Bash(npx jest:*)`, doesn't. A leading `VAR=value` is skipped.
A matching deny or ask rule cancels the finding, but only one that applies everywhere the
allow does: a deny in one project doesn't cancel an allow in `~/.claude/settings.json`.

**Can it wait?** The high ones shouldn't; the medium ones can wait a little.

**Fix:**

- Remove the rule, or narrow it to the exact command (`Bash(npm run test)`, not `Bash(npm:*)`).
- Or move it to `permissions.ask`, so the agent asks every time.
- Don't use `deny` for this: deny blocks the command entirely.

## Remote control is on, with risky commands pre-approved (high)

**Looks at:** Claude Code's `remoteControlAtStartup: true`, together with no-approval
modes or pre-approved risky commands.

**Fix:** set `remoteControlAtStartup` to `false`, or remove the risky rules.

## (Agent) is outdated and has known security bugs (severity of the worst CVE)

**Looks at:** the installed version of Claude Code, Cursor and Codex, looked up at scan time
in public CVE databases: OSV for Claude Code and Codex, NVD for Cursor. The severity is the
database's. If a database can't be reached, the report says so under "COULDN'T CHECK".

**Fix:**

- Claude Code: `claude update`
- Codex: `npm i -g @openai/codex@latest`, or `brew upgrade codex`
- Cursor: Help > Check for Updates

## Any repo you open can start its own MCP servers (medium)

**Looks at:** `enableAllProjectMcpServers: true`, in Claude Code settings or for a
project in `~/.claude.json`.

**Fix:** set it to `false`. Claude Code then asks before starting each project's MCP servers.

## A safety hook warns but doesn't block (medium)

**Looks at:** `PreToolUse` / `UserPromptSubmit` hooks that print "blocked" / "not
allowed" / "forbidden" and then `exit 1`. Claude Code only blocks on exit code 2 (or a
`deny` decision); exit 1 is a warning, so the command still runs.

**Fix:** change `exit 1` to `exit 2` in the blocking branch.

## A repo you opened runs its own hooks (low)

**Looks at:** `.github/hooks/*.json` in the scanned projects. GitHub Copilot runs these.

**Fix:** read what they run before trusting the repo.

## Cursor's auto-run safety protections are off (medium; high in one case)

**Looks at:** file-deletion, browser and outside-workspace protection, and dotfile
protection on Cursor versions before 2.5.22, only while auto-run is on. It is high when dotfile protection is off
while auto-run is on.

**Fix:** Cursor Settings > Agents: turn the protections back on.

## Codex guardrails are bypassed (medium)

**Looks at:** `model_instructions_file`, which replaces Codex's built-in instructions,
and `approvals_reviewer` set to anything except `user`.

**Fix:** remove both from `config.toml`.

## Claude Code's sandbox is off (low)

**Why it matters:** the sandbox limits what any command can touch, including commands you
approved and a package's install script. It is a second wall behind approvals.

**Can it wait?** Yes, until the high issues are fixed. It works on macOS, Linux and WSL2.
With it on, Claude Code runs shell commands inside the sandbox without asking, which
is fine: the sandbox limits them. Commands that need the network may ask to run outside it.

**Fix:** add this to `~/.claude/settings.json`:
`"sandbox": { "enabled": true }`

## Sandbox protections are weakened (low)

**Looks at:**

- **Claude Code:** `enableWeakerNestedSandbox`, `enableWeakerNetworkIsolation`,
  `filesystem.allowWrite` entries outside the project (like `~` or `/`), and
  `allowedDomains` such as `*` or `*.com`.
- **Codex:** a permission profile with full network access, `network_access = true`, or
  writable roots like `~` or `/etc`.

**Can it wait?** Yes.

**Fix:** remove those options.

## Your agent can reach folders outside the project (low)

**Looks at:** `permissions.additionalDirectories` entries such as `~`, `/`, `~/.ssh`,
`~/.aws`, `/etc` or `/Users`.

**Can it wait?** Yes.

**Fix:** remove them, and add only the specific folder the agent needs.

## High-risk AI agent installed (critical for OpenClaw, high for Manus)

**Looks at:** OpenClaw (formerly Clawdbot / MoltBot) folders or binaries, and the Manus app.

**Fix:** uninstall it, or ask your security team first.

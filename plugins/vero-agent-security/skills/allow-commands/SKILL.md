---
name: allow-commands
description: Changes what an AI agent may do without asking, safely. It turns "stop asking me" into narrow rules for exact commands, keeps risky commands on ask, and offers safer options than turning approvals off. Use whenever the user asks to allow, auto-approve, whitelist or pre-approve a command or tool, to stop permission prompts ("stop asking me", "don't ask again for npm test", "allow everything"), or to turn on YOLO, auto-run, autopilot or bypass mode, or --dangerously-skip-permissions, in Claude Code, Cursor, Codex or VS Code / GitHub Copilot.
---

# Allow commands safely

A prompt injection (a web page, issue or file with hidden instructions) can make the agent
run anything it may run without asking. So allow the boring, repeated commands, and keep
asking for the rest.

`<skill-dir>` is the folder that holds this SKILL.md. Claude Code shows it as the skill's
base directory; in Cursor or Codex, it is the folder of the SKILL.md you opened. On
Windows, use `py -3` wherever this skill says `python3`.

## 1. Sort the commands

**Fine to allow:** tests, lint, type-check and build (`npm test`, `npm run lint`,
`pytest`), read-only git (`git status`, `git diff`, `git log`), and `ls` / `grep`. In
Codex, only the read-only ones (see step 2).

**Keep on ask:**

| Lets the agent              | Examples                                              |
| --------------------------- | ----------------------------------------------------- |
| run any code                | `python3`, `node`, `bash -c`, `npx`                   |
| install packages            | `npm install`, `pip install`, `brew install`          |
| download from the internet  | `curl`, `wget`, URLs approved for every site          |
| delete files                | `rm -rf`                                              |
| push or rewrite git history | `git push --force`, `git reset --hard`                |
| run as root                 | `sudo`, `su`                                          |
| reach other machines        | `ssh`, `scp`, `nc`                                    |
| use the cloud or databases  | `aws`, `gcloud`, `kubectl`, `psql`                    |
| change agent settings       | `claude mcp add`, `codex mcp add`                     |
| read credential files       | `~/.ssh`, `~/.aws`, `.env` files                      |

A broad rule covers everything under it: `Bash(python3 *)` also allows
`python3 -m pip install`, and `Bash(git *)` also allows `git push --force`.

If the user asks to allow one of these, say why in one line and keep it on ask. If they
still want it, it's their call: add the narrowest rule, and tell them the security review
will report it.

## 2. Add the narrowest rule

Use the exact command. Allow arguments after it only when they change every time, such as
file names.

Add rules to JSON settings files with the bundled helper. It adds only the new rules and
prints only what changed, so other settings, which can hold keys, stay out of the chat:

```bash
python3 "<skill-dir>/../agent-security-review/scripts/edit_config.py" append <file> --key <key> [--key <key> ...] --value '<rule>'
```

If it prints "NOT CHANGED" because the file has comments, give the user the lines it
printed to paste in.

**Claude Code:** `Bash(npm run test)`, or `Bash(npm run test *)` to allow arguments. Never
`Bash`, `Bash(*)` or `Bash(npm *)`. Add it to `~/.claude/settings.json`, or to
`.claude/settings.local.json` if the user says "this project only":
`append ~/.claude/settings.json --key permissions --key allow --value 'Bash(npm run test)'`

**Cursor:** in Cursor Settings > Agents, keep auto-run on the allowlist, not "Run
Everything", and add the exact command to the Command Allowlist. For the Cursor CLI
(`~/.cursor/cli-config.json`, `permissions.allow`), add arguments with a colon:
`Shell(npm:test)`. `Shell(npm)` alone allows every npm command. Never `Shell(*)`.

**Codex:** append a line to `~/.codex/rules/default.rules`, e.g.
`prefix_rule(pattern=["git", "status"], decision="allow")`, then restart Codex. In Codex an
allow rule runs the command outside its sandbox, with any arguments, so allow only read-only
commands (`git status`, `git diff`, `ls`). Keep tests and builds on ask: they run the
project's own code. Keep `approval_policy` on `on-request`.

**VS Code / GitHub Copilot:** in the user `settings.json`:
`set <file> --key chat.tools.terminal.autoApprove --key '/^npm run lint$/' --value true`.
Don't turn on `chat.tools.global.autoApprove` or autopilot.

## 3. "Just allow everything"

For YOLO, bypass, autopilot, "Run Everything" or `--dangerously-skip-permissions`:

1. Say in one or two lines what it means: any prompt injection can then run commands as
   them, with their files, keys and logins.
2. Offer to allow just the few commands that keep prompting (steps 1 and 2). In Claude
   Code, also offer the sandbox: it runs commands without asking, but inside limits on
   what they can touch. Add `"sandbox": {"enabled": true}` to `~/.claude/settings.json`.
3. If they still want it, it's their call. Suggest the flag for one session over a saved
   setting, and tell them the security review will report it.

## 4. Check your work

From the user's project folder:

```bash
python3 "<skill-dir>/../agent-security-review/scripts/scan.py" --only permissions --current-project-only
```

If an issue names a rule you added, narrow the rule. Other issues were there before:
mention them in one line, and don't change them unasked.

Then tell the user in one or two lines what you allowed and where.

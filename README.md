# Vero Security plugins

Plugins for AI coding agents from [Vero Security](https://vero.security).

| Plugin                                                         | What it does                                                                                                                                                                                              |
| -------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`vero-agent-security`](plugins/vero-agent-security/README.md) | Four skills that keep Claude Code, Cursor, Codex and GitHub Copilot set up safely: a security review of the agents on your computer, and safe ways to add MCP servers, install skills and allow commands. |

## Install

**Claude Code:** in a session, run:

```
/plugin marketplace add verosecurity/agent-security-plugins
/plugin install vero-agent-security@verosecurity
```

From a downloaded copy of this repo, put its folder's path in place of
`verosecurity/agent-security-plugins`.

Then start a new session. The skills appear as `/vero-agent-security:<skill>`.

**Cursor, Codex, GitHub Copilot:** copy the four folders in `plugins/vero-agent-security/skills/`
into `~/.agents/skills/` (or `~/.cursor/skills/`, `~/.codex/skills/`), then restart the
agent. Keep the four folders together: the other three use the review's scanner.

## Layout

| Path                              | What it is                                                 |
| --------------------------------- | ---------------------------------------------------------- |
| `.claude-plugin/marketplace.json` | The catalog Claude Code reads. It lists every plugin here. |
| `plugins/<name>/`                 | One plugin. Everything in it is copied to every user.      |
| `tests/`                          | Tests for the plugins' scripts. Not shipped.               |
| `.github/workflows/test.yml`      | Runs the tests on Linux and macOS for every change.        |

Keep anything that isn't for users, like tests and tooling, outside `plugins/`.

## How vero-agent-security finds known security bugs

The review has no CVE list to maintain. At scan time it looks up each installed agent's
version: Claude Code and Codex in [OSV](https://osv.dev) by their npm packages, Cursor in
[NVD](https://nvd.nist.gov) by its CPE. NVD is asked for every Cursor CVE and the version is
matched locally, so NVD never sees it. A database that can't be reached is listed under
"COULDN'T CHECK", never treated as clean.

## What the helper skills share

The helper skills call scripts in `skills/agent-security-review/scripts/` through the
sibling path `<skill-dir>/../agent-security-review/`, so the four skills must be installed
side by side. They use:

- `scan.py --only mcp|skills|permissions|hooks`: the report for one area, to check the
  change the skill just made. It skips the CVE lookup, which belongs to no area.
- `scan.py --skill-path <folder>`: the checks the review runs on installed skills, hooks
  and MCP servers, run on a skill or plugin folder before it is installed.
- `edit_config.py set|append`: add one entry to a JSON config file and print only the
  change, so the other entries, which may hold keys, never reach the chat. It leaves a file
  with comments (VS Code's JSONC) untouched and prints the entry for the user to paste.
  `--value-file` reads the value from a file, for Windows PowerShell, which drops the
  quotes inside arguments.

## License

Apache License 2.0. See [LICENSE](LICENSE).

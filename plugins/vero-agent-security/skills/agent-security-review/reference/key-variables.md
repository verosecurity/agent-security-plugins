# Referencing a key kept in a variable

Keep the key in a variable in the user's shell profile (`export <VAR>=...` in `~/.zshrc`), and
reference it in the agent's config. `<NAME>` is the variable the server expects.

- Claude Code (`~/.claude.json`, `.mcp.json`): `"<NAME>": "${<VAR>}"`
- Cursor (`mcp.json`): `"<NAME>": "${env:<VAR>}"`
- VS Code / Copilot (`mcp.json`): `"${env:<VAR>}"`, or an `inputs` entry of type
  `promptString` with `"password": true`
- Codex (`config.toml`): remove the key from `env` and add `env_vars = ["<NAME>"]`.
  For HTTP servers, use `bearer_token_env_var = "<VAR>"`.

# Changelog

## 0.1.0 (2026-12-22)

First release.

- `scan` reads Claude Code user, project, local and managed settings, hooks and MCP servers, and the sandbox and MCP keys of Codex's `config.toml`.
- Findings for arbitrary execution, network egress, writes outside the project, secret reads and destructive commands, with narrower rules where permreach knows some.
- Findings for deny rules that can be sidestepped, rules that do nothing, secrets in configuration, and risky hooks and MCP servers.
- Text, JSON, SARIF and HTML output.
- `diff` compares two JSON reports and fails when the new one reaches further.

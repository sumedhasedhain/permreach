# Changelog

## Unreleased

Fixes after an independent review.

- Allow rules that put options, a host, a variable or a runner before the wildcard are recognised, as in `Bash(npx -y *)`, and more shells, runners and installers are covered. Rules without a sample call are listed as "not assessed".
- In Auto mode the headline separates calls that run, calls that a classifier decides, and calls that ask. Plan mode is said to be not evaluated.
- Many more credential forms are masked, and the documentation says that masking is a heuristic.
- A settings file with a value of the wrong type is reported as unusable. A broken managed file is described correctly.
- MCP grants respect deny and ask rules, and a wildcard such as `mcp__github__delete_*` is reported as several tools.
- Documented prefixes, gitignore escapes and the trust condition of local settings follow the documentation.
- An unexpected error exits with 2, not 1.

## 0.1.0 (2026-12-22)

First release.

- `scan` reads Claude Code user, project, local and managed settings, hooks and MCP servers, and the sandbox and MCP keys of Codex's `config.toml`.
- Findings for arbitrary execution, network egress, writes outside the project, secret reads and destructive commands, with narrower rules where permreach knows some.
- Findings for deny rules that can be sidestepped, rules that do nothing, secrets in configuration, and risky hooks and MCP servers.
- Text, JSON, SARIF and HTML output.
- `diff` compares two JSON reports and fails when the new one reaches further.

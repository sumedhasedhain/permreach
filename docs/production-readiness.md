# Production readiness

Version 0.1.0 is a first release. Use its findings as a review aid, not as proof that a configuration is safe.

| Area | State |
| --- | --- |
| Correctness | Behaviour follows the documentation as read on 2026-12-22 and is tested against its examples. It has not been compared with a running Claude Code, and the documentation changes often. |
| Coverage | The sample calls are a finite list. A wildcard rule for a program that is not listed is reported as "not assessed". A few common programs were reviewed by hand and show "no known risky call", which does not mean safe. |
| False positives | Common narrow rules are tested to stay silent. A rule can still be reported where your hooks or the sandbox contain it. |
| Security | Read-only and offline, with tests for both. Secret detection is a heuristic: token shapes, secret-sounding names, headers, URLs and the credential options of common programs. A secret elsewhere, such as an unnamed argument or a server name, would be printed. |
| Comparing reports | `diff` compares rules, modes, protections, directories, servers and hooks. For Codex it sees findings and MCP servers only. A changed script behind an unchanged hook command, or a changed environment variable such as `ANTHROPIC_BASE_URL`, is not noticed. |
| Performance | 1,000 rules take about 5 seconds and 2,000 about 20 on a desktop machine. More than 2,000 are refused. |
| Platforms | Developed and tested on Windows with Python 3.13. The CI workflow is set up for Ubuntu and Windows. macOS is untested. |
| Stability | The JSON report has a schema number. Snapshots from another schema are refused rather than misread. |
| Support | One maintainer, no service promise. |

Not read at all: policy from the claude.ai admin console, MDM profiles, the Windows registry, command-line flags, plugins, skills and subagent definitions. An organisation that uses those should not rely on the report alone.

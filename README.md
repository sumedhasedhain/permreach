# permreach

permreach shows what an AI coding agent's permission settings actually allow. It reads Claude Code settings, tries more than 150 concrete sample calls against the merged rules, and reports which ones run without asking.

Permission rules look narrower than they are. `Bash(git *)` reads like "let it use git", but it also approves `git -c core.fsmonitor=any-program diff`, which starts any program. A deny rule for `git push` does not stop `git -C . push`. The rules come from up to four places, and they behave differently in each permission mode.

It is for developers who approved many prompts and want to know the result, and for teams that review `.claude/settings.json` in pull requests.

![Reach table: each sample call and what happens to it in each permission mode](docs/screenshots/reach.png)

permreach is read-only and offline. It runs none of the sample calls.

## Quick start

You need Python 3.13. Nothing has to be installed to try it on invented data:

```
git clone https://github.com/sumedhasedhain/permreach
cd permreach
python examples/make_demo.py demo
python -m permreach scan --root demo
```

Part of the result ([full output](docs/evidence/scan.txt)):

```
  MEDIUM  Deny rule that can be sidestepped: Bash(git push *)
          ~/.claude/settings.json:9
          `git -C . push example` does what this rule is meant to stop, but the rule does not
          match that spelling, and the allow rule Bash(git:*) in ~/.claude/settings.json approves
          it.
          Runs unprompted in: Manual, Accept edits, Auto, Don't ask.
          Fix: Narrow Bash(git:*). A longer deny list cannot cover every spelling; for a real
          boundary use the sandbox or a PreToolUse hook.
```

## Use it on your own settings

Install it into any environment with `python -m pip install .` from the clone. Then, in your project:

```
python -m permreach scan --home "$HOME" --project .
```

permreach reads only the directories you name. In Command Prompt write `%USERPROFILE%` in place of `$HOME`. Add `--managed DIR` if your organisation installs a managed settings file; `scan --help` lists the usual places.

For a report to read in the browser:

```
python -m permreach scan --home "$HOME" --project . --format html -o report.html
```

![A finding with its sample calls and narrower rules](docs/screenshots/findings.png)

| Option | Effect |
| --- | --- |
| `--format text\|json\|sarif\|html` | Output format. SARIF is for code scanning tools. |
| `-o FILE` | Write to a file. Locations that hold agent configuration are refused. |
| `--platform windows\|posix` | Use the path and sandbox rules of that system. The default is this machine's. |
| `--fail-on high\|medium\|low\|note` | Exit with 1 when a finding is at least this severe. |

### Catch wider permissions in review

Commit a snapshot of the project's settings. Make it in a fresh clone, because a scan of your working copy also includes your personal `.claude/settings.local.json`:

```
python -m permreach scan --project . --platform posix --format json -o permissions.json
```

In CI, scan again and compare. `diff` exits with 1 when the new settings reach further: a rule that lets more through, a removed deny or ask rule, a new MCP server, hook or directory, a looser start mode, or a protection that was switched off.

```
python -m permreach scan --project . --platform posix --format json -o new.json
python -m permreach diff permissions.json new.json
```

[Captured example](docs/evidence/diff.txt): a pull request that replaces `Bash(npm run test *)` with `Bash(npm *)`.

## What it reports

- **Risky grants**: arbitrary execution, destructive commands, secret reads, writes outside the project, and network egress. Each has a sample call, a reason, a link to the vendor page, and a narrower rule where permreach knows one.
- **Deny rules that can be sidestepped**, with the call that gets through and the allow rule that lets it.
- **Rules that do nothing**, such as `Write(secrets/**)`, and path rules that start somewhere other than they seem to.
- **Rules it could not judge.** An allow rule with a wildcard that no sample call covers is listed as "not assessed", never as clean.
- **Secrets in configuration.** Values that look like credentials are masked. The detection is a heuristic and can miss some, so read a report before you share it.
- **Hooks and MCP servers** that run code from the network, approve calls by themselves, send events to another host, use plain HTTP, or start an unpinned package.
- **Settings files that cannot be used**, through broken JSON or a value of the wrong type in a key that permreach reads, because their deny rules are lost with them.

![Deny rules that can be sidestepped, and one that does nothing](docs/screenshots/deny-gap.png)

It also reads the sandbox mode, approval policy and MCP servers in OpenAI Codex's `config.toml`.

## How it works

Each allow rule is tested with concrete calls, and every call goes through the whole configuration: deny, then ask, then allow, from all scopes, for each mode. A rule that your deny or ask rules fully contain is not reported. Suggested rules go through the same test before they are shown. See [architecture](docs/architecture.md), and [semantics](docs/semantics.md) for the documentation behind each behaviour.

## Limits

- The sample calls are a finite list. "No known risky call" does not mean safe, and exact commands such as `Bash(./deploy)` are listed but not judged. Test runners and named scripts, such as `pytest *` and `npm test *`, are not reported, although they run project code that the agent can edit.
- Behaviour follows the Claude Code documentation as read on 2026-12-22. It has not been compared with a running copy.
- Auto mode suspends broad allow rules, but the documentation lists them only as examples. The Auto column can show "runs" for a rule that Claude Code suspends too.
- Policy from the claude.ai admin console, MDM profiles and the Windows registry is not read. Neither are command-line flags, plugins, skills and subagent definitions.
- Symbolic links, redirections and compound commands are not modelled.
- Masking knows common token shapes, secret-sounding names, headers, URLs and the credential options of common programs. A secret elsewhere, such as an unnamed argument or a server name, is printed.
- Only the types of the keys that permreach reads are checked. For the whole schema run `claude doctor`.
- `diff` does not notice changes to environment variables such as `ANTHROPIC_BASE_URL`, or to a script behind an unchanged hook command.

[Production readiness](docs/production-readiness.md) has the full list.

## Alternatives

Other tools check the same files, mostly for known bad patterns, and some cover far more than permissions. This is what their own pages describe, read on 2026-12-22:

| Tool | Choose it for | What its page does not describe |
| --- | --- | --- |
| [clauditor](https://pypi.org/project/clauditor/) | The closest match: it audits Claude Code settings in each scope, with precedence, using more than 50 checks, and can generate settings. | SARIF, comparing two states, deny rules that can be sidestepped |
| [AgentShield](https://github.com/affaan-m/agentshield) | A wide scan of agent configuration, with SARIF and baselines. | Merging scopes by precedence, testing deny rules against allow rules |
| [agent-audit-kit](https://pypi.org/project/agent-audit-kit/) | A wide scan for agent projects, with SARIF and baselines. | Whether scopes are merged or deny rules tested |
| [PermitLint](https://codeberg.org/automa-tan/permitlint) | A small check of project files for Claude Code and Codex. | Precedence, SARIF, comparing two states |

permreach differs in one way: it evaluates concrete calls through the merged rules in each permission mode. That is how it finds deny rules that do not hold, and how it checks its own suggestions. To enforce limits rather than inspect them, use [Claude Code's sandbox](https://code.claude.com/docs/en/sandboxing).

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md). Licensed under the [MIT License](LICENSE). permreach is an independent project, not affiliated with Anthropic or OpenAI.

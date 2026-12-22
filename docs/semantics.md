# Semantics and sources

Every rule of behaviour below comes from the official Claude Code documentation, read on 2026-12-22. Each row names the test that holds permreach to it. permreach was checked against this text, not against a running copy of Claude Code; if the product and its documentation differ, permreach follows the documentation.

## Which rule wins

| Behaviour | Source | Test |
| --- | --- | --- |
| Deny is checked first, then ask, then allow. The first match decides, and a more specific allow rule does not win. | [permissions](https://code.claude.com/docs/en/permissions#manage-permissions) | `test_ask_beats_a_more_specific_allow` |
| Permission lists from user, project, local and managed settings are combined, so a deny in any file beats an allow in any other. | [settings](https://code.claude.com/docs/en/settings#lists-merge-instead-of-overriding) | `test_a_deny_in_any_scope_beats_an_allow_in_any_scope`, `test_allow_lists_from_every_scope_combine` |
| For single values: managed, then local, then project, then user. | [settings](https://code.claude.com/docs/en/settings#settings-precedence) | `test_start_mode` |
| `managed-settings.d/*.json` merges on top of `managed-settings.json` in alphabetical order. Hidden files are skipped. | [managed-settings](https://code.claude.com/docs/en/managed-settings#split-a-file-based-policy-across-teams) | `test_managed_drop_ins_merge_in_alphabetical_order` |
| `allowManagedPermissionRulesOnly` drops every other permission rule, and is read from managed settings only. | [managed-settings](https://code.claude.com/docs/en/managed-settings#keys-only-a-managed-source-can-set) | `test_managed_only_rules` |
| `auto` and `bypassPermissions` are ignored as `defaultMode` in project and local settings. | [settings-reference](https://code.claude.com/docs/en/settings-reference#permissions-defaultmode) | `test_start_mode`, `test_settings` |
| Without `defaultMode`, terminal sessions start in Auto and `claude -p` runs start in Manual. | [permission-modes](https://code.claude.com/docs/en/permission-modes#which-mode-a-session-starts-in) | `test_start_mode` |
| `disableAllHooks` outside managed settings cannot turn managed hooks off. | [hooks](https://code.claude.com/docs/en/hooks#disable-or-remove-hooks) | `test_hooks_merge_and_can_be_switched_off` |
| A user, project or local settings file with invalid JSON, or with a value the schema rejects, is not applied, deny rules included. One malformed permission rule is skipped by itself. permreach checks the types of the keys it reads. | [settings](https://code.claude.com/docs/en/settings#fix-a-broken-settings-file) | `test_unusable_file_is_reported_and_its_denies_are_dropped`, `test_a_value_of_the_wrong_type_loses_the_file`, `test_one_malformed_rule_does_not_lose_the_file` |
| A managed file only loses the bad value. If it is not a JSON object, Claude Code refuses to start. An empty one counts as `{}`. | [managed-settings](https://code.claude.com/docs/en/managed-settings#find-entries-claude-code-dropped), [errors](https://code.claude.com/docs/en/errors#managed-settings-document-could-not-be-parsed) | `test_a_managed_file_only_loses_the_bad_value`, `test_a_broken_managed_file_stops_claude_code` |

## Shell rules

| Behaviour | Source | Test |
| --- | --- | --- |
| `*` matches any text, spaces included. A final ` *` also matches the bare command. `:*` at the end means ` *`. | [permissions](https://code.claude.com/docs/en/permissions#wildcard-patterns) | `test_bash_wildcard_table` |
| `timeout`, `time`, `nice`, `nohup`, `stdbuf`, `command`, `builtin` and `noglob` are removed before matching. | [permissions](https://code.claude.com/docs/en/permissions#process-wrappers) | `test_bash_wrappers_and_runners` |
| A deny or ask rule matches past any leading `NAME=value`. An allow rule matches past known-safe variables only; permreach knows `NODE_ENV`, the one the page names. `xargs` without options is removed too. | [permissions](https://code.claude.com/docs/en/permissions#process-wrappers) | `test_documented_prefixes` |
| A wildcard rule does not approve `watch`, `setsid`, `ionice` or `flock`, or `find` with an action such as `-delete`. | [permissions](https://code.claude.com/docs/en/permissions#exec-wrappers-and-find-actions) | `test_exec_wrappers_and_find_actions_need_an_exact_rule` |
| A deny rule for `curl` misses `/usr/bin/curl`; one for `git push` misses `git -C . push`. | [permissions](https://code.claude.com/docs/en/permissions#bash-rule-limits) | `test_bash_deny_limits`, `test_deny_gaps` |
| PowerShell rules ignore case and treat an alias as its cmdlet. | [permissions](https://code.claude.com/docs/en/permissions#powershell) | `test_powershell_aliases_and_case` |

## File, web and MCP rules

| Behaviour | Source | Test |
| --- | --- | --- |
| `//x` is absolute, `~/x` is the home directory, `/x` starts at the settings source, and `x` starts at the working directory. | [permissions](https://code.claude.com/docs/en/permissions#how-path-patterns-match) | `test_path_anchors` |
| `dir/**` matches at any depth in deny and ask rules, and only at the anchor in allow rules. | [permissions](https://code.claude.com/docs/en/permissions#how-path-patterns-match) | `test_path_depth_table` |
| Path rules are gitignore patterns, so a backslash makes the next character literal. | [permissions](https://code.claude.com/docs/en/permissions#special-characters-and-negation) | `test_gitignore_escapes` |
| `!` carves an exception out of earlier rules in the same file only. | [permissions](https://code.claude.com/docs/en/permissions#special-characters-and-negation) | `test_negated_patterns` |
| `C:\x` is matched as `/c/x`. | [permissions](https://code.claude.com/docs/en/permissions#how-path-patterns-match) | `test_windows_paths_are_normalised` |
| Read deny rules also cover Edit and Write; Edit allow rules also grant reads. Both cover file commands such as `cat`, but not files a script opens. | [permissions](https://code.claude.com/docs/en/permissions#what-read-and-edit-rules-cover) | `test_read_and_edit_rules_cover_related_tools`, `test_file_deny_rules_and_scripts` |
| `Write(path)`, `Glob(path)` and `Grep(path)` never match. | [permissions](https://code.claude.com/docs/en/permissions#path-rules-that-never-match) | `test_rules_without_effect` |
| `Edit(*)` as an allow rule stays in the working directories, unlike `Edit`. | [permissions](https://code.claude.com/docs/en/permissions#allow-a-file-tool-outside-the-working-directories) | `test_star_form_of_a_file_tool_stays_in_the_working_directories` |
| No allow rule approves a write to a protected path such as `.git` or `~/.bashrc`. | [permission-modes](https://code.claude.com/docs/en/permission-modes#protected-paths) | `test_scoped_rules_are_silent`, `test_defaults_without_any_rule` |
| `*.example.com` covers subdomains at any depth but not `example.com`. | [permissions](https://code.claude.com/docs/en/permissions#webfetch) | `test_domains` |
| An `mcp__` rule with parentheses is skipped. An allow rule may use `*` only after `mcp__<server>__`. | [permissions](https://code.claude.com/docs/en/permissions#tool-name-wildcards) | `test_mcp_and_tool_globs`, `test_rules_without_effect` |
| `mcp__reports` as an allow rule does not cover a server named `reports__v2`. As a deny or ask rule it does. | [permissions](https://code.claude.com/docs/en/permissions#mcp) | `test_an_mcp_allow_rule_does_not_reach_a_longer_server_name` |
| MCP servers: local, then project, then user; the whole entry of the winning scope is used. | [mcp](https://code.claude.com/docs/en/mcp#scope-hierarchy-and-precedence) | `test_mcp_scope_order_and_approval` |
| `managed-mcp.json` replaces every other server. | [managed-mcp](https://code.claude.com/docs/en/managed-mcp#exclusive-control-with-managed-mcp-json) | `test_managed_mcp_file_is_exclusive` |

## Modes and the sandbox

| Behaviour | Source | Test |
| --- | --- | --- |
| Auto mode suspends broad shell allow rules and lets a classifier decide instead. | [permission-modes](https://code.claude.com/docs/en/permission-modes#how-auto-mode-evaluates-actions) | `test_every_category_of_a_bare_bash_rule_is_listed`, `test_auto_suspends_a_powershell_program_by_path` |
| Auto mode runs everything "with background safety checks": the classifier runs or blocks a call and does not ask. The report counts such calls apart from those that ask. | [permission-modes](https://code.claude.com/docs/en/permission-modes#available-modes) | `test_auto_headline_does_not_count_the_classifier_as_a_question` |
| In Plan mode a classifier can approve shell commands. permreach does not evaluate that mode and shows Manual instead. | [permission-modes](https://code.claude.com/docs/en/permission-modes#available-modes) | `test_headline_in_other_modes` |
| Accept edits mode also approves `mkdir`, `touch`, `rm`, `rmdir`, `mv`, `cp` and `sed` inside the working directories. | [permission-modes](https://code.claude.com/docs/en/permission-modes#auto-approve-file-edits-with-acceptedits-mode) | `test_accept_edits_covers_file_commands_in_the_project` |
| Don't ask mode denies what would have prompted. Deny and ask rules still hold in bypass mode. | [dontAsk](https://code.claude.com/docs/en/permission-modes#allow-only-pre-approved-tools-with-dontask-mode), [bypassPermissions](https://code.claude.com/docs/en/permission-modes#skip-all-checks-with-bypasspermissions-mode) | `test_ask_beats_a_more_specific_allow`, `test_defaults_without_any_rule` |
| With the sandbox and its auto-allow on, Bash runs unprompted unless a deny or a scoped ask rule matches. Native Windows has no sandbox. | [sandbox-reference](https://code.claude.com/docs/en/sandbox-reference#approvals-while-sandboxing-is-on) | `test_sandbox_auto_allow` |
| Read and Edit deny rules also limit every process in the sandbox, but by default an allow rule approves a retry outside it. permreach relies on the sandbox only when `allowUnsandboxedCommands` is `false`, file isolation is on, and `excludedCommands` does not name the command. | [sandbox-setup](https://code.claude.com/docs/en/sandbox-setup#turn-off-the-retry-with-strict-sandbox-mode), [settings-reference](https://code.claude.com/docs/en/settings-reference#sandbox-excludedcommands) | `test_file_deny_rules_and_scripts` |
| `denyInsteadOfPrompting` in user or managed settings denies what would have prompted. | [settings-reference](https://code.claude.com/docs/en/settings-reference#permissions-denyinsteadofprompting) | `test_deny_instead_of_prompting` |

## Assumptions where the documentation is silent or open-ended

- The start folder of a `/path` rule in managed settings is not documented. permreach uses the project folder.
- Whether path rules ignore case is not documented. permreach compares case.
- The list of allow rules that Auto mode suspends is given as examples. permreach applies the listed ones, so its Auto column can show "runs" for a rule that Claude Code also suspends.
- No path check is documented for `cp` or `curl --output` under an allow rule, so permreach reports that such a rule can write anywhere.
- `cat` on a file outside the project in Auto mode is shown as "classifier decides".
- `allowedMcpServers` and `deniedMcpServers` are not evaluated. The report says so when they are present.

## Codex

Only documented keys of `config.toml` are read, following [agent approvals and security](https://learn.chatgpt.com/docs/agent-approvals-security) and [config basics](https://learn.chatgpt.com/docs/config-file/config-basic), read on 2026-12-22: `sandbox_mode`, `approval_policy`, `default_permissions` (built-in names), `sandbox_workspace_write.network_access`, `sandbox_workspace_write.writable_roots`, `mcp_servers` and `projects.<path>.trust_level`. The project file overrides the user file. Tests: `test_codex`, `test_codex_ignores_an_untrusted_project`.

## Sample calls

Each sample call in `permreach/probes.py` carries the address of the vendor page that documents the behaviour it relies on, for example the git manual for `core.fsmonitor`. The report links to it.

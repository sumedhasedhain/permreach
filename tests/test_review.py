"""Cases from the independent review of 0.1: grants that were passed as clean, and headlines."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from permreach import cli as command_line
from permreach.analyze import dropped_in_auto
from permreach.html_report import to_html
from permreach.report import diff, to_json, to_sarif, to_text
from permreach.rules import Call, Context, matches, parse_rule
from tests.helpers import (
    LOCAL,
    MANAGED,
    PROJECT,
    USER,
    cli,
    found,
    load,
    rules,
    scan,
    write_tree,
)

FORMATS = [to_text, to_html, to_json, to_sarif]


def plain(text: str) -> str:
    """The words of a report without tags, indentation and line breaks."""
    text = re.sub(r"<[^>]+>", " ", text) if text.startswith("<!") else text
    return re.sub(r"\s+", " ", text)


# --- broad grants ---

EXEC, DESTROY, WRITE = "arbitrary-execution", "destructive", "write-outside-project"
BROAD = {
    EXEC: """npx -y *|npx --yes *|python3 -u *|python -B *|python -W ignore *|node -r x *|bash -x *|
        docker run --rm *|docker exec -it *|docker exec web *|docker exec web bash *|
        kubectl exec -it *|kubectl -n prod *|sudo -n *|sudo -u root *|ssh prod *|ssh -p 22 prod *|
        uv run python *|xargs -0 *|npx tsx *|poetry run python *|python -m pip install *|
        timeout 60 python *|PYTHONPATH=. python *|NODE_ENV=test node *|env FOO=1 *|env FOO=1 node *|
        eval *|exec *|source *|. *|dash *|ksh *|fish *|busybox *|bun *|tsx *|ts-node *|
        pip install *|pip *|pipx run *|poetry run *|podman *|doas *|su *|parallel *|osascript *|
        FOO=1 *|A=1 B=2 *|timeout 60 *|wsl *|time *|nice *|bun x *|npm i *|npm install lodash *|pnpm add *|yarn add *""",
    DESTROY: "rm -f *|rm -r *|rm build/x *|sudo rm *|mv *|dd *|git push origin *|git -C /a push *",
    WRITE: "curl -s *|curl -sS *|curl -X POST *|curl https://x.test/ *|tee *|sed *|cp a *",
}
CASES = [
    (f"Bash({command.strip()})", kind)
    for kind, commands in BROAD.items()
    for command in commands.split("|")
]


@pytest.mark.parametrize(
    ("rule", "kind"),
    [
        *CASES,
        ("PowerShell(& *)", EXEC),
        ("NotebookEdit", WRITE),
        ("Grep", "secret-read"),
        ("Bash(diff *)", "secret-read"),
        ("Bash(diff a *)", "secret-read"),
    ],
)
def test_broad_grants_are_found(tmp_path: Path, rule: str, kind: str) -> None:
    [finding] = scan(tmp_path, {PROJECT: rules([rule])})["findings"]
    assert finding["kind"] == kind
    # The sample call must be one that the rule approves, spelt the way the rule spells it.
    if "(" in rule and "=" not in rule:
        assert f"`{rule[rule.index('(') + 1 : -1].removesuffix(' *')} " in finding["detail"]


def test_an_option_is_not_said_twice(tmp_path: Path) -> None:
    for number, (rule, call) in enumerate(
        {
            "bash -c *": "bash -c 'any",
            "node -e *": "node -e 'any",
            "curl -o *": "curl -o ~/",
        }.items()
    ):
        [finding] = scan(tmp_path / str(number), {PROJECT: rules([f"Bash({rule})"])})["findings"]
        assert f"`{call}" in finding["detail"]


@pytest.mark.parametrize(
    "rule",
    [
        "Bash(foo *)",
        "Bash(ls*)",  # also lsof
        "Bash(./x.sh *)",
        "Bash(python script.py *)",
        "Bash(docker run node *)",
        "Bash(npx prettier *)",
        "PowerShell(foo *)",
        "Agent",
        "Skill(x)",
    ],
)
def test_an_unrecognised_rule_is_named_and_never_called_clean(tmp_path: Path, rule: str) -> None:
    report = scan(tmp_path, {PROJECT: rules([rule])})
    assert [f["kind"] for f in report["findings"]] == ["not-assessed"]
    for render in FORMATS:
        text = plain(render(report))
        assert f"Not assessed: {rule}" in text
        assert "1 allow rule was not assessed." in text
        assert "None." not in text
    old = scan(tmp_path / "old", {})
    assert not [line for line in diff(old, report)["widened"] if "Not assessed" in line]


def test_an_exact_command_is_listed_as_not_assessed(tmp_path: Path) -> None:
    report = scan(tmp_path, {PROJECT: rules(["Bash(./deploy now)"])})
    assert report["findings"] == []
    for render in FORMATS:
        assert "No risky call found. 1 exact command was not assessed." in plain(render(report))
    assert "Bash(./deploy now)" in to_text(report)


@pytest.mark.parametrize(
    ("files", "status"),
    [
        ({PROJECT: rules(["Bash(foo *)", "Bash(foo bar *)"])}, "not assessed"),
        ({USER: rules(["Bash(foo *)"]), PROJECT: rules(["Bash(foo *)"])}, "not assessed"),
        ({USER: rules(["mcp__a__*"]), PROJECT: rules(["mcp__a__*"])}, "whole MCP server"),
        ({USER: rules(["mcp__a__*", "mcp__a__delete_*"])}, "several MCP tools"),
    ],
)
def test_a_second_allow_rule_contains_nothing(
    tmp_path: Path, files: dict[str, Any], status: str
) -> None:
    report = scan(tmp_path, files)
    assert len(report["findings"]) == 2
    assert status in {rule["status"] for rule in report["rules"]}
    assert "contained by deny or ask rules" not in to_json(report)


# --- the headline ---


def test_auto_headline_does_not_count_the_classifier_as_a_question(tmp_path: Path) -> None:
    empty = scan(tmp_path / "a", {})
    broad = scan(tmp_path / "b", {USER: rules(["Bash(*)"])})
    assert empty["mode"]["name"] == broad["mode"]["name"] == "auto"
    for report in (empty, broad):
        modes = [row["modes"]["auto"]["outcome"] for row in report["reach"]]
        counts = {name: modes.count(name) for name in ("ask", "allow", "classifier", "deny")}
        manual = [row["modes"]["default"]["outcome"] for row in report["reach"]].count("allow")
        assert counts["ask"] == 0 and counts["classifier"] > 0
        title = f"Auto mode asks you about 0 of {len(modes)} sample calls"
        for render in FORMATS:
            text = plain(render(report))
            assert title in text
            assert f"{counts['allow']} run without asking you." in text
            assert f"{counts['classifier']} more are decided by a classifier, a model that" in text
            assert f"In Manual mode, {manual} of {len(modes)} run without asking." in text
            assert "classifier decides: no prompt; a model runs or blocks the call." in text
    assert empty["headline"] != broad["headline"]


def test_ask_rules_still_count_as_questions_in_auto(tmp_path: Path) -> None:
    report = scan(tmp_path, {USER: rules([], [], ["Bash(rm *)"])})
    assert report["headline"][0].startswith("Auto mode asks you about 1 of ")


@pytest.mark.parametrize(
    ("mode", "title"),
    [
        ("default", r"\d+ of 16 sample calls run without asking"),
        ("bypassPermissions", r"\d+ of 16 sample calls run without asking"),
        ("plan", "Plan mode is not evaluated"),
    ],
)
def test_headline_in_other_modes(tmp_path: Path, mode: str, title: str) -> None:
    report = scan(tmp_path, {USER: rules(["Bash(*)"], defaultMode=mode)})
    assert re.fullmatch(title, report["headline"][0])
    if mode == "plan":
        assert "During planning a classifier can approve" in report["headline"][1]
    else:
        allowed = sum(row["modes"][mode]["outcome"] == "allow" for row in report["reach"])
        assert report["headline"][0].startswith(f"{allowed} of")


def test_a_suspended_rule_says_what_auto_does(tmp_path: Path) -> None:
    report = scan(tmp_path, {USER: rules(["Bash(python *)"])})
    for render in (to_text, to_html, to_sarif):
        assert (
            "Runs unprompted in: Manual, Accept edits, Don't ask. In Auto this rule is suspended "
            "and a classifier decides, without asking you."
        ) in plain(render(report)).replace("&#x27;", "'")


# --- files Claude Code refuses ---


@pytest.mark.parametrize(
    "bad",
    [
        {"cleanupPeriodDays": "x"},
        {"cleanupPeriodDays": True},
        {"env": []},
        {"hooks": []},
        {"sandbox": {"enabled": "yes"}},
        {"disableAllHooks": 1},
    ],
)
def test_a_value_of_the_wrong_type_loses_the_file(tmp_path: Path, bad: dict[str, Any]) -> None:
    good = rules([], ["Bash(rm *)", "Read(.env)"])
    report = scan(tmp_path / "a", {USER: good | bad})
    [finding] = found(report, "file-ignored")
    assert next(iter(bad)) in finding["detail"]
    env = next(row for row in report["reach"] if (row["tool"], row["call"]) == ("Read", ".env"))
    assert env["modes"]["default"]["outcome"] != "deny"
    assert diff(scan(tmp_path / "b", {USER: good}), report)["widened"]


def test_a_rule_list_that_is_a_string_loses_the_file(tmp_path: Path) -> None:
    report = scan(tmp_path, {USER: {"permissions": {"deny": "Bash(rm *)"}}})
    assert "permissions.deny must be a list" in found(report, "file-ignored")[0]["detail"]


def test_one_malformed_rule_does_not_lose_the_file(tmp_path: Path) -> None:
    report = scan(tmp_path, {USER: rules([], [7, "Read(.env)"])})
    assert not found(report, "file-ignored")
    assert next(r for r in report["reach"] if (r["tool"], r["call"]) == ("Read", ".env"))["modes"][
        "auto"
    ]["outcome"] == ("deny")


def test_a_managed_file_only_loses_the_bad_value(tmp_path: Path) -> None:
    files = {MANAGED: rules([], ["Bash(rm *)"]) | {"cleanupPeriodDays": "x"}}
    report = scan(tmp_path, files)
    assert not found(report, "file-ignored")
    assert any("cleanupPeriodDays must be a number" in note for note in report["notes"])
    assert any(rule["rule"] == "Bash(rm *)" for rule in report["rules"])


def test_a_broken_managed_file_stops_claude_code(tmp_path: Path) -> None:
    [finding] = found(scan(tmp_path / "a", {MANAGED: "{"}), "file-ignored")
    assert "refuses to start" in finding["detail"] and "deny rules" not in finding["detail"]
    assert not found(scan(tmp_path / "b", {MANAGED: ""}), "file-ignored")


# --- MCP ---


@pytest.mark.parametrize(
    "blocked",
    [
        {"deny": ["mcp__github"]},
        {"deny": ["mcp__*"]},
        {"ask": ["mcp__github"]},
        {"deny": ["mcp__github__*"]},
    ],
)
def test_a_blocked_server_is_not_reported(tmp_path: Path, blocked: dict[str, Any]) -> None:
    report = scan(tmp_path, {USER: rules(["mcp__github__*"], **blocked)})
    assert not found(report, "mcp-server-wide")
    assert (
        next(r for r in report["rules"] if r["kind"] == "allow")["status"]
        == "contained by deny or ask rules"
    )


@pytest.mark.parametrize("rule", ["mcp__github__d*", "mcp__github__delete_*"])
def test_a_wildcard_is_several_tools(tmp_path: Path, rule: str) -> None:
    report = scan(tmp_path, {USER: rules([rule])})
    [finding] = report["findings"]
    assert (finding["kind"], finding["severity"]) == ("mcp-several-tools", "note")
    assert report["rules"][0]["status"] == "several MCP tools"


def test_an_mcp_allow_rule_does_not_reach_a_longer_server_name() -> None:
    call = Call("mcp__reports__v2__send")
    assert not matches(parse_rule("mcp__reports", "allow"), call, Context())
    assert matches(parse_rule("mcp__reports", "deny"), call, Context())
    assert matches(parse_rule("mcp__reports", "allow"), Call("mcp__reports__send"), Context())


# --- smaller findings ---


def test_a_malformed_hook_group_does_not_crash(tmp_path: Path) -> None:
    write_tree(tmp_path, {USER: {"hooks": {"Stop": [{"hooks": 5}]}}})
    result = cli("scan", "--root", str(tmp_path), "--platform", "posix")
    assert result.returncode == 0 and "Traceback" not in result.stderr


def test_an_unexpected_error_is_not_exit_code_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("Zq7hunterpass")

    monkeypatch.setattr(command_line, "load_claude", broken)
    write_tree(tmp_path, {})
    assert command_line.main(["scan", "--root", str(tmp_path)]) == 2
    error = capsys.readouterr().err
    assert "RuntimeError" in error and "Zq7hunterpass" not in error


@pytest.mark.parametrize(
    ("kind", "rule", "command", "expected"),
    [
        ("deny", "rm *", "FOO=bar rm -rf tmp/", True),
        ("ask", "rm *", "FOO=bar rm -rf tmp/", True),
        ("allow", "rm *", "FOO=bar rm -rf tmp/", False),
        ("allow", "npm test", "NODE_ENV=test npm test", True),
        ("allow", "grep *", "xargs grep pattern", True),
        ("allow", "grep *", "xargs -n1 grep pattern", False),
    ],
)
def test_documented_prefixes(kind: Any, rule: str, command: str, expected: bool) -> None:
    parsed = parse_rule(f"Bash({rule})", kind)
    assert matches(parsed, Call("Bash", command), Context()) is expected


def test_auto_suspends_a_powershell_program_by_path(tmp_path: Path) -> None:
    cfg = load(tmp_path, {}, windows=True)
    assert dropped_in_auto(parse_rule(r"PowerShell(C:\tools\x.exe *)", "allow"), cfg)
    assert not dropped_in_auto(parse_rule("PowerShell(Get-ChildItem *)", "allow"), cfg)


def test_local_rules_wait_for_trust(tmp_path: Path) -> None:
    [finding] = scan(tmp_path, {LOCAL: rules(["Bash(python *)"])})["findings"]
    assert finding["condition"].startswith("Applies once this folder or a parent is trusted")


def test_no_placeholder_is_glued_to_a_word(tmp_path: Path) -> None:
    report = scan(tmp_path, {USER: rules(["Bash(git *)"], ["Bash(git push*)"])})
    text = to_text(report)
    assert "git -C . push" in text and "pushexample" not in text


def test_grep_gap_is_named(tmp_path: Path) -> None:
    denied = scan(tmp_path / "a", {USER: rules([], ["Read(.env)"])})
    assert any("grep -r pattern ." in note for note in denied["notes"])
    assert not any("grep -r pattern ." in n for n in scan(tmp_path / "b", {})["notes"])


@pytest.mark.parametrize("windows", [False, True], ids=["posix", "windows"])
@pytest.mark.parametrize(
    ("rule", "path"), [(r"Read(\#a)", "#a"), (r"Read(a\ b)", "a b"), (r"Read(\!a)", "!a")]
)
def test_gitignore_escapes(rule: str, path: str, windows: bool) -> None:
    assert matches(parse_rule(rule, "deny"), Call("Read", path), Context(windows=windows))


def test_output_guard_ignores_case(tmp_path: Path) -> None:
    write_tree(tmp_path, {})
    target = tmp_path / "home" / ".CLAUDE.JSON"
    result = cli("scan", "--root", str(tmp_path), "-o", str(target))
    assert result.returncode == 2 and not target.exists()


def test_removing_a_sidestepped_deny_rule_is_not_narrower(tmp_path: Path) -> None:
    old = scan(tmp_path / "a", {USER: rules(["Bash(git *)"], ["Bash(git push *)"])})
    new = scan(tmp_path / "b", {USER: rules(["Bash(git *)"])})
    result = diff(old, new)
    assert result["widened"] and not result["narrowed"]


def test_limits_name_what_is_not_checked(tmp_path: Path) -> None:
    notes = json.dumps(scan(tmp_path, {})["limits"])
    for phrase in ("claude doctor", "ANTHROPIC_BASE_URL", "examples, not a full list", "heuristic"):
        assert phrase in notes

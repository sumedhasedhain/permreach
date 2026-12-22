"""The command line, the output formats, and the promises: read-only, offline, explicit."""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from examples.make_demo import FAKE_TOKEN, FILES
from permreach.html_report import to_html
from permreach.report import diff, to_json, to_sarif, to_text
from tests.helpers import LOCAL, MCP, PROJECT, REPO, USER, cli, rules, scan, write_tree

FORMATS = ("text", "json", "sarif", "html")


@pytest.fixture
def demo(tmp_path: Path) -> Path:
    return write_tree(tmp_path / "demo", FILES)


def digest(root: Path) -> dict[str, tuple[str, int]]:
    return {
        str(p.relative_to(root)): (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_inputs_are_unchanged_by_every_format(demo: Path, tmp_path: Path) -> None:
    before = digest(demo)
    for name in FORMATS:
        out = tmp_path / f"report.{name}"
        assert cli("scan", "--root", str(demo), "--format", name, "-o", str(out)).returncode == 0
        assert out.stat().st_size > 1000
    assert digest(demo) == before


AUDIT = """
import json, os, sys
seen = []
def hook(event, args):
    if event == "open" and isinstance(args[0], (str, bytes, os.PathLike)):
        seen.append(["open", os.fsdecode(args[0]), str(args[1])])
    elif event.startswith(("socket.", "subprocess.", "os.system", "os.exec", "os.remove", "os.rename")):
        seen.append([event, "", ""])
from permreach import cli
sys.addaudithook(hook)
code = cli.main(sys.argv[2:])
with open(sys.argv[1], "w") as handle:
    json.dump(seen, handle)
sys.exit(code)
"""


def test_only_named_directories_are_opened_and_nothing_is_sent_or_run(
    demo: Path, tmp_path: Path
) -> None:
    """Points every home variable at a decoy, then checks what the process really opened."""
    decoy = (
        write_tree(tmp_path / "decoy", {USER: rules(["Bash"]), "home/.claude.json": "{}"}) / "home"
    )
    log = tmp_path / "audit.json"
    env = os.environ | {
        "HOME": str(decoy),
        "USERPROFILE": str(decoy),
        "CLAUDE_CONFIG_DIR": str(decoy / ".claude"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    command = [sys.executable, "-c", AUDIT, str(log), "scan", "--root", str(demo)]
    subprocess.run(command, cwd=REPO, env=env, check=True, capture_output=True)
    events = json.loads(log.read_text())
    opened = [path for event, path, _ in events if event == "open"]
    assert sum(".claude" in path for path in opened) >= 3
    assert not [path for path in opened if "decoy" in path]
    assert not [e for e in events if e[0] != "open"]
    assert not [mode for _, path, mode in events if str(demo) in path and set("wa+x") & set(mode)]


def test_scan_needs_an_explicit_target(tmp_path: Path) -> None:
    result = cli("scan")
    assert result.returncode == 2 and '--home "$HOME" --project .' in result.stderr
    assert result.stdout == ""
    for args, message in (
        (["--root", str(tmp_path / "none")], "not a directory"),
        (["--root", str(tmp_path)], "no home, project or managed"),
        (["--project", str(tmp_path / "none")], "not a directory"),
        (["--root", str(tmp_path), "--home", str(tmp_path)], "either --root or"),
    ):
        result = cli("scan", *args)
        assert result.returncode == 2 and message in result.stderr


@pytest.mark.parametrize(
    "target",
    ["project/.claude/settings.json", "project/.mcp.json", "managed/managed-settings.json"],
)
def test_output_never_replaces_configuration(demo: Path, target: str) -> None:
    before = digest(demo)
    result = cli("scan", "--root", str(demo), "-o", str(demo / target))
    assert result.returncode == 2 and "choose another place" in result.stderr
    assert digest(demo) == before


def test_fail_on(demo: Path, tmp_path: Path) -> None:
    assert cli("scan", "--root", str(demo)).returncode == 0
    assert cli("scan", "--root", str(demo), "--fail-on", "high").returncode == 1
    quiet = write_tree(tmp_path / "quiet", {USER: rules(["Bash(git log *)"])})
    assert cli("scan", "--root", str(quiet), "--fail-on", "medium").returncode == 0
    assert cli("scan", "--root", str(quiet), "--fail-on", "low").returncode == 1


@pytest.mark.parametrize("windows", [False, True], ids=["posix", "windows"])
def test_no_format_shows_a_secret_or_a_real_path(tmp_path: Path, windows: bool) -> None:
    report = scan(tmp_path, FILES, windows)
    old = scan(tmp_path / "b", {}, windows)
    outputs = [to_text(report), to_json(report), to_sarif(report), to_html(report)]
    outputs.append(json.dumps(diff(old, report)))
    for text in outputs:
        assert FAKE_TOKEN not in text and FAKE_TOKEN[4:20] not in text
        assert tmp_path.name not in text


def test_error_messages_do_not_quote_the_file(tmp_path: Path) -> None:
    root = write_tree(tmp_path, {USER: '{"env": {"TOKEN": "' + FAKE_TOKEN + '" oops}}'})
    result = cli("scan", "--root", str(root))
    assert "invalid JSON" in result.stdout
    assert FAKE_TOKEN not in result.stdout + result.stderr


def test_json_is_deterministic(tmp_path: Path) -> None:
    first, second = scan(tmp_path / "a", FILES), scan(tmp_path / "b", FILES)
    assert to_json(first) == to_json(second)


def test_sarif_shape(tmp_path: Path) -> None:
    report = scan(tmp_path, FILES)
    document = json.loads(to_sarif(report))
    [run] = document["runs"]
    assert document["version"] == "2.1.0" and len(run["results"]) == len(report["findings"])
    ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    for result in run["results"]:
        place = result["locations"][0]["physicalLocation"]
        assert result["ruleId"] in ids and result["level"] in ("error", "warning", "note")
        assert place["region"]["startLine"] >= 1
        assert not re.match(r"/|[A-Za-z]:|~", place["artifactLocation"]["uri"])
    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]
    }
    assert ".claude/settings.local.json" in uris and ".mcp.json" in uris


def test_html_escapes_hostile_configuration(tmp_path: Path) -> None:
    evil = "<img src=x onerror=alert(1)>\"'&"
    files = {
        PROJECT: rules([f"Bash(python {evil}*)", "Bash(git *)"], [f"Write({evil})"])
        | {"hooks": {evil: [{"matcher": evil, "hooks": [{"type": "command", "command": evil}]}]}},
        MCP: {"mcpServers": {evil: {"command": "npx", "args": [evil]}}},
    }
    page = to_html(scan(tmp_path, files))
    assert "<img" not in page and "<script" not in page and "&lt;img" in page
    [css] = re.findall(r"<style>(.*?)</style>", page, re.S)
    expected = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    assert f"style-src &#x27;sha256-{expected}" in page or f"style-src 'sha256-{expected}'" in page
    assert " style=" not in page


def test_text_output_holds_no_control_characters(tmp_path: Path) -> None:
    files = {
        PROJECT: rules(["Bash(python \x1b[2J*)"]),
        MCP: {"mcpServers": {"\x07a\u202e": {"command": "x"}}},
    }
    text = to_text(scan(tmp_path, files))
    assert not re.search(r"[\x00-\x09\x0b-\x1f\u202e]", text)


# --- diff ---


def save(path: Path, report: dict[str, Any]) -> str:
    path.write_text(to_json(report), encoding="utf-8")
    return str(path)


def test_diff_reports_wider_and_narrower_reach(tmp_path: Path) -> None:
    old = scan(tmp_path / "a", {USER: rules(["Bash(git status *)"], ["Bash(curl *)"])})
    new = scan(tmp_path / "b", {USER: rules(["Bash(git *)"], ["Bash(curl *)"])})
    a, b = save(tmp_path / "old.json", old), save(tmp_path / "new.json", new)
    wider = cli("diff", a, b)
    assert wider.returncode == 1
    assert "+ high: Arbitrary execution: Bash(git *) (~/.claude/settings.json)" in wider.stdout
    assert "git reset --hard HEAD~1: asks -> runs" in wider.stdout
    assert "+ allow Bash(git *) in ~/.claude/settings.json" in wider.stdout
    back = cli("diff", b, a)
    assert back.returncode == 0 and "WIDER REACH  none" in back.stdout
    machine = cli("diff", a, b, "--format", "json")
    assert machine.returncode == 1 and json.loads(machine.stdout)["widened"]


def test_removing_a_deny_rule_widens_reach(tmp_path: Path) -> None:
    old = scan(tmp_path / "a", {USER: rules(["Bash(rm *)"], ["Bash(rm *)"])})
    new = scan(tmp_path / "b", {USER: rules(["Bash(rm *)"])})
    assert diff(old, new)["widened"]


QUIET = rules(["Bash(npm test)"], ["Read(./secrets/**)"], ["Bash(make deploy)"], defaultMode="plan")


def server(command: str) -> dict[str, Any]:
    return {"mcpServers": {"s": {"command": command}}}


@pytest.mark.parametrize(
    ("change", "text"),
    [
        ({PROJECT: rules(["Bash(sometool *)"])}, "`sometool sample` asks -> runs"),
        ({PROJECT: rules(["mcp__issues__close"])}, "mcp__issues__close"),
        ({PROJECT: rules(["WebFetch(domain:example.com)"])}, "example.com"),
        ({PROJECT: rules(["Edit(/src/**)"])}, "`Edit src/file` asks -> runs"),
        ({PROJECT: rules(additionalDirectories=["../docs"])}, "additional directory ../docs"),
        ({LOCAL: rules(defaultMode="acceptEdits")}, "start mode Plan -> Accept edits"),
        ({MCP: server("issue-server")}, "MCP server s: issue-server"),
        (
            {PROJECT: {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "make x"}]}]}}},
            "Stop (*) runs: make x",
        ),
        (
            {USER: QUIET | {"permissions": QUIET["permissions"] | {"deny": []}}},
            "`Read ./secrets/file` blocked -> runs",
        ),
        (
            {USER: QUIET | {"permissions": QUIET["permissions"] | {"ask": []}}},
            "`make deploy` asks -> classifier decides",
        ),
    ],
)
def test_changes_without_a_finding_still_widen_reach(
    tmp_path: Path, change: dict[str, Any], text: str
) -> None:
    old = scan(tmp_path / "a", {USER: QUIET})
    new = scan(tmp_path / "b", {USER: QUIET} | change)
    assert {f["kind"] for f in old["findings"] + new["findings"]} <= {"not-assessed"}
    result = diff(old, new)
    assert text in "\n".join(result["widened"])
    back = diff(new, old)
    assert not back["widened"] and back["narrowed"]


def test_switching_protection_off_widens_reach(tmp_path: Path) -> None:
    box = {"sandbox": {"enabled": True, "allowUnsandboxedCommands": False}}
    keys = {
        "disableAutoMode": "disable",
        "disableBypassPermissionsMode": "disable",
        "denyInsteadOfPrompting": True,
        "blockWritesOutsideWorkingDirectories": True,
        "blockReadsOutsideWorkingDirectories": True,
        "defaultMode": "plan",
    }
    old = scan(tmp_path / "a", {USER: rules(**keys) | box})
    new = scan(tmp_path / "b", {USER: rules(defaultMode="plan")})
    assert sum(entry.endswith(" is off") for entry in diff(old, new)["widened"]) == 7
    assert not diff(new, old)["widened"]


def test_approving_a_server_in_advance_widens_reach(tmp_path: Path) -> None:
    old = scan(tmp_path / "a", {MCP: server("x")})
    new = scan(tmp_path / "b", {MCP: server("x"), LOCAL: {"enabledMcpjsonServers": ["s"]}})
    assert "MCP server s: x (now starts without a question)" in diff(old, new)["widened"]


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (["Bash(git *)"], ["Bash(git status *)"]),
        (["Bash(python:*)"], ["Bash(python -m pytest)", "Bash(python -m ruff check .)"]),
        (["Bash"], ["Bash(npm test)"]),
        (["Edit"], ["Edit(/src/**)"]),
        (["WebFetch"], ["WebFetch(domain:docs.python.org)"]),
        (["mcp__a"], ["mcp__a__get"]),
    ],
)
def test_following_the_advice_is_not_wider(
    tmp_path: Path, before: list[str], after: list[str]
) -> None:
    result = diff(
        scan(tmp_path / "a", {USER: rules(before)}), scan(tmp_path / "b", {USER: rules(after)})
    )
    assert not result["widened"] and result["narrowed"]


def test_moving_a_rule_to_another_file_is_not_wider(tmp_path: Path) -> None:
    old = scan(tmp_path / "a", {USER: rules(["Bash(sometool *)"])})
    new = scan(tmp_path / "b", {PROJECT: rules(["Bash(sometool *)"])})
    assert not diff(old, new)["widened"]


def test_reports_for_different_platforms_are_not_compared(tmp_path: Path) -> None:
    a = save(tmp_path / "a.json", scan(tmp_path / "a", {}))
    b = save(tmp_path / "b.json", scan(tmp_path / "b", {}, windows=True))
    result = cli("diff", a, b)
    assert result.returncode == 2 and "--platform" in result.stderr


def test_equal_spellings_are_not_a_change(tmp_path: Path) -> None:
    old = scan(tmp_path / "a", {USER: rules(["Bash(git:*)", "Bash(*)"])})
    new = scan(tmp_path / "b", {USER: rules(["Bash(git *)", "Bash"])})
    result = diff(old, new)
    assert not any(result[k] for k in ("widened", "narrowed", "rules_added", "rules_removed"))


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("{", "invalid JSON"),
        ("{}", "not a permreach JSON report"),
        ('{"tool": "permreach", "schema": 99}', "not a permreach JSON report"),
        ('{"tool": "permreach", "schema": 1, "findings": [{}]}', "damaged"),
        ('{"tool": "permreach", "schema": 1, "findings": 3}', "damaged"),
    ],
)
def test_diff_rejects_other_files(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "x.json"
    path.write_text(content)
    result = cli("diff", str(path), str(path))
    assert result.returncode == 2 and message in result.stderr and "Traceback" not in result.stderr


def test_diff_missing_file(tmp_path: Path) -> None:
    result = cli("diff", str(tmp_path / "a"), str(tmp_path / "b"))
    assert result.returncode == 2 and "cannot be read" in result.stderr


def test_many_rules_stay_fast_and_too_many_are_refused(tmp_path: Path) -> None:
    import time

    begin = time.perf_counter()
    scan(tmp_path, {USER: rules([f"Bash(git x{i} *)" for i in range(1500)] + ["Bash"] * 20)})
    assert time.perf_counter() - begin < 60
    root = write_tree(tmp_path / "b", {USER: rules(["Bash(a)"] * 2001)})
    result = cli("scan", "--root", str(root))
    assert result.returncode == 2 and "2000 permission rules" in result.stderr

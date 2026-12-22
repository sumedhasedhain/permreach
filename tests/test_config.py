"""Precedence, merging, secrets and unusable files."""

import json
import os
import re
from pathlib import Path
from typing import Any

import pytest

from permreach.analyze import decide
from permreach.config import mask, visible
from permreach.html_report import to_html
from permreach.report import diff, diff_text, to_json, to_sarif, to_text
from permreach.rules import Call
from tests.helpers import LOCAL, MANAGED, MCP, PROJECT, STATE, USER, found, load, rules, scan

PUSH = Call("Bash", "git push origin main")


@pytest.mark.parametrize("deny_file", [USER, PROJECT, LOCAL, MANAGED])
@pytest.mark.parametrize("allow_file", [USER, PROJECT, LOCAL, MANAGED])
def test_a_deny_in_any_scope_beats_an_allow_in_any_scope(
    tmp_path: Path, deny_file: str, allow_file: str
) -> None:
    allow, deny = "Bash(git push origin main)", "Bash(git push *)"
    files = {allow_file: rules([allow]), deny_file: rules([], [deny])}
    if allow_file == deny_file:
        files = {allow_file: rules([allow], [deny])}
    assert decide(PUSH, load(tmp_path, files), "default").outcome == "deny"


def test_ask_beats_a_more_specific_allow(tmp_path: Path) -> None:
    files = {LOCAL: rules(["Bash(git push origin main)"]), USER: rules(ask=["Bash(git push *)"])}
    cfg = load(tmp_path, files)
    assert decide(PUSH, cfg, "default").outcome == "ask"
    assert decide(PUSH, cfg, "dontAsk").outcome == "deny"
    assert decide(PUSH, cfg, "bypassPermissions").outcome == "ask"


def test_allow_lists_from_every_scope_combine(tmp_path: Path) -> None:
    files = {f: rules([f"Bash(tool{i})"]) for i, f in enumerate((USER, PROJECT, LOCAL, MANAGED))}
    cfg = load(tmp_path, files)
    for i in range(4):
        assert decide(Call("Bash", f"tool{i}"), cfg, "default").outcome == "allow"


def test_managed_only_rules(tmp_path: Path) -> None:
    lock = {"allowManagedPermissionRulesOnly": True}
    files = {USER: rules(["Bash"], ["Bash(rm *)"]), MANAGED: rules(["Bash(ls)"]) | lock}
    cfg = load(tmp_path, files)
    assert decide(PUSH, cfg, "default").outcome == "ask"
    assert decide(Call("Bash", "ls"), cfg, "default").outcome == "allow"
    # The key is read from managed settings only.
    other = load(tmp_path / "b", {USER: rules(["Bash"]) | lock})
    assert decide(PUSH, other, "default").outcome == "allow"


def test_managed_drop_ins_merge_in_alphabetical_order(tmp_path: Path) -> None:
    def mode(name: str) -> dict[str, object]:
        return rules(defaultMode=name)

    files = {
        MANAGED: rules([], ["Bash(a)"], defaultMode="plan"),
        "managed/managed-settings.d/20-b.json": mode("acceptEdits"),
        "managed/managed-settings.d/10-a.json": mode("dontAsk"),
        "managed/managed-settings.d/.hidden.json": mode("default"),
        "managed/managed-settings.d/90.txt": "not read",
        USER: mode("default"),
    }
    cfg = load(tmp_path, files)
    assert cfg.mode == "acceptEdits"
    assert decide(Call("Bash", "a"), cfg, "default").outcome == "deny"


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({}, "auto"),
        ({USER: rules(disableAutoMode="disable")}, "default"),
        ({USER: rules(defaultMode="manual")}, "default"),
        (
            {USER: rules(defaultMode="plan"), PROJECT: rules(defaultMode="acceptEdits")},
            "acceptEdits",
        ),
        (
            {PROJECT: rules(defaultMode="acceptEdits"), LOCAL: rules(defaultMode="dontAsk")},
            "dontAsk",
        ),
        ({LOCAL: rules(defaultMode="dontAsk"), MANAGED: rules(defaultMode="plan")}, "plan"),
        ({USER: rules(defaultMode="bypassPermissions")}, "bypassPermissions"),
        ({PROJECT: rules(defaultMode="bypassPermissions")}, "default"),
        ({LOCAL: rules(defaultMode="auto"), USER: rules(defaultMode="plan")}, "plan"),
        (
            {
                USER: rules(defaultMode="bypassPermissions"),
                PROJECT: rules(disableBypassPermissionsMode="disable"),
            },
            "auto",
        ),
        ({USER: rules(defaultMode=["odd"])}, "auto"),
    ],
)
def test_start_mode(tmp_path: Path, files: dict[str, object], expected: str) -> None:
    assert load(tmp_path, files).mode == expected


def hook(command: str) -> dict[str, object]:
    return {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": command}]}]}}


def test_hooks_merge_and_can_be_switched_off(tmp_path: Path) -> None:
    files: dict[str, dict[str, object]] = {USER: hook("u"), PROJECT: hook("p"), MANAGED: hook("m")}

    def targets(name: str, change: dict[str, Any]) -> list[str]:
        merged = {f: files.get(f, {}) | change.get(f, {}) for f in {*files, *change}}
        return sorted(c.target for c in load(tmp_path / name, merged).commands)

    assert targets("a", {}) == ["m", "p", "u"]
    assert targets("b", {USER: {"disableAllHooks": True}}) == ["m"]
    off_then_on = {USER: {"disableAllHooks": True}, PROJECT: {"disableAllHooks": False}}
    assert targets("c", off_then_on) == ["m", "p", "u"]
    assert targets("d", {MANAGED: {"disableAllHooks": True}}) == []
    assert targets("e", {MANAGED: {"allowManagedHooksOnly": True}}) == ["m"]


def test_mcp_scope_order_and_approval(tmp_path: Path) -> None:
    def server(name: str) -> dict[str, object]:
        return {"command": name}

    project_path = str((tmp_path / "project").absolute())
    files = {
        STATE: {
            "oauthAccount": {"emailAddress": "person@example.test"},
            "mcpServers": {"a": server("user"), "b": server("user"), "c": server("user")},
            "projects": {project_path: {"mcpServers": {"a": server("local")}}},
        },
        MCP: {"mcpServers": {n: server("project") for n in "abde"}},
        USER: {"enabledMcpjsonServers": ["b", "d"]},
        PROJECT: {"disabledMcpjsonServers": ["d"]},
    }
    report = scan(tmp_path, files, windows=os.name == "nt")
    live = {
        s["name"]: (s["target"], s["state"])
        for s in report["servers"]
        if "not loaded" not in s["state"]
    }
    assert live == {
        "a": ("local", "loaded"),
        "b": ("project", "approved"),
        "c": ("user", "loaded"),
        "d": ("project", "rejected"),
        "e": ("project", "asks before first use"),
    }
    assert "person@example.test" not in json.dumps(report)


def test_managed_mcp_file_is_exclusive(tmp_path: Path) -> None:
    files = {
        "managed/managed-mcp.json": {"mcpServers": {"m": {"command": "m"}}},
        MCP: {"mcpServers": {"p": {"command": "npx", "args": ["pkg"]}}},
    }
    report = scan(tmp_path, files)
    states = {s["name"]: s["state"] for s in report["servers"]}
    assert states["m"] == "loaded" and states["p"].startswith("not loaded")
    assert not found(report, "mcp-unpinned")


# --- secrets ---


def fake(prefix: str, length: int = 40) -> str:
    return prefix + ("Zq7" * 40)[:length]


CANARIES = {
    "anthropic": fake("sk-" + "ant-"),
    "github": fake("ghp" + "_"),
    "aws": "AKIA" + "Q7" * 8,
    "slack": fake("xoxb" + "-"),
    "plain": "hunter-" + "canary-9",
}


@pytest.mark.parametrize("canary", CANARIES.values(), ids=CANARIES)
def test_secrets_never_leave_the_loader(tmp_path: Path, canary: str) -> None:
    files = {
        USER: rules([f'Bash(curl -H "Authorization: Bearer {canary}" https://x.test)'])
        | {
            "env": {"SERVICE_TOKEN": canary},
            "apiKeyHelper": f"echo --password '{canary} more words'",
        },
        PROJECT: {
            "hooks": {
                "Stop": [
                    {
                        "hooks": [
                            {"type": "http", "url": f"https://u:{canary}@x.test/?api_key={canary}"}
                        ]
                    }
                ]
            }
        },
        MCP: {
            "mcpServers": {
                "s": {"command": "x", "args": ["--api-key", canary, f"--token={canary}"]},
                "h": {
                    "url": "https://x.test",
                    "headers": {"X-Api-Key": canary, "Authorization": f"Bearer {canary}"},
                },
            }
        },
        "home/.codex/config.toml": f'[mcp_servers.c]\ncommand = "c"\nenv = {{ DB_PASSWORD = "{canary}" }}\n',
    }
    report = scan(tmp_path, files)
    assert canary not in json.dumps(report)
    wheres = " ".join(f["subject"] for f in found(report, "secret-in-config"))
    for place in (
        "env.SERVICE_TOKEN",
        "apiKeyHelper",
        "args",
        "headers.X-Api-Key",
        "headers.Authorization",
        "env.DB_PASSWORD",
        "permissions.allow",
        "url",
    ):
        assert place in wheres, place


OPAQUE = "aB3" * 8
URLS = [
    "https://hooks.slack.com/" + "services/T00000001/B00000002/" + OPAQUE,
    "https://discord.com/" + "api/webhooks/123456789012345678/" + "x-Y_z9" * 11,
    "https://mcp.x.test/s/" + OPAQUE + "/mcp",
    "https://mcp.x.test/s/" + "deadbeef-0000-4000-8000-" + "00c0ffee0000" + "/mcp",
    "https://api.x.test/run?code=" + OPAQUE + "&v=1",
    "https://api.x.test/bot123456789:" + "AA" + OPAQUE + "/send",
]


@pytest.mark.parametrize("url", URLS)
def test_credentials_inside_an_address(tmp_path: Path, url: str) -> None:
    hooks = [{"type": "http", "url": url}, {"type": "command", "command": f"curl -d @- '{url}'"}]
    files = {
        USER: {"hooks": {"Stop": [{"hooks": hooks}]}} | rules([f"Bash(curl {url})"]),
        MCP: {"mcpServers": {"s": {"type": "http", "url": url}}},
        "home/.codex/config.toml": f'[mcp_servers.c]\nurl = "{url}"\n',
    }
    report = scan(tmp_path, files)
    changes = diff(scan(tmp_path / "b", {}), report)
    texts = [f(report) for f in (to_text, to_json, to_sarif, to_html)]
    path = url.split("/", 3)[3]
    secret = max(re.split(r"[/?&=]", path), key=len)
    for text in [*texts, json.dumps(changes), diff_text(changes)]:
        assert secret not in text and "T00000001" not in text
    assert len(found(report, "secret-in-config")) == 5


@pytest.mark.parametrize(
    "url",
    [
        "https://api.githubcopilot.com/mcp/",
        "https://x.test/my-long-project-name-2026-documentation/index.html",
        "https://x.test/releases/download/v1.2.3/tool-v1.2.3-linux-x86_64.tar.gz",
        "https://${HOST}/mcp",
    ],
)
def test_ordinary_addresses_are_left_alone(url: str) -> None:
    assert mask(f"curl {url} -o x") == (f"curl {url} -o x", [])


def test_a_commit_hash_is_masked_but_not_reported() -> None:
    masked, kinds = mask("curl https://x.test/" + "0a1b2c3d" * 5 + "/install.sh")
    assert "0a1b" not in masked and kinds == []


@pytest.mark.parametrize(
    "value",
    [
        "Bearer ${API_KEY}",
        "${TOKEN:-}",
        "$TOKEN",
        "$(op read op://vault/item)",
        "%API_KEY%",
        "<your token here>",
        "true",
    ],
)
def test_references_are_not_secrets(tmp_path: Path, value: str) -> None:
    server = {"url": "https://x.test", "headers": {"Authorization": value}}
    report = scan(tmp_path, {MCP: {"mcpServers": {"s": server}}})
    assert not found(report, "secret-in-config")


def test_ordinary_values_are_not_secrets(tmp_path: Path) -> None:
    env = {
        "MAX_THINKING_TOKENS": "31999",
        "GOOGLE_APPLICATION_CREDENTIALS": "/etc/gcp/key.json",
        "NODE_ENV": "test",
    }
    prompt = {"type": "prompt", "prompt": "Check that token validation and password rules are kept"}
    files = {USER: {"env": env, "hooks": {"Stop": [{"hooks": [prompt]}]}}}
    assert not found(scan(tmp_path, files), "secret-in-config")


def test_mask_leaves_no_fragment() -> None:
    secret = CANARIES["github"]
    masked, kinds = mask(f"x {secret} y")
    assert masked == "x [masked] y" and kinds == ["GitHub token"]


def test_control_characters_are_made_visible() -> None:
    assert visible("a\x1b[31m\u202eb\n") == "a\\u001b[31m\\u202eb\\u000a"


# --- files that cannot be used ---


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        ('{"permissions": {"deny": ["Bash(rm *)"],}}', "invalid JSON at line 1"),
        ("[]", "not an object"),
        ("[" * 200_000, "nested too deeply"),
        ("", "invalid JSON"),
    ],
)
def test_unusable_file_is_reported_and_its_denies_are_dropped(
    tmp_path: Path, content: str, reason: str
) -> None:
    report = scan(tmp_path, {USER: content, PROJECT: rules(["Bash(rm *)"])})
    [finding] = found(report, "file-ignored")
    assert finding["severity"] == "high" and reason in finding["detail"]
    assert found(report, "destructive")


def test_large_and_binary_files_are_refused(tmp_path: Path) -> None:
    load(tmp_path, {})
    folder = tmp_path / "home" / ".claude"
    folder.mkdir()
    (folder / "settings.json").write_bytes(b" " * (2 * 1024 * 1024 + 1))
    (tmp_path / "project" / ".mcp.json").write_bytes(b"\xff\xfe\x00")
    (tmp_path / "project" / ".claude" / "settings.json").mkdir(parents=True)
    details = {s["label"]: s["detail"] for s in scan(tmp_path, {})["sources"]}
    assert "larger than 2 MiB" in details["~/.claude/settings.json"]
    assert "UTF-8" in details[".mcp.json"]
    assert "regular file" in details[".claude/settings.json"]


def test_values_of_the_wrong_type_do_not_crash(tmp_path: Path) -> None:
    odd: dict[str, Any] = {
        "permissions": {"allow": "Bash", "deny": [1, None, {"a": 1}], "additionalDirectories": 5},
        "hooks": {"PreToolUse": [None, {"hooks": [3, {"type": "command"}]}], "Stop": 7},
        "sandbox": [],
        "env": None,
        "enabledMcpjsonServers": "x",
    }
    files = {
        USER: odd,
        PROJECT: {"permissions": []},
        MCP: {"mcpServers": {"a": 1, "b": {"args": 2}}},
    }
    report = scan(tmp_path, files)
    assert {f["file"] for f in found(report, "file-ignored")} == {
        "~/.claude/settings.json",
        ".claude/settings.json",
    }
    scan(tmp_path, {MANAGED: odd})


def test_line_numbers_point_at_the_rule(tmp_path: Path) -> None:
    text = '{\n "permissions": {\n  "allow": [\n   "Bash(ls)",\n   "Bash(python *)"\n  ]\n }\n}'
    [finding] = found(scan(tmp_path, {PROJECT: text}), "arbitrary-execution")
    assert (finding["file"], finding["line"]) == (".claude/settings.json", 5)

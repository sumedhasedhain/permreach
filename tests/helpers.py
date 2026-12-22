"""Fixtures are data, written to a temporary directory: no live .claude folder is committed."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from permreach.analyze import analyze
from permreach.codex import load_codex
from permreach.config import Config, load_claude

REPO = Path(__file__).resolve().parent.parent
USER = "home/.claude/settings.json"
PROJECT = "project/.claude/settings.json"
LOCAL = "project/.claude/settings.local.json"
MANAGED = "managed/managed-settings.json"
STATE = "home/.claude.json"
MCP = "project/.mcp.json"


def write_tree(root: Path, files: dict[str, Any]) -> Path:
    for folder in ("home", "project", "managed"):
        (root / folder).mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else json.dumps(content, indent=2)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def rules(allow: Any = (), deny: Any = (), ask: Any = (), **other: Any) -> dict[str, Any]:
    kinds = {"allow": list(allow), "deny": list(deny), "ask": list(ask)}
    return {"permissions": {k: v for k, v in kinds.items() if v} | other}


def load(root: Path, files: dict[str, Any], windows: bool = False) -> Config:
    write_tree(root, files)
    return load_claude(root / "home", root / "project", root / "managed", windows)


def scan(root: Path, files: dict[str, Any], windows: bool = False) -> dict[str, Any]:
    cfg = load(root, files, windows)
    extra = load_codex(cfg, root / "home", root / "project")
    return analyze(cfg, extra, "windows" if windows else "posix")


def found(report: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [f for f in report["findings"] if f["kind"] == kind]


def categories(finding: dict[str, Any]) -> set[str]:
    return {example["category"] for example in finding["examples"]}


def cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "permreach", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=cwd or REPO,
        check=False,
    )

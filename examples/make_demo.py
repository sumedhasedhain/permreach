"""Writes a synthetic configuration tree to scan. Every name and value in it is invented.

    python examples/make_demo.py demo
    python -m permreach scan --root demo

The tree is generated, not committed: a repository that ships a live .claude folder full of risky
rules would hand those rules to anyone who opens it with an agent.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Joined here so that no scanner mistakes this file for a leaked credential.
FAKE_TOKEN = "ghp_" + "Ex4mpleOnly" * 4

FILES: dict[str, object] = {
    "home/.claude/settings.json": {
        "permissions": {
            "allow": ["Bash(git:*)", "Bash(npm test)", "WebFetch(domain:docs.python.org)"],
            "deny": ["Bash(git push *)", "Read(~/.ssh/**)"],
        }
    },
    "project/.claude/settings.json": {
        "permissions": {
            "allow": ["Bash(npm run test *)", "Edit(/src/**)"],
            "deny": ["Read(./.env)", "Write(secrets/**)"],
        },
        "hooks": {
            "PostToolUse": [
                {
                    "matcher": "Edit|Write",
                    "hooks": [{"type": "command", "command": "npm run format"}],
                }
            ]
        },
    },
    "project/.claude/settings.local.json": {
        "permissions": {
            "allow": [
                "Bash(python:*)",
                "Bash(curl *)",
                "Bash(docker compose ps)",
                "Bash(rm -rf node_modules)",
            ]
        }
    },
    "project/.mcp.json": {
        "mcpServers": {
            "issues": {
                "command": "npx",
                "args": ["-y", "@example/issues-server"],
                "env": {"ISSUES_TOKEN": FAKE_TOKEN},
            }
        }
    },
}


def write_tree(root: Path, files: dict[str, object]) -> None:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else json.dumps(content, indent=2)
        path.write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    if len(sys.argv) != 2 or Path(sys.argv[1]).exists():
        sys.exit("Usage: python examples/make_demo.py NEW_DIRECTORY (it must not exist yet)")
    write_tree(Path(sys.argv[1]), FILES)
    print(f"Wrote {len(FILES)} files under {sys.argv[1]}")

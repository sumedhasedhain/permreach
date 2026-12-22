"""Reads the documented sandbox, approval and MCP keys of OpenAI Codex's config.toml.

Codex has no per-command allow list in this file, so there is nothing to probe: the sandbox mode
and approval policy decide the reach. https://learn.chatgpt.com/docs/agent-approvals-security
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from permreach.analyze import CODEX, SECRET_DIRS, Finding
from permreach.config import Config, Document, load_document, servers_in
from permreach.rules import inside, resolve, to_posix

DOC = CODEX + "agent-approvals-security"
NOT_READ = (
    "Codex: permission profiles, requirements.toml, .rules files, hooks, --profile files, the "
    "system config.toml and config.toml files in subfolders are not evaluated."
)


def load_codex(cfg: Config, home: Path | None, project: Path | None) -> list[Finding]:
    """Adds sources, secrets and MCP servers to `cfg` and returns the Codex findings."""
    docs: list[Document] = []  # highest precedence first: project, then user
    for scope, base, label in (
        ("project", project, ".codex/config.toml"),
        ("user", home, "~/.codex/config.toml"),
    ):
        if base:
            doc = load_document(cfg, "codex", scope, base / ".codex" / "config.toml", label)
            if doc:
                docs.append(doc)
    if not docs:
        return []
    cfg.notes.append(NOT_READ)
    user = next((doc for doc in docs if doc.scope == "user"), None)
    if user and _trust(user, cfg) == "untrusted" and docs[0].scope == "project":
        cfg.notes.append(
            "Codex: the user file marks this project untrusted, so its config.toml is ignored."
        )
        docs = [user]

    names: set[str] = set()
    for doc in docs:
        for server in servers_in(doc, doc.data.get("mcp_servers"), lambda _: "loaded"):
            entry = doc.data["mcp_servers"][server.name]
            if isinstance(entry, dict) and entry.get("enabled") is False:
                server.state = "rejected"
            elif server.name in names:
                server.state = "not loaded: a higher scope defines this name"
            names.add(server.name)
            cfg.servers.append(server)
    return _findings(docs, cfg)


def _trust(user: Document, cfg: Config) -> str:
    projects = user.data.get("projects")
    for path, entry in projects.items() if isinstance(projects, dict) else ():
        ours, theirs = cfg.ctx.cwd, to_posix(path).rstrip("/")
        same = ours.lower() == theirs.lower() if cfg.ctx.windows else ours == theirs
        if same and isinstance(entry, dict):
            return str(entry.get("trust_level", ""))
    return ""


def _value(docs: list[Document], *keys: str) -> tuple[Any, Document | None]:
    for doc in docs:
        value: Any = doc.data
        for key in keys:
            value = value.get(key) if isinstance(value, dict) else None
        if value is not None:
            return value, doc
    return None, None


def _findings(docs: list[Document], cfg: Config) -> list[Finding]:
    found: list[Finding] = []

    def add(
        doc: Document, key: str, kind: str, severity: str, title: str, detail: str, advice: str
    ) -> None:
        condition = "Applies once the project is trusted." if doc.scope == "project" else ""
        found.append(
            Finding(
                kind,
                severity,
                title,
                doc.label,
                doc.scope,
                doc.line(key),
                key,
                detail,
                DOC,
                condition=condition,
                advice=advice,
            )
        )

    sandbox, sandbox_doc = _value(docs, "sandbox_mode")
    profile, profile_doc = _value(docs, "default_permissions")
    approval, approval_doc = _value(docs, "approval_policy")
    open_doc = sandbox_doc if sandbox == "danger-full-access" else None
    key = "sandbox_mode"
    if not open_doc and profile == ":danger-full-access":
        open_doc, key = profile_doc, "default_permissions"
    if open_doc and approval == "never":
        add(
            open_doc,
            key,
            "arbitrary-execution",
            "high",
            "Codex: no sandbox and no approvals",
            "Commands run with your full permissions and network access, and approval_policy is "
            "never, so nothing asks first.",
            'Set sandbox_mode = "workspace-write", or run Codex inside a container.',
        )
    elif open_doc:
        add(
            open_doc,
            key,
            "arbitrary-execution",
            "medium",
            "Codex: the sandbox is off",
            "Commands that run are not limited to the workspace or kept off the network.",
            'Set sandbox_mode = "workspace-write".',
        )
    if sandbox == "workspace-write" or (sandbox is None and profile is None):  # the default mode
        network, doc = _value(docs, "sandbox_workspace_write", "network_access")
        if network is True and doc:
            add(
                doc,
                "network_access",
                "network-egress",
                "medium",
                "Codex: sandboxed commands can use the network",
                "Any command in the workspace can send files to any host without approval.",
                "Remove network_access and approve network use when it is needed.",
            )
        roots, doc = _value(docs, "sandbox_workspace_write", "writable_roots")
        home = cfg.ctx.home
        for root in roots if isinstance(roots, list) and doc else ():
            path = resolve(str(root), cfg.ctx)
            if doc and (
                inside(home, path) or any(inside(path, f"{home}/{d}") for d in SECRET_DIRS)
            ):
                add(
                    doc,
                    "writable_roots",
                    "write-outside-project",
                    "medium",
                    f"Codex: writable root reaches too far: {root}",
                    "Commands can change files there without approval, and the folder contains your "
                    "home directory or stored credentials.",
                    "List only the folder the work needs.",
                )
    if approval == "untrusted" and approval_doc:
        add(
            approval_doc,
            "approval_policy",
            "rule-no-effect",
            "medium",
            "Codex: a retired approval policy is set",
            'Codex no longer supports approval_policy = "untrusted".',
            'Use sandbox_mode = "read-only" with approval_policy = "on-request".',
        )
    return found

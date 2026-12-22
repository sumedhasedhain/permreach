"""Reads configuration files (never writes) and merges them with the documented precedence.

Secrets are replaced here, before any other module sees a value, and control characters are made
visible, so no report can leak a secret or drive a terminal.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from permreach.rules import Context, Rule, parse_rule, resolve, to_posix

MAX_BYTES = 2 * 1024 * 1024
MAX_RULES = 5_000
# Settings that hold a command Claude Code runs itself, outside the permission prompts.
HELPERS = (
    "apiKeyHelper awsAuthRefresh awsCredentialExport otelHeadersHelper customHeadersHelper".split()
)

# --- secrets --------------------------------------------------------------------------------

_TOKENS = [
    ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*"),
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{16,}"),
    ("OpenAI-style API key", r"\bsk-[A-Za-z0-9_-]{20,}"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    ("GitLab token", r"\bglpat-[A-Za-z0-9_.-]{16,}"),
    ("AWS access key ID", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("Slack token", r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"),
    ("Google API key", r"\bAIza[A-Za-z0-9_-]{30,}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{30,}"),
    ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}"),
    ("Stripe key", r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("JSON Web Token", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
]
_TOKEN_RE = [(kind, re.compile(pattern)) for kind, pattern in _TOKENS]
_NAME = (
    r"(?:[A-Za-z0-9_.-]{0,60}(?:token|secret|passw(?:or)?d|passwd|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credentials?|authorization)|pwd|x-auth)"
)
_SECRET_NAME = re.compile(_NAME + r"$", re.I)
_SCHEME = r"(?:Bearer|Basic|Token)"
_VALUE = r"""(?!SCHEME\b)("[^"]{4,}"|'[^']{4,}'|[^\s'"&;,)*]{4,})""".replace("SCHEME", _SCHEME)
# Values introduced by context: a URL password, an auth scheme, or name=value and --name value.
_CONTEXT_RE = [
    ("password in a URL", re.compile(r"(?<=://)[^\s/:@'\"]{0,200}:([^\s/@'\"]+)(?=@)")),
    ("authorization header", re.compile(r"\b(?:Bearer|(?-i:Basic|Token))\s+([^\s'\"]{6,})", re.I)),
    ("credential argument", re.compile(rf"\b{_NAME}\s*[=:]\s*{_VALUE}", re.I)),
    ("credential argument", re.compile(rf"(?<!\w)--?{_NAME}\s+(?!-){_VALUE}", re.I)),
]
# A webhook address or a hosted MCP address is itself the credential.
_URL = re.compile(r"\b[a-z][a-z+]{1,9}://[^\s'\"<>|;]+", re.I)
_HOOK_URL = re.compile(
    r"(?<=hooks\.slack\.com/)[^?#]+|(?<=/api/webhooks/)[^?#]+|(?<=\.webhook\.office\.com/)[^?#]+",
    re.I,
)
_URL_PART = re.compile(r"(?<=[/=])[\w:=~%+-]{16,}(?=$|[/?#&,)])")
_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
_REFERENCE = re.compile(
    r"^(?:(?:Bearer|Basic|Token)\s+)?"
    r"(?:\$\{?\w+(?::-)?\}?|\$\(.*|\$env:\w+|%\w+%|\{env:\w+\}|<[^>]*>|\[masked: .*)$",
    re.I,
)


def _is_literal(value: str) -> bool:
    """False for ${VAR}, $(command) and other references that hold no secret themselves."""
    return bool(value) and not _REFERENCE.match(value.strip().strip("'\""))


def _opaque(part: str) -> bool:
    """A generated value rather than a readable name such as my-long-project-name-2026."""
    mixed = all(re.search(group, part) for group in ("[a-z]", "[A-Z]", "[0-9]"))
    runs = re.split(r"[^A-Za-z0-9]", part)
    long = any(len(r) >= 32 or (len(r) >= 16 and re.search(r"\d", r)) for r in runs)
    return bool(mixed or long or _UUID.search(part))


def _mask_url(url: str, kinds: list[str]) -> str:
    def replace(match: re.Match[str]) -> str:
        if not _opaque(match[0]):
            return match[0]
        if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", match[0]):
            return "[masked: hash in a URL]"  # most often a commit, so not reported as a secret
        kinds.append("secret in a URL")
        return "[masked: secret in a URL]"

    url, count = _HOOK_URL.subn("[masked: webhook address]", url)
    kinds += ["webhook address"] * count
    return url if count else _URL_PART.sub(replace, url)


def mask(text: str) -> tuple[str, list[str]]:
    """Replace each secret wholly: no prefix, suffix, length or hash of it survives."""
    kinds: list[str] = []
    for kind, regex in _TOKEN_RE:
        text, count = regex.subn(f"[masked: {kind}]", text)
        kinds += [kind] * count
    for kind, regex in _CONTEXT_RE:

        def replace(match: re.Match[str], kind: str = kind) -> str:
            if not _is_literal(match[1]) or "[masked" in match[0]:
                return match[0]
            kinds.append(kind)
            start, end = match.start(1) - match.start(), match.end(1) - match.start()
            return f"{match[0][:start]}[masked: {kind}]{match[0][end:]}"

        text = regex.sub(replace, text)
    return _URL.sub(lambda m: _mask_url(m[0], kinds), text), kinds


def visible(text: str) -> str:
    """Escape control, bidirectional and zero-width characters."""
    return re.sub(
        r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]",
        lambda m: f"\\u{ord(m[0]):04x}",
        text,
    )


# --- files ----------------------------------------------------------------------------------


@dataclass
class Source:
    agent: str
    scope: str
    label: str  # shown to the reader; never an absolute path
    status: str  # read, absent, or unusable
    detail: str = ""


@dataclass
class Secret:
    file: str
    line: int
    where: str
    kind: str


@dataclass
class Document:
    scope: str
    label: str
    data: dict[str, Any]
    raw: str

    def line(self, *tokens: str) -> int:
        """Line of the last token, searching forwards token by token. Falls back to 1."""
        pos = 0
        for token in tokens:
            found = -1
            for form in (json.dumps(token), json.dumps(token, ensure_ascii=False), token):
                found = self.raw.find(form, pos)
                if found >= 0:
                    break
            if found >= 0:
                pos = found
        return self.raw.count("\n", 0, pos) + 1


def read_text(path: Path) -> str:
    """Contents of a regular file within the size limit. Raises ValueError with a reason."""
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("it is not a regular file")
        if info.st_size > MAX_BYTES:
            raise ValueError(f"it is larger than {MAX_BYTES // 1024 // 1024} MiB")
        with path.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("it is not valid UTF-8") from None
    except OSError as error:
        raise ValueError(f"it cannot be read ({error.strerror})") from None


def parse(raw: str, toml: bool = False) -> dict[str, Any]:
    """Parse JSON or TOML. Errors name a position, never the content."""
    try:
        data = tomllib.loads(raw) if toml else json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError(f"invalid JSON at line {error.lineno}, column {error.colno}") from None
    except tomllib.TOMLDecodeError as error:
        place = re.search(r"at (line \d+, column \d+|end of document)", str(error))
        raise ValueError(f"invalid TOML at {place[1] if place else 'an unknown place'}") from None
    except (RecursionError, ValueError):
        raise ValueError("it is nested too deeply or holds an unusable value") from None
    if not isinstance(data, dict):
        raise ValueError("the top level is not an object")
    return data


@dataclass
class Command:
    """Something the agent runs or contacts by itself: a hook or a helper."""

    scope: str
    file: str
    line: int
    event: str  # hook event or settings key
    type: str
    matcher: str
    target: str  # command, URL, or tool name


@dataclass
class Server:
    scope: str
    file: str
    line: int
    name: str
    transport: str
    target: str
    state: str
    args: list[str] = field(default_factory=list)
    helper: str = ""


@dataclass
class Config:
    ctx: Context
    rules: list[Rule] = field(default_factory=list)
    sources: list[Source] = field(default_factory=list)
    secrets: list[Secret] = field(default_factory=list)
    commands: list[Command] = field(default_factory=list)
    servers: list[Server] = field(default_factory=list)
    documents: list[Document] = field(default_factory=list)
    broken: list[Source] = field(default_factory=list)
    directories: list[tuple[str, str, int, str]] = field(default_factory=list)
    mode: str = "auto"
    mode_reason: str = ""
    ignored_modes: list[tuple[str, str, int, str]] = field(default_factory=list)
    flags: dict[str, bool] = field(default_factory=dict)
    excluded: list[Rule] = field(default_factory=list)  # commands that run outside the sandbox
    notes: list[str] = field(default_factory=list)

    def of_kind(self, kind: str) -> list[Rule]:
        return [rule for rule in self.rules if rule.kind == kind]


def clean(doc: Document, value: Any, secrets: list[Secret], trail: tuple[str, ...] = ()) -> Any:
    """Copy of `value` with secrets masked and control characters escaped, recording secrets."""

    def record(kind: str, token: str) -> None:
        where = ".".join(visible(mask(part)[0]) for part in trail) or "(top level)"
        secrets.append(Secret(doc.label, doc.line(*trail, token), where, kind))

    if isinstance(value, str):
        text, kinds = mask(value)
        name = visible(mask(trail[-1])[0]) if trail else ""
        is_path = value.startswith(("/", "~", "./", "../")) or value[1:3] in (":\\", ":/")
        if (
            not kinds
            and _SECRET_NAME.search(name)
            and _is_literal(value)
            and value.lower() not in ("true", "false")
            and not (is_path and name.lower().endswith(("credentials", "credential")))
        ):
            text, kinds = f"[masked: value of {name}]", [f"value of {name}"]
        for kind in kinds:
            record(kind, value)
        return visible(text)
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            text, kinds = mask(str(key))
            for kind in kinds:
                record(kind, str(key))
            out[visible(text)] = clean(doc, item, secrets, (*trail, str(key)))
        return out
    if isinstance(value, list):
        out_list = []
        for index, item in enumerate(value):
            previous = value[index - 1] if index else None
            split_argument = (
                isinstance(item, str)
                and isinstance(previous, str)
                and previous.startswith("-")
                and _SECRET_NAME.search(previous)
                and not item.startswith("-")
                and len(item) >= 6
                and _is_literal(item)
                and not mask(item)[1]
            )
            if split_argument:  # ["--api-key", "value"]
                record("credential argument", item)
                out_list.append("[masked: credential argument]")
            else:
                out_list.append(clean(doc, item, secrets, trail))
        return out_list
    return value


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _strings(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def load_document(
    cfg: Config, agent: str, scope: str, path: Path, label: str, only: Any = None
) -> Document | None:
    """Read one file. `only` picks the parts to keep before anything else is looked at."""
    if not path.exists() and not path.is_symlink():
        cfg.sources.append(Source(agent, scope, label, "absent"))
        return None
    try:
        raw = read_text(path)
        data = parse(raw, toml=path.suffix == ".toml")
        doc = Document(scope, label, data, raw)
        doc.data = clean(doc, only(data) if only else data, cfg.secrets)
    except (ValueError, RecursionError) as error:
        reason = str(error) if isinstance(error, ValueError) else "it is nested too deeply"
        source = Source(agent, scope, label, "unusable", reason)
        cfg.sources.append(source)
        cfg.broken.append(source)
        return None
    cfg.sources.append(Source(agent, scope, label, "read"))
    cfg.documents.append(doc)
    return doc


# --- Claude Code ----------------------------------------------------------------------------


def _scalar(docs: list[Document], *keys: str) -> tuple[Any, Document | None]:
    """Highest-precedence value of a key. `docs` runs from lowest to highest precedence."""
    for doc in reversed(docs):
        value: Any = doc.data
        for key in keys:
            value = _dict(value).get(key)
        if value is not None:
            return value, doc
    return None, None


def _any_true(docs: list[Document], *keys: str) -> bool:
    return any(_scalar([doc], *keys)[0] is True for doc in docs)


def load_claude(
    home: Path | None, project: Path | None, managed: Path | None, windows: bool
) -> Config:
    def posix(path: Path | None, fallback: str) -> str:
        return to_posix(os.path.abspath(path)) if path else fallback

    ctx = Context(posix(home, "/home/user"), posix(project, "/home/user/project"), (), windows)
    cfg = Config(ctx)
    docs: list[Document] = []  # lowest precedence first

    def settings(scope: str, path: Path, label: str) -> None:
        doc = load_document(cfg, "claude-code", scope, path, label)
        if doc:
            docs.append(doc)

    if home:
        settings("user", home / ".claude" / "settings.json", "~/.claude/settings.json")
    if project:
        folder = project / ".claude"
        settings("project", folder / "settings.json", ".claude/settings.json")
        settings("local", folder / "settings.local.json", ".claude/settings.local.json")
    if managed:
        settings("managed", managed / "managed-settings.json", "<managed>/managed-settings.json")
        for path in sorted((managed / "managed-settings.d").glob("*.json"), key=lambda p: p.name):
            if not path.name.startswith("."):
                name = visible(path.name)
                settings("managed", path, f"<managed>/managed-settings.d/{name}")

    _load_rules(cfg, docs)
    _load_mode(cfg, docs)
    _load_commands(cfg, docs)
    _load_servers(cfg, docs, home, project, managed)
    return cfg


def _load_rules(cfg: Config, docs: list[Document]) -> None:
    managed = [doc for doc in docs if doc.scope == "managed"]
    managed_only = _scalar(managed, "allowManagedPermissionRulesOnly")[0] is True
    extra: list[str] = []
    for doc in docs:
        permissions = _dict(doc.data.get("permissions"))
        for kind in ("deny", "ask", "allow"):
            for raw in _strings(permissions.get(kind)):
                rule = parse_rule(
                    raw, kind, doc.scope, doc.label, doc.line("permissions", kind, raw)
                )
                if managed_only and doc.scope != "managed":
                    rule.dead = (
                        "managed settings set allowManagedPermissionRulesOnly, so rules from this "
                        "file do not apply"
                    )
                cfg.rules.append(rule)
        for entry in _strings(permissions.get("additionalDirectories")):
            extra.append(resolve(entry, cfg.ctx))
            line = doc.line("additionalDirectories", entry)
            cfg.directories.append((doc.scope, doc.label, line, entry))
    if len(cfg.rules) > MAX_RULES:
        raise ValueError(f"more than {MAX_RULES} permission rules; split the scan by scope")
    ctx = cfg.ctx
    cfg.ctx = Context(ctx.home, ctx.cwd, tuple(dict.fromkeys(extra)), ctx.windows)


def _load_mode(cfg: Config, docs: list[Document]) -> None:
    def disabled(key: str) -> bool:
        return any(
            _scalar([doc], "permissions", key)[0] == "disable" or doc.data.get(key) == "disable"
            for doc in docs
        )

    no_bypass, no_auto = disabled("disableBypassPermissionsMode"), disabled("disableAutoMode")
    builtin = "default" if no_auto else "auto"
    cfg.mode = builtin
    cfg.mode_reason = (
        "auto mode is disabled in settings"
        if no_auto
        else "no file sets defaultMode; this is the built-in default for terminal sessions, while "
        "claude -p and SDK runs start in Manual"
    )
    for doc in reversed(docs):
        value = _dict(doc.data.get("permissions")).get("defaultMode")
        mode = "default" if value == "manual" else value
        if mode not in ("default", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions"):
            continue
        if mode in ("auto", "bypassPermissions") and doc.scope in ("project", "local"):
            cfg.ignored_modes.append((doc.scope, doc.label, doc.line("defaultMode"), mode))
            if mode == "bypassPermissions" and cfg.mode_reason.startswith("no file"):
                cfg.mode = "default"
                cfg.mode_reason = (
                    f"{doc.label} sets bypassPermissions, which that file cannot turn on"
                )
            continue
        if (mode == "bypassPermissions" and no_bypass) or (mode == "auto" and no_auto):
            cfg.mode = builtin
            cfg.mode_reason = f"{doc.label} sets {mode}, but another setting disables that mode"
        else:
            cfg.mode, cfg.mode_reason = mode, f"defaultMode in {doc.label}"
        break

    sandbox = _scalar(docs, "sandbox", "enabled")[0] is True
    admin = [doc for doc in docs if doc.scope in ("user", "managed")]
    # Unless retries outside the sandbox are off, an allow rule approves them without a prompt.
    strict = _scalar(docs, "sandbox", "allowUnsandboxedCommands")[0] is False or any(
        _scalar([doc], "sandbox", "allowUnsandboxedCommands")[0] is False for doc in admin
    )
    cfg.excluded = [
        parse_rule(f"Bash({command})", "allow", doc.scope, doc.label)
        for doc in docs
        for command in _strings(_dict(doc.data.get("sandbox")).get("excludedCommands"))
    ]
    cfg.flags = {
        "bypass_disabled": no_bypass,
        "auto_disabled": no_auto,
        "block_reads": _any_true(docs, "permissions", "blockReadsOutsideWorkingDirectories"),
        "block_writes": _any_true(docs, "permissions", "blockWritesOutsideWorkingDirectories"),
        "sandbox": sandbox,
        "sandbox_strict": sandbox
        and strict
        and not _any_true(admin, "sandbox", "filesystem", "disabled"),
        "deny_prompts": _any_true(admin, "permissions", "denyInsteadOfPrompting"),
        "sandbox_auto_allow": sandbox
        and _scalar(docs, "sandbox", "autoAllowBashIfSandboxed")[0] is True,
        "classify_all_shell": _any_true(
            admin,
            "autoMode",
            "classifyAllShell",
        ),
        "approve_all_servers": _scalar(docs, "enableAllProjectMcpServers")[0] is True,
    }


def _hook_target(hook: dict[str, Any]) -> str:
    if hook.get("type") == "http":
        return str(hook.get("url", ""))
    if hook.get("type") == "mcp_tool":
        return f"{hook.get('server', '')}: {hook.get('tool', '')}"
    if hook.get("type") in ("prompt", "agent"):
        return str(hook.get("prompt", ""))
    return " ".join([str(hook.get("command", "")), *_strings(hook.get("args"))])


def _load_commands(cfg: Config, docs: list[Document]) -> None:
    managed = [doc for doc in docs if doc.scope == "managed"]
    managed_only = _scalar(managed, "allowManagedHooksOnly")[0] is True
    all_off = _scalar(managed, "disableAllHooks")[0] is True
    others_off = managed_only or _scalar(docs, "disableAllHooks")[0] is True
    if all_off or others_off:
        which = "All hooks are" if all_off else "Hooks outside managed settings are"
        cfg.notes.append(f"{which} switched off by a setting, so they are not listed.")

    def add(doc: Document, event: str, kind: str, matcher: str, target: str) -> None:
        raw_token = target.split("[masked", 1)[0][:60] or event
        line = doc.line(event, raw_token)
        cfg.commands.append(Command(doc.scope, doc.label, line, event, kind, matcher, target))

    for doc in docs:
        hooks_on = not all_off and (doc.scope == "managed" or not others_off)
        for event, groups in _dict(doc.data.get("hooks")).items() if hooks_on else ():
            for group in groups if isinstance(groups, list) else ():
                for hook in _dict(group).get("hooks") or ():
                    if isinstance(hook, dict):
                        matcher = str(_dict(group).get("matcher") or "*")
                        kind = str(hook.get("type", "command"))
                        add(doc, event, kind, matcher, _hook_target(hook))
        for key in HELPERS:
            if isinstance(doc.data.get(key), str):
                add(doc, key, "helper", "", doc.data[key])
        for key in ("statusLine", "fileSuggestion"):
            command = _dict(doc.data.get(key)).get("command")
            if isinstance(command, str) and hooks_on:
                add(doc, key, "helper", "", command)


def servers_in(doc: Document, table: Any, state: Any) -> Iterator[Server]:
    for name, entry in _dict(table).items():
        entry = _dict(entry)
        args = _strings(entry.get("args"))
        if entry.get("url"):
            transport, target = str(entry.get("type") or "http"), str(entry["url"])
        else:
            transport, target = "stdio", " ".join([str(entry.get("command", "")), *args])
        yield Server(
            doc.scope,
            doc.label,
            doc.line(name),
            name,
            transport,
            target,
            state(name),
            args,
            str(entry.get("headersHelper") or entry.get("http_headers_helper") or ""),
        )


def _load_servers(
    cfg: Config,
    docs: list[Document],
    home: Path | None,
    project: Path | None,
    managed: Path | None,
) -> None:
    rejected = {n for doc in docs for n in _strings(doc.data.get("disabledMcpjsonServers"))}
    approved = {n for doc in docs for n in _strings(doc.data.get("enabledMcpjsonServers"))}
    everything = cfg.flags["approve_all_servers"]
    for doc in docs:
        if doc.data.get("allowedMcpServers") is not None or doc.data.get("deniedMcpServers"):
            cfg.notes.append(
                f"{doc.label} sets allowedMcpServers or deniedMcpServers. permreach does not "
                "evaluate those lists, so some listed MCP servers may be blocked."
            )

    def project_state(name: str) -> str:
        if name in rejected:
            return "rejected"
        return "approved" if everything or name in approved else "asks before first use"

    def here(data: dict[str, Any]) -> dict[str, Any]:
        # ~/.claude.json also holds account details; keep only the MCP tables for this project.
        def same(path: str) -> bool:
            ours, theirs = cfg.ctx.cwd, to_posix(path).rstrip("/")
            return ours.lower() == theirs.lower() if cfg.ctx.windows else ours == theirs

        projects = _dict(data.get("projects"))
        mine = next((_dict(v) for k, v in projects.items() if same(str(k))), {})
        return {"user": _dict(data.get("mcpServers")), "local": _dict(mine.get("mcpServers"))}

    exclusive = False
    found: list[Server] = []
    if managed:
        label = "<managed>/managed-mcp.json"
        path = managed / "managed-mcp.json"
        exclusive = path.exists()
        policy = load_document(cfg, "claude-code", "managed", path, label)
        if policy:
            found += servers_in(policy, policy.data.get("mcpServers"), lambda _: "loaded")
    for settings in docs:
        if settings.scope == "managed":
            table = settings.data.get("managedMcpServers")
            found += servers_in(settings, table, lambda _: "loaded")
    # Highest precedence first; the whole entry of the first definition of a name is used.
    personal: list[Server] = []
    state = None
    if home:
        label = "~/.claude.json"
        state = load_document(cfg, "claude-code", "user", home / ".claude.json", label, here)
    if state:
        local = Document("local", state.label, {}, state.raw)
        personal += servers_in(local, state.data["local"], lambda _: "loaded")
    if project:
        shared = load_document(cfg, "claude-code", "project", project / ".mcp.json", ".mcp.json")
        if shared:
            personal += servers_in(shared, shared.data.get("mcpServers"), project_state)
    if state:
        personal += servers_in(state, state.data["user"], lambda _: "loaded")
    names = {server.name for server in found}
    for server in personal:
        if exclusive:
            server.state = "not loaded: managed-mcp.json is exclusive"
        elif server.name in names:
            server.state = "not loaded: a higher scope defines this name"
        elif server.state != "rejected":
            names.add(server.name)
        found.append(server)
    cfg.servers = found

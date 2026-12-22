"""Permission rule parsing and matching.

Pure functions: no file access and no use of the host's own paths, so POSIX and
Windows semantics can both be tested on any machine. Every behaviour here is
traced to a passage of the Claude Code documentation in docs/semantics.md.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from functools import lru_cache

# https://code.claude.com/docs/en/tools-reference (retrieved 2026-12-22), plus the two
# names the docs call removed or legacy.
KNOWN_TOOLS = frozenset(
    """Agent Artifact AskUserQuestion Bash Cd CodeHost CronCreate CronDelete CronList Edit
    EndConversation EnterPlanMode EnterWorktree ExitPlanMode ExitWorktree Glob Grep ListAgents
    ListConnectors ListMcpResourcesTool ListPlugins ListSkills LSP McpEvents Monitor MultiEdit
    NotebookEdit PowerShell PushNotification Read ReadMcpResourceTool ReadNotifications
    RemoteTrigger REPL ReportFindings ScheduleWakeup SearchMcpRegistry SearchPlugins SearchSkills
    SendFeedback SendMessage SendUserFile ShareOnboardingGuide Skill SubagentHandback
    SuggestConnectors SuggestPluginInstall SuggestSkills TaskCreate TaskGet TaskList TaskOutput
    TaskStop TaskUpdate TodoWrite ToolSearch WaitForMcpServers WebFetch WebSearch Workflow
    Write""".split()
)
SHELL_TOOLS = ("Bash", "PowerShell", "Monitor")
EDIT_TOOLS = ("Edit", "Write", "NotebookEdit")
READ_TOOLS = ("Read", "Grep", "Glob", "LSP")
# "Claude Code checks file permissions against Edit(path) and Read(path) rules" only.
UNMATCHED_PATH_TOOLS = {
    "Write": "Edit",
    "NotebookEdit": "Edit",
    "MultiEdit": "Edit",
    "Glob": "Read",
    "Grep": "Read",
}
PARAM_ONLY = {"command": "Bash", "file_path": "Read", "url": "WebFetch"}
# Prefixes stripped before a Bash rule is matched.
WRAPPERS = ("timeout", "time", "nice", "nohup", "stdbuf", "command", "builtin", "noglob")
# "A prefix rule can't auto-approve" these: exec wrappers, and find with an action.
EXEC_WRAPPERS = ("watch", "setsid", "ionice", "flock")
# "file commands it recognizes, such as cat, head, tail, sed, and tee"
FILE_COMMANDS = ("cat", "head", "tail", "sed", "tee")
FIND_ACTIONS = re.compile(r"\s-(exec|execdir|ok|okdir|delete|rm|fprint\w*|fls|files0-from)\b")

# Aliases listed on the Microsoft Learn page of each cmdlet.
PS_ALIASES = {
    "del": "remove-item",
    "erase": "remove-item",
    "rd": "remove-item",
    "ri": "remove-item",
    "rm": "remove-item",
    "rmdir": "remove-item",
    "gc": "get-content",
    "type": "get-content",
    "cat": "get-content",
    "iwr": "invoke-webrequest",
    "irm": "invoke-restmethod",
    "iex": "invoke-expression",
    "gci": "get-childitem",
    "ls": "get-childitem",
    "dir": "get-childitem",
}

PROTECTED_DIRS = (
    ".git .vscode .idea .husky .cargo .devcontainer .yarn .mvn .claude".split()  # plus .config/git
)
PROTECTED_FILES = frozenset(
    """.gitconfig .gitmodules .bashrc .bash_profile .bash_login .bash_aliases .bash_logout .zshrc
    .zprofile .zshenv .zlogin .zlogout .profile .envrc .npmrc .yarnrc .yarnrc.yml .pnp.cjs
    .pnp.loader.mjs .pnpmfile.cjs bunfig.toml .bunfig.toml .bazelrc .bazelversion .bazeliskrc
    .pre-commit-config.yaml lefthook.yml lefthook.yaml .lefthook.yml .lefthook.yaml
    gradle-wrapper.properties maven-wrapper.properties .devcontainer.json .ripgreprc
    pyrightconfig.json .mcp.json .claude.json""".split()
)


@dataclass(frozen=True)
class Context:
    """Where path patterns anchor. All paths are in POSIX form (C:\\x becomes /c/x)."""

    home: str = "/home/user"
    cwd: str = "/home/user/project"
    extra_dirs: tuple[str, ...] = ()
    windows: bool = False

    @property
    def workdirs(self) -> tuple[str, ...]:
        return (self.cwd, *self.extra_dirs)


@dataclass
class Rule:
    raw: str
    kind: str  # allow, ask or deny
    scope: str = "project"  # user, project, local or managed
    tool: str = ""
    spec: str | None = None
    file: str = ""
    line: int = 1
    dead: str = ""  # why the rule has no effect; empty when it is live

    @property
    def bare(self) -> bool:
        """True for `Tool` and for `Tool(*)`, which only differ for the file tools."""
        return self.spec is None or self.spec == "*"


@dataclass(frozen=True)
class Call:
    """One concrete tool call. `files` lists (read|write, path) for shell file commands."""

    tool: str
    value: str = ""
    files: tuple[tuple[str, str], ...] = field(default=())


def parse_rule(raw: str, kind: str, scope: str = "project", file: str = "", line: int = 1) -> Rule:
    rule = Rule(raw, kind, scope, file=file, line=line)
    text = raw.strip()
    head, paren, rest = text.partition("(")
    if not head or ")" in head or (paren and not rest.endswith(")")) or rest == ")":
        rule.dead = (
            "it is malformed: a rule must be Tool or Tool(content) and end at the closing "
            "parenthesis, so Claude Code skips it"
        )
        return rule
    rule.tool = head
    rule.spec = rest[:-1] if paren else None
    rule.dead = _why_dead(rule)
    return rule


def _why_dead(rule: Rule) -> str:
    tool, spec = rule.tool, rule.spec
    if tool.startswith("mcp__") and spec is not None:
        return "an mcp__ rule with parentheses is skipped when a settings file loads"
    if "*" in tool:
        if rule.kind == "allow" and not re.match(r"mcp__[^*]+__", tool):
            return (
                "an allow rule may use * in the tool name only after a literal mcp__<server>__ "
                "prefix, so this one approves nothing"
            )
        return ""
    if tool not in KNOWN_TOOLS and "_" not in tool:
        return f"no Claude Code tool is called {tool!r}, so the rule matches nothing"
    if spec is None or spec == "*":
        return ""
    if tool in UNMATCHED_PATH_TOOLS:
        use = UNMATCHED_PATH_TOOLS[tool]
        return (
            f"path rules for {tool} are never matched; Claude Code checks only Edit(path) and "
            f"Read(path). Write {use}({spec}) instead"
        )
    if tool in ("Read", "Edit") and re.match(r"[A-Za-z]:", spec):
        posix = to_posix(spec)
        return (
            "Claude Code reads the drive letter as a parameter name. Write "
            f"{tool}(/{posix}) instead"
        )
    if tool in ("Bash", "PowerShell") and re.match(r"command\s*:(?!\*$)", spec):
        return f"command: is not a matchable parameter. Write {tool}(<command pattern>) instead"
    if tool == "WebFetch" and not spec.startswith("domain:"):
        return "WebFetch rules need the form WebFetch(domain:<host>)"
    if rule.kind == "allow" and tool in ("Read", "Edit") and spec.startswith("!"):
        return "a ! pattern only carves paths out of deny and ask rules"
    return ""


def normalise(raw: str) -> str:
    """One spelling per meaning, so a diff reports changed reach and not changed spelling."""
    text = raw.strip()
    if text.startswith(SHELL_TOOLS) and text.endswith(":*)"):
        text = text[:-3] + " *)"
    if text.endswith("(*)") and text.startswith(SHELL_TOOLS):
        text = text[:-3]
    return text


# --- commands -------------------------------------------------------------------------------


def glob_match(pattern: str, text: str) -> bool:
    """`*` matches any run of characters. Linear scan: no regular expression to blow up."""
    parts = pattern.split("*")
    if len(parts) == 1:
        return pattern == text
    first, *middle, last = parts
    if len(text) < len(first) + len(last) or not text.startswith(first):
        return False
    end = len(text) - len(last)
    if text[end:] != last:
        return False
    pos = len(first)
    for part in middle:
        found = text.find(part, pos, end)
        if found < 0:
            return False
        pos = found + len(part)
    return True


def command_pattern(spec: str) -> str:
    return spec[:-2] + " *" if spec.endswith(":*") else spec


def match_command(spec: str, command: str) -> bool:
    pattern = command_pattern(spec)
    if pattern.endswith(" *") and pattern.count("*") == 1 and command == pattern[:-2]:
        return True
    return glob_match(pattern, command)


@lru_cache(maxsize=4096)
def strip_wrappers(command: str, any_variable: bool = False) -> str:
    """Remove the documented prefixes: wrappers, xargs without flags and variable assignments.

    A deny or ask rule matches past any assignment. An allow rule matches past "certain known-safe
    variables" only; NODE_ENV is the one the documentation names.
    """
    words = command.split()
    while len(words) > 1:
        if re.match(r"[A-Za-z_]\w*=" if any_variable else "NODE_ENV=", words[0]) or (
            words[0] == "xargs" and not words[1].startswith("-")
        ):
            words.pop(0)
        elif words[0] in WRAPPERS:
            wrapper = words.pop(0)
            if wrapper == "command" and words[0] in ("-v", "-V"):
                return command
            while words and words[0].startswith("-"):
                words.pop(0)
            if wrapper == "timeout" and len(words) > 1:
                words.pop(0)
        else:
            break
    return " ".join(words)


def _canonical_powershell(command: str) -> str:
    head, _, tail = command.lower().partition(" ")
    head = PS_ALIASES.get(head, head)
    return f"{head} {tail}" if tail else head


def _match_shell(rule: Rule, call: Call) -> bool:
    if rule.bare:
        return True
    spec = rule.spec or ""
    if call.tool == "PowerShell":
        return match_command(
            _canonical_powershell(command_pattern(spec)), _canonical_powershell(call.value)
        )
    stripped = strip_wrappers(call.value, any_variable=rule.kind != "allow")
    literal = spec.partition("*")[0].rstrip(" :")
    if not call.value.startswith(literal) and not stripped.startswith(literal):
        return False  # most rules, so worth a cheap test first
    if rule.kind == "allow" and "*" in spec:
        words = stripped.split()
        if words and words[0] in EXEC_WRAPPERS:
            return False
        if words and words[0] == "find" and FIND_ACTIONS.search(call.value):
            return False
    return match_command(spec, call.value) or match_command(spec, stripped)


# --- paths ----------------------------------------------------------------------------------


def to_posix(path: str) -> str:
    """C:\\Users\\a -> /c/Users/a, as the documentation describes for Windows."""
    if re.match(r"[A-Za-z]:([\\/]|$)", path):
        return "/" + path[0].lower() + path[2:].replace("\\", "/")
    return path


def _join(base: str, relative: str) -> str:
    parts: list[str] = []
    for part in f"{base}/{relative}".split("/"):
        if part == "..":
            parts = parts[:-1]
        elif part not in ("", "."):
            parts.append(part)
    return "/" + "/".join(parts)


def resolve(path: str, ctx: Context) -> str:
    """Absolute POSIX form of a path written in a tool call or in additionalDirectories."""
    if ctx.windows:
        path = to_posix(path).replace("\\", "/")
    if path == "~" or path.startswith("~/"):
        return _join(ctx.home, path[1:])
    return _join("/", path) if path.startswith("/") else _join(ctx.cwd, path)


def inside(path: str, directory: str) -> bool:
    return path == directory or path.startswith(directory.rstrip("/") + "/")


def is_protected(path: str) -> bool:
    parts = path.strip("/").split("/")
    return (
        parts[-1] in PROTECTED_FILES
        or any(part in PROTECTED_DIRS for part in parts)
        or "/.config/git/" in path + "/"
    )


def _unescape(segment: str) -> str:
    """gitignore's backslash makes the next character literal, as in \\#a and a\\ b."""
    return re.sub(
        r"\\(.)", lambda m: f"[{m[1]}]" if m[1] in "*?[" else m[1], segment.removesuffix("\\")
    )


def _segments_match(pattern: list[str], parts: list[str]) -> bool:
    """gitignore segments; a pattern that matches a directory also matches what is below it."""
    # reachable[i] is true when the pattern so far consumes parts[:i].
    reachable = [True] + [False] * len(parts)
    for index, segment in enumerate(pattern):
        following = [False] * (len(parts) + 1)
        if segment == "**":
            seen = False
            for i, ok in enumerate(reachable):
                seen = seen or ok
                following[i] = seen
            if index == len(pattern) - 1:
                return any(reachable)
        else:
            wanted = _unescape(segment)
            for i, part in enumerate(parts):
                if reachable[i] and fnmatch.fnmatchcase(part, wanted):
                    following[i + 1] = True
        reachable = following
    return any(reachable)


def _anchored(pattern: str, base: str, path: str) -> bool:
    if not inside(path, base):
        return False
    relative = path[len(base.rstrip("/")) :].strip("/")
    segments = [s for s in pattern.split("/") if s not in ("", ".")]
    return _segments_match(segments, relative.split("/") if relative else [])


def match_path(rule: Rule, path: str, ctx: Context) -> bool:
    """`path` is absolute (see resolve). Handles the four documented anchors."""
    pattern = rule.spec or ""
    if ctx.windows:
        pattern = re.sub(r"\\(?![# !])", "/", pattern)  # a separator, not an escape
    if pattern.startswith("//"):
        return _anchored(pattern[2:], "/", path)
    if pattern == "~" or pattern.startswith("~/"):
        return _anchored(pattern[1:], ctx.home, path)
    if pattern.startswith("/"):
        # Relative to the settings source, not to the filesystem root.
        base = f"{ctx.home}/.claude" if rule.scope == "user" else ctx.cwd
        return _anchored(pattern[1:], base, path)
    segments = pattern.rstrip("/").split("/")
    any_depth = len(segments) == 1 or (
        rule.kind != "allow" and len(segments) == 2 and segments[1] == "**" and segments[0] != "."
    )
    if any_depth and segments[0] != "**":
        pattern = "**/" + pattern
    return any(_anchored(pattern, base, path) for base in ctx.workdirs)


def paths_blocked(rules: list[Rule], path: str, ctx: Context) -> Rule | None:
    """The deny or ask path rule that covers `path`, honouring `!` patterns.

    A `!` pattern reopens only paths matched by an earlier relative rule from the same file, and
    never a path inside a directory that the earlier rule covers as a whole.
    """
    hits: list[Rule] = []
    for rule in rules:
        spec = rule.spec or ""
        if spec.startswith("!"):
            inner = spec[1:]
            if inner.startswith(("/", "~")):  # still read relative to the current directory
                inner = "./" + inner.lstrip("/")
            if not match_path(Rule(rule.raw, "allow", rule.scope, rule.tool, inner), path, ctx):
                continue
            parent = path.rpartition("/")[0] or "/"
            hits = [
                hit
                for hit in hits
                if hit.file != rule.file
                or (hit.spec or "").startswith(("/", "~"))
                or match_path(hit, parent, ctx)
            ]
        elif match_path(rule, path, ctx):
            hits.append(rule)
    return hits[0] if hits else None


# --- hosts ----------------------------------------------------------------------------------


def match_domain(spec: str, host: str) -> bool:
    pattern = spec.removeprefix("domain:").strip().lower().rstrip(".")
    host = host.lower().rstrip(".")
    if pattern == "*":
        return True
    if pattern.startswith("*."):
        return glob_match(pattern, host) and _labels(pattern[2:], host, tail=True)
    return _labels(pattern, host, tail=False)


def _labels(pattern: str, host: str, tail: bool) -> bool:
    """Label by label, because a * that is not leading never crosses a dot."""
    want, have = pattern.split("."), host.split(".")
    if tail:
        have = have[-len(want) :] if len(have) > len(want) else []
    return len(want) == len(have) and all(map(glob_match, want, have))


# --- one rule against one call --------------------------------------------------------------


def _match_file(rule: Rule, op: str, path: str, tool: str, ctx: Context) -> bool:
    """`op` is read or write; `tool` is the calling tool, or empty for a shell command."""
    if rule.spec is None:
        return rule.tool == tool
    if rule.spec == "*":
        # The (*) form pre-approves only the working directories; as deny it is the bare name.
        return rule.tool == tool and (
            rule.kind != "allow" or any(inside(path, base) for base in ctx.workdirs)
        )
    if rule.kind == "allow":  # an Edit allow rule also grants reads of the same path
        covers = rule.tool == "Edit" or (rule.tool == "Read" and op == "read")
    else:  # a Read deny rule also blocks Edit and Write, but not NotebookEdit
        covers = (rule.tool == "Edit" and op == "write") or (
            rule.tool == "Read" and tool != "NotebookEdit"
        )
    return covers and match_path(rule, path, ctx)


def matches(rule: Rule, call: Call, ctx: Context) -> bool:
    """Whether one live rule matches one call. `!` handling needs paths_blocked instead."""
    if rule.dead or (rule.spec or "").startswith("!"):
        return False
    if "*" in rule.tool:
        return fnmatch.fnmatchcase(call.tool, rule.tool)
    if call.tool.startswith("mcp__"):
        if call.tool == rule.tool:
            return True
        # As an allow rule, mcp__reports covers the server reports but not reports__v2.
        rest = call.tool.removeprefix(rule.tool + "__")
        return rest != call.tool and (rule.kind != "allow" or "__" not in rest)
    if call.tool in SHELL_TOOLS:
        # Bash(...) patterns also apply to the Monitor tool, which runs shell commands.
        if rule.tool == call.tool or (rule.tool, call.tool) == ("Bash", "Monitor"):
            return _match_shell(rule, call)
        return False
    if call.tool in EDIT_TOOLS or call.tool in READ_TOOLS:
        op = "write" if call.tool in EDIT_TOOLS else "read"
        return _match_file(rule, op, resolve(call.value, ctx), call.tool, ctx)
    if rule.tool != call.tool:
        return False
    if call.tool == "WebFetch" and rule.spec is not None:
        return match_domain(rule.spec, call.value)
    return rule.spec is None or rule.spec == "*" or rule.spec == call.value


def first_match(rules: list[Rule], call: Call, ctx: Context) -> Rule | None:
    """The rule of one kind that decides, including Read/Edit rules on shell file commands."""
    live = [rule for rule in rules if not rule.dead]
    for rule in live:
        path_rule = rule.tool in ("Read", "Edit") and not rule.bare
        if (not path_rule or rule.kind == "allow") and matches(rule, call, ctx):
            return rule
    if live and live[0].kind == "allow":
        return None
    # Only commands the documentation names; it does not say that cp or rm targets are checked.
    recognised = call.value.split(" ")[0] in FILE_COMMANDS
    targets = list(call.files) if recognised else []
    if call.tool in EDIT_TOOLS:
        targets = [("write", call.value)]
    elif call.tool in READ_TOOLS:
        targets = [("read", call.value)]
    for op, target in targets:
        path = resolve(target, ctx)
        for tool in ("Read", "Edit"):
            if (tool, op) == ("Edit", "read") or (tool, call.tool) == ("Read", "NotebookEdit"):
                continue
            scoped = [r for r in live if r.tool == tool and not r.bare]
            hit = paths_blocked(scoped, path, ctx)
            if hit:
                return hit
    return None

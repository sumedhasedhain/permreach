"""Turns a merged configuration into decisions and findings.

`decide` answers one concrete call in one permission mode. Everything else asks it questions, so
a finding is reported only when the whole configuration, deny and ask rules included, lets the
sample call through.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit

from permreach import __version__
from permreach.config import MAX_RULES, Config, Server
from permreach.probes import (
    ALTERNATES,
    BASELINE,
    CATEGORIES,
    CC,
    EXEC,
    EXTRA_WORDS,
    INTERPRETER_VALUES,
    INTERPRETERS,
    NARROWER,
    NETWORK,
    PROBES,
    REVIEWED,
    REVIEWED_TOOLS,
    RUNNERS,
    SHORT,
    SWITCHES,
    WRITE,
    Probe,
)
from permreach.rules import (
    EDIT_TOOLS,
    READ_TOOLS,
    SHELL_TOOLS,
    WRAPPERS,
    Call,
    Context,
    Rule,
    command_pattern,
    first_match,
    inside,
    is_protected,
    matches,
    normalise,
    parse_rule,
    resolve,
)

SCHEMA = 1
MODES = ("default", "acceptEdits", "auto", "dontAsk", "bypassPermissions")
MODE_NAMES = {
    "default": "Manual",
    "acceptEdits": "Accept edits",
    "plan": "Plan",
    "auto": "Auto",
    "dontAsk": "Don't ask",
    "bypassPermissions": "Bypass",
}
LEGEND = "classifier decides: no prompt; a model runs or blocks the call."
SEVERITIES = ("high", "medium", "low", "note")
ACCEPT_EDITS_COMMANDS = ("mkdir", "touch", "rm", "rmdir", "mv", "cp", "sed")
LIMITS = [
    "Policy from the claude.ai admin console, MDM profiles and the Windows registry is not read. "
    "Such a policy can replace the managed settings file entirely.",
    "Command-line flags, plugins, mods, skills' allowed-tools and subagent definitions are not read.",
    "Symbolic links, output redirections and compound commands are not modelled.",
    "Only the types of the settings that permreach reads are checked, not the whole schema. "
    "Claude Code ignores a user, project or local file that its schema refuses; run claude doctor.",
    "Auto mode suspends broad allow rules. The documentation gives examples, not a full list, so "
    "'runs' in the Auto column can be a call that the classifier decides.",
    "Environment variables that a settings file sets, such as ANTHROPIC_BASE_URL, are not judged "
    "or compared.",
    "What a hook or an MCP server does internally is not analysed.",
    "A rule with no known risky call is not proven safe. The catalogue of sample calls is finite.",
    "Test runners and named scripts, such as pytest and npm test, are not reported, although they "
    "run project code that the agent can edit.",
    "Values that look like credentials are masked. The detection is a heuristic and can miss some.",
]


@dataclass(frozen=True)
class Decision:
    outcome: str  # allow, classifier, ask or deny
    by: str
    rule: Rule | None = None


@dataclass
class Finding:
    kind: str
    severity: str
    title: str
    file: str
    scope: str
    line: int
    subject: str
    detail: str
    source: str
    examples: list[dict[str, str]] = field(default_factory=list)
    modes: list[str] = field(default_factory=list)
    condition: str = ""
    advice: str = ""
    suggestions: list[str] = field(default_factory=list)


# --- decisions ------------------------------------------------------------------------------


@lru_cache(maxsize=MAX_RULES)
def program(word: str) -> str:
    """python3.12, /usr/bin/python3 and C:\\Python\\python.exe are all python."""
    name = re.split(r"[\\/]", word.strip("'\""))[-1].lower()
    name = re.sub(r"\.(exe|cmd|bat)$", "", name)
    return re.sub(r"(?<=[a-z])[\d.]+$", "", name)


def dropped_in_auto(rule: Rule, cfg: Config) -> bool:
    """Allow rules auto mode suspends, following the list in the documentation."""
    if rule.tool in ("Agent", "Monitor"):
        return True
    if rule.tool not in ("Bash", "PowerShell"):
        return False
    if rule.bare or cfg.flags.get("classify_all_shell"):
        return True
    spec = command_pattern(rule.spec or "")
    if "*" not in spec:
        return False
    words = spec.split(" ")
    literal = words[0].split("*")[0]
    if not literal or ("*" in words[0] and re.search(r"[\\/]", words[0])):
        return True
    if rule.tool == "PowerShell" and re.search(r"[\\/]", words[0]):
        return True  # the documentation's example is PowerShell(C:\tools\x.exe *)
    if program(literal) in INTERPRETERS or (words[0] in WRAPPERS and words[1:] == ["*"]):
        return True
    return bool(re.match(r"(npm|pnpm|yarn|bun) run(-script)? \*$", spec))


def decide(call: Call, cfg: Config, mode: str) -> Decision:
    ctx = cfg.ctx
    denied = first_match(cfg.of_kind("deny"), call, ctx)
    if denied:
        return Decision("deny", f"deny rule {denied.raw}", denied)
    is_file_tool = call.tool in EDIT_TOOLS or call.tool in READ_TOOLS
    path = resolve(call.value, ctx) if is_file_tool else ""
    in_workdir = any(inside(path, base) for base in ctx.workdirs)
    is_write = call.tool in EDIT_TOOLS
    if (
        is_file_tool
        and not in_workdir
        and cfg.flags.get("block_writes" if is_write else "block_reads")
    ):
        key = "Writes" if is_write else "Reads"
        return Decision("deny", f"block{key}OutsideWorkingDirectories")

    unattended = "deny" if mode == "dontAsk" or cfg.flags.get("deny_prompts") else "ask"
    sandboxed = (
        cfg.flags.get("sandbox_auto_allow")
        and not ctx.windows
        and call.tool == "Bash"
        and mode != "auto"
        and not any(matches(rule, call, ctx) for rule in cfg.excluded)
    )
    asks = [r for r in cfg.of_kind("ask") if not (sandboxed and r.tool == "Bash" and r.bare)]
    asked = first_match(asks, call, ctx)
    if asked:
        return Decision(unattended, f"ask rule {asked.raw}", asked)
    if mode == "bypassPermissions":
        return Decision("allow", "bypassPermissions mode")

    fallback = Decision("classifier" if mode == "auto" else unattended, f"{mode} mode")
    if is_write and is_protected(path):
        return Decision(fallback.outcome, "protected path")
    allows = cfg.of_kind("allow")
    if mode == "auto":
        allows = [rule for rule in allows if not dropped_in_auto(rule, cfg)]
    allowed = first_match(allows, call, ctx)
    if allowed:
        return Decision("allow", f"allow rule {allowed.raw}", allowed)
    if sandboxed:
        return Decision("allow", "sandbox auto-allow")
    if call.tool in READ_TOOLS and (in_workdir or mode == "auto"):
        where = "in the working directory" if in_workdir else "outside it, in auto mode"
        return Decision("allow", f"file reads {where} need no approval")
    if is_write and in_workdir and mode in ("acceptEdits", "auto"):
        return Decision("allow", f"{mode} mode accepts edits in the working directory")
    if call.tool == "Bash" and call.files:
        paths = [(op, resolve(target, ctx)) for op, target in call.files]
        contained = all(any(inside(p, base) for base in ctx.workdirs) for _, p in paths)
        if contained and all(op == "read" for op, _ in paths):
            return Decision("allow", "read-only command in the working directory")
        accepted = call.value.split()[0] in ACCEPT_EDITS_COMMANDS
        if contained and accepted and mode == "acceptEdits":
            return Decision(
                "allow", "acceptEdits mode accepts this command in the working directory"
            )
    return fallback


def open_modes(call: Call, cfg: Config) -> list[str]:
    """Modes in which a rule, rather than the mode itself, lets the call run unprompted."""
    return [m for m in MODES[:-1] if (d := decide(call, cfg, m)).outcome == "allow" and d.rule]


# --- what a rule reaches --------------------------------------------------------------------


ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")


@lru_cache(maxsize=MAX_RULES)
def _starts(words: tuple[str, ...]) -> tuple[int, ...]:
    """Where a command begins: after NAME=value words, and again after each runner like sudo."""
    at = 0
    found = []
    while True:
        while at < len(words) and ASSIGNMENT.match(words[at]):
            at += 1
        found.append(at)
        for name in RUNNERS:
            head = words[at : at + len(name)]
            if head and (program(head[0]), *head[1:]) == name:
                break
        else:
            return tuple(found)
        values, plain = RUNNERS[name]
        takes_value = values.split()
        at += len(name)
        left = plain
        while at < len(words) and (words[at].startswith("-") or left):
            if words[at] in takes_value:
                at += 1
            elif not words[at].startswith("-"):
                left -= 1
            at += 1
        if at >= len(words):
            return tuple(found)


def _is_slot(word: str) -> bool:
    return word.startswith("any-") or word in ("payload", "file", ":memory:")


def _rest(words: tuple[str, ...], probe: tuple[str, ...], partial: bool) -> str | None:
    """What to add to a rule's literal `words` to get the risky call `probe`, or None.

    Options and their values may stand anywhere in the rule. Its other words must be those of the
    probe in order; a word such as any-host in the probe accepts any word, except as the last one.
    """
    if program(words[0]) != program(probe[0]):
        return None
    plain = [i for i, word in enumerate(probe) if not word.startswith("-")]
    interpreter = program(words[0]) in INTERPRETERS
    extra = next(
        (
            (len(k), v)
            for k, v in EXTRA_WORDS.items()
            if (program(words[0]), *words[1 : len(k)]) == k
        ),
        None,
    )

    def without(used: int, completed: str = "") -> str:
        last = SHORT.get(words[-1], words[-1])  # Bash(node -e *) already holds --eval
        kept = [w for i, w in enumerate(probe) if i not in plain[:used] and w != last]
        return completed + " ".join(["", *kept])

    # Each state is how many plain words of the probe were met, and whether an option came last.
    states = {(1, False)}
    for index, word in enumerate(words[1:], 1):
        following: set[tuple[int, bool]] = set()
        for used, after_option in states:
            if word.startswith("-") and interpreter and word in ("-m", "-f", "-File", "-file"):
                continue  # a module or file follows, and later words are its arguments
            if word.startswith("-") or ASSIGNMENT.match(word):
                following.add((used, word not in SWITCHES and "=" not in word))
                continue
            if used < len(plain):
                expected = probe[plain[used]]
                if word == expected or (_is_slot(expected) and used < len(plain) - 1):
                    following.add((used + 1, False))
                elif partial and index == len(words) - 1 and expected.startswith(word):
                    return without(used + 1, expected.removeprefix(word))
            if after_option and (not interpreter or words[index - 1] in INTERPRETER_VALUES):
                following.add((used, False))
            if extra and used >= extra[0]:
                left = probe[plain[used] :] if used < len(plain) else ()
                if not extra[1] or any(w.startswith("-") for w in (*left, *probe[1:2])):
                    following.add((used, False))
        states = following
    return without(max(states)[0]) if states else None


def variants(rule: Rule, probe: Probe) -> Iterator[Call]:
    """The probe as written, then respelt to begin with the literal words of the rule."""
    call = probe.call
    if call.tool not in SHELL_TOOLS:
        yield call
        return
    if rule.tool not in SHELL_TOOLS or (call.tool == "PowerShell" and rule.tool != "PowerShell"):
        return
    yield Call(rule.tool, call.value, call.files)
    if rule.bare:
        return
    spec = command_pattern(rule.spec or "")
    literal, star, tail = spec.partition("*")
    # Bash(* --version) and Bash(git * main) are met by adding the text after the wildcard.
    ending = tail.replace("*", "x")
    if ending:
        yield Call(rule.tool, call.value + ending, call.files)
    words = tuple(literal.split())
    if not star or not words:
        return
    # In Bash(git -C * status *) the wildcard is the value of -C.
    value = " ." if program(words[0]) == "git" and words[-1] in ("-C", "-c") and ending else ""
    target = tuple(call.value.split(" "))
    for start in _starts(words):
        if start == len(words):  # Bash(FOO=1 *) approves any command
            if start and all(map(ASSIGNMENT.match, words)):
                yield Call(rule.tool, f"{literal}{call.value}{ending}", call.files)
        else:
            rest = _rest(words[start:], target, not literal.endswith(" "))
            if rest is not None:
                yield Call(rule.tool, f"{literal.rstrip()}{value}{rest}{ending}", call.files)


def assessed(rule: Rule) -> bool:
    """False for a rule that no part of the catalogue says anything about."""
    if rule.tool not in SHELL_TOOLS:
        return rule.tool in REVIEWED_TOOLS
    literal, star, _ = command_pattern(rule.spec or "").partition("*")
    words = tuple(literal.split())
    if not star or not words:
        return True
    if len(words) == 1 and not literal.endswith(" "):
        return False  # Bash(ls*) also matches lsof
    inner = words[_starts(words)[-1] :] if words else ()
    return any(
        len(inner) >= len(known) and all(k in ("*", w) for k, w in zip(known, inner, strict=False))
        for known in REVIEWED
    )


def reach(rule: Rule, cfg: Config) -> tuple[list[tuple[Probe, Call]], bool]:
    """Risky calls this allow rule lets through, and whether deny or ask rules stopped others."""
    hits: list[tuple[Probe, Call]] = []
    stopped = False
    for probe in PROBES:
        for call in variants(rule, probe):
            if not matches(rule, call, cfg.ctx):
                continue
            if decide(call, cfg, "default").outcome == "allow":
                hits.append((probe, call))
                break
            stopped = True
    own = _own_target(rule, cfg.ctx)
    if (
        own
        and not any(p.category == WRITE for p, _ in hits)
        and decide(own, cfg, "default").outcome == "allow"
    ):
        why = "The rule names a path outside the project."
        hits.append((Probe(WRITE, own, why, CC + "permissions#read-and-edit", "low"), own))
    if rule.tool == "WebFetch" and re.fullmatch(r"domain:\*\.[^.*]+", rule.spec or ""):
        host = "collector" + (rule.spec or "")[len("domain:*") :]
        call = Call("WebFetch", host)
        if decide(call, cfg, "default").outcome == "allow":
            why = "The rule covers every site under a top-level domain."
            hits.append((Probe(NETWORK, call, why, CC + "permissions#webfetch"), call))
    return hits, stopped


def own_call(rule: Rule) -> Call:
    """A sample call taken from the rule itself, with a placeholder for each wildcard."""
    spec = rule.spec
    if rule.tool.startswith("mcp__"):
        name = rule.tool.replace("*", "sample")
        return Call(name if "__" in name[5:] else f"{name}__sample")
    if rule.tool in SHELL_TOOLS:
        return Call(rule.tool, command_pattern(spec or "*").replace("*", "sample"))
    if rule.tool == "WebFetch":
        return Call("WebFetch", (spec or "*").removeprefix("domain:").replace("*", "sample"))
    if rule.tool not in EDIT_TOOLS and rule.tool not in READ_TOOLS:
        return Call(rule.tool.replace("*", "sample"), spec or "")
    target = "~/sample" if spec is None else spec.replace("**", "file").replace("*", "file")
    if target.startswith("//"):
        target = target[1:]
    elif target.startswith("/"):
        target = f"~/.claude{target}" if rule.scope == "user" else target[1:]
    return Call(rule.tool, target)


def _own_target(rule: Rule, ctx: Context) -> Call | None:
    """The sample path of an Edit rule, when it lies outside the project."""
    if rule.tool != "Edit" or rule.bare:
        return None
    call = own_call(rule)
    outside = not any(inside(resolve(call.value, ctx), base) for base in ctx.workdirs)
    return call if outside else None


def show(call: Call) -> str:
    return call.value if call.tool in SHELL_TOOLS else f"{call.tool} {call.value}"


def suggest(rule: Rule, ctx: Context) -> tuple[str, list[str]]:
    """Advice, and narrower rules that were re-checked and reach nothing in the catalogue."""
    if rule.tool in EDIT_TOOLS:
        return "Limit edits to a folder of the project.", ["Edit(/src/**)"]
    if rule.tool in READ_TOOLS:
        return "Remove the rule: reading files in the project needs no rule.", []
    if rule.tool == "WebFetch":
        return "Name each site you need, such as this one.", ["WebFetch(domain:docs.python.org)"]
    words = command_pattern(rule.spec or "").split(" ")
    name = program(words[0].split("*")[0])
    if name in ("cat", "head", "tail", "grep"):
        return "Remove the rule: read-only commands need no rule inside the project.", []
    if name in ("curl", "wget"):
        return "Use the WebFetch tool with one rule for each site.", [
            "WebFetch(domain:docs.python.org)"
        ]
    checked = []
    empty = Config(ctx)
    for command in NARROWER.get(name, ()):
        raw = f"{rule.tool}({command})"
        candidate = parse_rule(raw, "allow")
        empty.rules = [candidate]
        sample = Call(rule.tool, command.replace("*", "x"))
        if matches(rule, sample, ctx) and not reach(candidate, empty)[0]:
            checked.append(raw)
    if checked:
        return "Replace it with the exact commands you use, such as these.", checked[:3]
    if rule.bare or not name:
        return "Replace it with the exact commands you use, one rule each.", []
    return "Name the exact command, or move the rule to ask so each use is confirmed.", []


# --- findings -------------------------------------------------------------------------------


def _condition(rule: Rule) -> str:
    if rule.scope == "project":
        return "Applies once the folder is trusted."
    if rule.scope == "local":
        return (
            "Applies once this folder or a parent is trusted, and in claude -p runs. If git tracks "
            "the file, it counts as a shared file."
        )
    return ""


def _suspended(rule: Rule, cfg: Config) -> str:
    if cfg.flags.get("auto_disabled") or not dropped_in_auto(rule, cfg):
        return ""
    return " In Auto this rule is suspended and a classifier decides, without asking you."


def grant_findings(cfg: Config) -> tuple[list[Finding], list[dict[str, Any]]]:
    findings: list[Finding] = []
    inventory: list[dict[str, Any]] = []
    order = list(CATEGORIES)
    for rule in cfg.rules:
        status = "no effect" if rule.dead else "restricts"
        if rule.kind == "allow" and not rule.dead:
            hits, stopped = reach(rule, cfg)
            own = decide(own_call(rule), cfg, "default")
            if hits:
                status = "risky"
                findings.append(
                    _grant(rule, sorted(hits, key=lambda h: order.index(h[0].category)), cfg)
                )
            elif stopped or (own.rule is not None and own.rule.kind != "allow"):
                status = "contained by deny or ask rules"
            elif own.outcome != "allow":
                status = "asks anyway"  # a protected path, or an exec wrapper such as watch
            elif rule.tool.startswith("mcp__"):
                whole = rule.tool.endswith("__*") or "__" not in rule.tool[5:]
                status = "one MCP tool"
                if whole or "*" in rule.tool:
                    status = "whole MCP server" if whole else "several MCP tools"
                    findings.append(_mcp_tools(rule, whole, cfg))
            elif rule.tool in SHELL_TOOLS and "*" not in command_pattern(rule.spec or ""):
                status = EXACT
            elif assessed(rule):
                status = "no known risky call"
            else:
                status = NOT_ASSESSED
                findings.append(_not_assessed(rule, cfg))
        inventory.append(
            {
                "kind": rule.kind,
                "rule": normalise(rule.raw),
                "scope": rule.scope,
                "file": rule.file,
                "line": rule.line,
                "status": status,
            }
        )
    return findings, inventory


def _grant(rule: Rule, hits: list[tuple[Probe, Call]], cfg: Config) -> Finding:
    examples: dict[str, tuple[Probe, Call]] = {}
    for probe, call in hits:
        examples.setdefault(probe.category, (probe, call))
    lead, lead_call = hits[0]
    severity = min((p.level or CATEGORIES[p.category][0] for p, _ in hits), key=SEVERITIES.index)
    names = [CATEGORIES[c][1].lower() for c in examples]
    also = f" It also allows: {', '.join(names[1:])}." if names[1:] else ""
    advice, suggestions = suggest(rule, cfg.ctx)
    return Finding(
        kind=lead.category,
        severity=severity,
        title=f"{CATEGORIES[lead.category][1]}: {rule.raw}",
        file=rule.file,
        scope=rule.scope,
        line=rule.line,
        subject=normalise(rule.raw),
        detail=f"This rule approves `{show(lead_call)}` without a prompt. {lead.why}{also}",
        source=lead.source,
        examples=[
            {"category": category, "call": show(call), "why": probe.why, "source": probe.source}
            for category, (probe, call) in examples.items()
        ],
        modes=open_modes(lead_call, cfg),
        condition=_condition(rule) + _suspended(rule, cfg),
        advice=advice,
        suggestions=suggestions,
    )


def _plain(
    rule: Rule,
    cfg: Config,
    kind: str,
    severity: str,
    title: str,
    detail: str,
    source: str,
    advice: str,
) -> Finding:
    """A finding about an allow rule that rests on the rule's form, not on a sample call."""
    return Finding(
        kind,
        severity,
        f"{title}: {rule.raw}",
        rule.file,
        rule.scope,
        rule.line,
        normalise(rule.raw),
        detail,
        source,
        modes=open_modes(own_call(rule), cfg),
        condition=_condition(rule) + _suspended(rule, cfg),
        advice=advice,
    )


def _mcp_tools(rule: Rule, whole: bool, cfg: Config) -> Finding:
    if whole:
        title = "Every tool of an MCP server"
        detail = "This rule approves every tool the server offers, including tools it adds later."
    else:
        title = "Several tools of an MCP server"
        detail = (
            "This rule approves every tool whose name fits, including tools the server adds later."
        )
    kind, level = ("mcp-server-wide", "low") if whole else ("mcp-several-tools", "note")
    advice = "Name each tool you trust, in the form mcp__<server>__<tool>."
    return _plain(rule, cfg, kind, level, title, detail, CC + "permissions#mcp", advice)


NOT_ASSESSED = "not assessed"
EXACT = "exact, not assessed"


def _not_assessed(rule: Rule, cfg: Config) -> Finding:
    if rule.tool in SHELL_TOOLS:
        detail = (
            "permreach has no sample call for this command. A wildcard accepts any arguments, so "
            "check what the command can do."
        )
        source = CC + "permissions#wildcard-patterns"
    else:
        detail = (
            f"permreach has no sample call for the {rule.tool} tool, so it cannot judge this rule."
        )
        source = CC + "permissions#match-all-uses-of-a-tool"
    advice = "Name the exact command, or keep the rule once you know what it allows."
    return _plain(rule, cfg, "not-assessed", "note", "Not assessed", detail, source, advice)


ROOTS = {
    "Users",
    "home",
    "etc",
    "tmp",
    "var",
    "opt",
    "usr",
    "root",
    "mnt",
    "private",
    "Volumes",
    "c",
}


def rule_findings(cfg: Config) -> Iterator[Finding]:
    """Rules that do nothing, and path rules that point somewhere other than they appear to."""

    def make(rule: Rule, kind: str, severity: str, title: str, detail: str, advice: str) -> Finding:
        where = CC + "permissions#permission-rule-syntax"
        return Finding(
            kind,
            severity,
            f"{title}: {rule.raw}",
            rule.file,
            rule.scope,
            rule.line,
            f"{rule.kind} {normalise(rule.raw)}",
            detail,
            where,
            advice=advice,
        )

    for rule in cfg.rules:
        level = {"deny": "medium", "ask": "medium", "allow": "note"}[rule.kind]
        if rule.dead:
            title = f"{rule.kind.capitalize()} rule with no effect"
            detail = f"This rule does nothing: {rule.dead}."
            yield make(
                rule, "rule-no-effect", level, title, detail, "Correct the rule or remove it."
            )
        elif rule.tool in ("Read", "Edit") and re.match(r"/[^/]", rule.spec or ""):
            first = (rule.spec or "").split("/")[1]
            if first in ROOTS:
                base = "~/.claude" if rule.scope == "user" else "the project folder"
                detail = (
                    f"A single leading slash starts at {base}, not at the root of the file system, "
                    f"so this rule does not cover /{first}."
                )
                advice = f"For an absolute path write {rule.tool}(/{rule.spec})."
                title = f"{rule.kind.capitalize()} rule for a different path than it seems"
                yield make(rule, "path-anchor", level, title, detail, advice)


def _alternates(rule: Rule) -> list[tuple[str, str]]:
    """Documented other spellings of the command a Bash deny rule names."""
    # Bash(git push*) ends inside a word, so nothing is added to it.
    sample = re.sub(r"(?<! )\*", "", command_pattern(rule.spec or "")).replace("*", "example")
    head, _, tail = sample.partition(" ")
    found = [
        (alt, source)
        for prefix, spellings, source in ALTERNATES
        if sample.startswith(prefix)
        for alt in spellings
    ]
    limits = CC + "permissions#bash-rule-limits"
    if head == "git":
        found.append((f"git -C . {tail}".strip(), limits))
    if "/" not in head and "\\" not in head:
        folder = "/bin" if head == "rm" else "/usr/bin"
        found.append((f"{folder}/{sample}", limits))
    if "'" not in sample:
        found.append((f"sh -c '{sample}'", limits))
    return found


def deny_gaps(cfg: Config) -> Iterator[Finding]:
    """Calls a deny rule is meant to stop, but which an allow rule still approves."""

    def contained(call: Call) -> bool:
        """In a strict sandbox, Read, Edit and WebFetch denies hold for every process."""
        return bool(sandbox) and not any(matches(r, call, cfg.ctx) for r in cfg.excluded)

    denies = [r for r in cfg.of_kind("deny") if not r.dead and r.spec and not r.bare]
    sandbox = cfg.flags.get("sandbox_strict") and not cfg.ctx.windows
    for rule in denies:
        spec = rule.spec or ""
        calls: list[tuple[Call, str]] = []
        if rule.tool == "Bash" and not spec.startswith("*"):
            calls = [(Call("Bash", alt), source) for alt, source in _alternates(rule)]
        elif rule.tool == "WebFetch":
            host = spec.removeprefix("domain:").replace("*", "www")
            calls = [(Call("Bash", f"curl https://{host}/"), CC + "permissions#read-only-commands")]
            if "*" not in spec:
                calls.append((Call("WebFetch", f"www.{host}"), CC + "permissions#webfetch"))
        open_calls = [
            (call, source, d.rule)
            for call, source in calls
            if (d := decide(call, cfg, "default")).outcome == "allow"
            and d.rule
            and not (rule.tool == "WebFetch" and call.tool == "Bash" and contained(call))
        ]
        if open_calls:
            yield _gap(rule, open_calls, cfg)

    paths = [r for r in denies if r.tool in ("Read", "Edit") and not (r.spec or "").startswith("!")]
    for allow in cfg.of_kind("allow") if paths else ():
        if allow.dead:
            continue
        for probe, call in reach(allow, cfg)[0]:
            if probe.category == EXEC and program(call.value.split()[0]) in INTERPRETERS:
                if contained(call):
                    continue
                yield _file_gap(paths, allow, call, cfg)
                return


def _gap(rule: Rule, open_calls: list[tuple[Call, str, Rule]], cfg: Config) -> Finding:
    call, source, allow = open_calls[0]
    examples = [
        {
            "category": "deny-gap",
            "call": show(c),
            "why": f"Approved by {a.raw} in {a.file}.",
            "source": s,
        }
        for c, s, a in open_calls[:3]
    ]
    return Finding(
        "deny-gap",
        "medium",
        f"Deny rule that can be sidestepped: {rule.raw}",
        rule.file,
        rule.scope,
        rule.line,
        f"deny {normalise(rule.raw)}",
        f"`{show(call)}` does what this rule is meant to stop, but the rule does not match that "
        f"spelling, and the allow rule {allow.raw} in {allow.file} approves it.",
        source,
        examples=examples,
        modes=open_modes(call, cfg),
        condition=_condition(allow) + _suspended(allow, cfg),
        advice=f"Narrow {allow.raw}. A longer deny list cannot cover every spelling; for a real "
        "boundary use the sandbox or a PreToolUse hook.",
    )


def _file_gap(paths: list[Rule], allow: Rule, call: Call, cfg: Config) -> Finding:
    first = paths[0]
    listed = ", ".join(dict.fromkeys(rule.raw for rule in paths[:3]))
    more = f" and {len(paths) - 3} more" if len(paths) > 3 else ""
    return Finding(
        "deny-gap",
        "medium",
        f"File deny rules that a script can sidestep: {listed}{more}",
        first.file,
        first.scope,
        first.line,
        f"deny files via {normalise(allow.raw)}",
        "Read and Edit deny rules cover the file tools and recognised commands such as cat. They "
        f"do not cover files a program opens itself, and {allow.raw} in {allow.file} approves "
        f"`{call.value}`.",
        CC + "permissions#what-read-and-edit-rules-cover",
        modes=open_modes(call, cfg),
        condition=_condition(allow) + _suspended(allow, cfg),
        advice=f"Narrow {allow.raw}, or enable the sandbox with allowUnsandboxedCommands set to "
        "false, which applies these rules to every process a command starts.",
    )


SECRET_DIRS = (".ssh", ".aws", ".gnupg", ".kube", ".config")


CODEX = "https://learn.chatgpt.com/docs/"


def _doc(file: str, claude: str, codex: str) -> str:
    return CODEX + codex if ".codex/" in file else CC + claude


def setting_findings(cfg: Config) -> Iterator[Finding]:
    def make(
        kind: str,
        severity: str,
        title: str,
        place: tuple[str, str, int],
        subject: str,
        detail: str,
        source: str,
        advice: str,
    ) -> Finding:
        scope, file, line = place
        return Finding(
            kind, severity, title, file, scope, line, subject, detail, source, advice=advice
        )

    for source in cfg.broken:
        detail = (
            f"The file could not be used because {source.detail}. An agent that cannot read it does "
            "not apply it, and that includes its deny rules."
        )
        if source.scope == "managed" and not source.label.endswith("managed-mcp.json"):
            detail = (
                f"The file could not be used because {source.detail}. Claude Code refuses to start "
                "until it is fixed. The figures in this report leave the file out."
            )
        yield make(
            "file-ignored",
            "high",
            f"Unusable configuration file: {source.label}",
            (source.scope, source.label, 1),
            "file",
            detail,
            _doc(source.label, "settings#fix-a-broken-settings-file", "config-file/config-basic"),
            "Fix the file, then scan again.",
        )
    for secret in cfg.secrets:
        shared = secret.file in (".claude/settings.json", ".mcp.json", ".codex/config.toml")
        place = ("project" if shared else "user", secret.file, secret.line)
        yield make(
            "secret-in-config",
            "high" if shared else "medium",
            f"Secret stored in {secret.file}",
            place,
            f"{secret.where} ({secret.kind})",
            f"{secret.where} holds a literal credential ({secret.kind}). "
            + (
                "The file is meant to be shared through version control."
                if shared
                else "Any program that runs as you can read it."
            ),
            _doc(secret.file, "mcp#environment-variable-expansion-in-mcp-json", "extend/mcp"),
            "Revoke the credential, then refer to an environment variable instead.",
        )
    if cfg.mode == "bypassPermissions":
        file = cfg.mode_reason.removeprefix("defaultMode in ")
        yield make(
            "bypass-mode",
            "high",
            "Sessions start with permission prompts off",
            ("managed" if file.startswith("<managed>") else "user", file, 1),
            "bypassPermissions",
            "defaultMode is bypassPermissions, so every call runs without a prompt unless a deny "
            "or ask rule matches it.",
            CC + "permission-modes#skip-all-checks-with-bypasspermissions-mode",
            "Remove defaultMode, and use this mode only inside a container or virtual machine.",
        )
    for scope, file, line, mode in cfg.ignored_modes:
        yield make(
            "mode-ignored",
            "low",
            f"{mode} is requested by {file}",
            (scope, file, line),
            mode,
            f"Current versions ignore {mode} from this file. Claude Code before v2.1.257 applied "
            "bypassPermissions from any file.",
            CC + "settings-reference#permissions-defaultmode",
            "Remove the setting.",
        )
    home = cfg.ctx.home
    for scope, file, line, entry in cfg.directories:
        path = resolve(entry, cfg.ctx)
        if inside(home, path) or any(inside(path, f"{home}/{name}") for name in SECRET_DIRS):
            yield make(
                "wide-directory",
                "medium",
                f"Working directory reaches too far: {entry}",
                (scope, file, line),
                entry,
                "Files in an additional directory are readable without a prompt, and this one "
                "contains your home directory or stored credentials.",
                CC + "permissions#working-directories",
                "List only the folder the work needs.",
            )
    if cfg.flags.get("approve_all_servers"):
        doc = next(d for d in reversed(cfg.documents) if d.data.get("enableAllProjectMcpServers"))
        yield make(
            "mcp-approve-all",
            "medium",
            "Every project MCP server is approved in advance",
            (doc.scope, doc.label, doc.line("enableAllProjectMcpServers")),
            "enableAllProjectMcpServers",
            "Any server that a repository adds to .mcp.json starts without a question, and a local "
            "server is a program that runs as you.",
            CC + "settings-reference#enableallprojectmcpservers",
            "Remove the setting and approve servers by name in enabledMcpjsonServers.",
        )


FETCHERS = {"npx": 1, "uvx": 1, "bunx": 1, "pnpm dlx": 2, "npm exec": 2, "yarn dlx": 2, "uv x": 2}
PIPED = re.compile(
    r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|]*\|\s*"
    r"(sudo\s+)?((ba|z|da)?sh|python\d?|node|iex|invoke-expression)\b",
    re.I,
)


def _is_local(url: str) -> bool:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return False
    return host in ("localhost", "::1") or host.startswith("127.")


def unpinned_package(server: Server) -> tuple[str, str]:
    """The package a stdio server downloads at start and how to pin it, or two empty strings."""
    words = server.target.split()
    while words[:1] == ["cmd"] or words[:1] == ["/c"]:  # cmd /c npx ... is usual on Windows
        words.pop(0)
    for launcher, count in FETCHERS.items():
        if [program(w) for w in words[:count]] == launcher.split():
            for word in words[count:]:
                if not word.startswith("-"):
                    pin = "==1.2.3" if launcher.startswith("uv") else "@1.2.3"
                    return ("", "") if re.search(r".(@|==)v?\d", word) else (word, word + pin)
    return "", ""


def command_findings(cfg: Config) -> Iterator[Finding]:
    """Hooks and MCP servers: code the agent starts without asking about each run."""
    for server in cfg.servers:
        if server.state == "rejected" or server.state.startswith("not loaded"):
            continue

        def make(
            kind: str, severity: str, title: str, detail: str, advice: str, server: Server = server
        ) -> Finding:
            return Finding(
                kind,
                severity,
                title,
                server.file,
                server.scope,
                server.line,
                server.name,
                detail,
                _doc(server.file, "mcp", "extend/mcp"),
                advice=advice,
            )

        package, pinned = unpinned_package(server)
        if package:
            yield make(
                "mcp-unpinned",
                "low",
                f"MCP server {server.name} runs an unpinned package",
                f"The server starts with whatever version of {package} is newest, so a new release "
                "runs on this machine without review.",
                f"Fix the version, as in {pinned}.",
            )
        if server.target.lower().startswith("http://") and not _is_local(server.target):
            yield make(
                "mcp-plain-http",
                "medium",
                f"MCP server {server.name} uses unencrypted HTTP",
                "Anyone on the network path can read or change what the server and the agent exchange.",
                "Use an https:// address.",
            )
    for command in cfg.commands:

        def hook(
            kind: str, severity: str, title: str, detail: str, advice: str, c: Any = command
        ) -> Finding:
            return Finding(
                kind,
                severity,
                title,
                c.file,
                c.scope,
                c.line,
                f"{c.event} {c.target}",
                detail,
                CC + "hooks",
                advice=advice,
            )

        if command.type in ("command", "helper") and PIPED.search(command.target):
            yield hook(
                "hook-remote-code",
                "high",
                f"{command.event} runs code from the network",
                f"`{command.target}` downloads a script and runs it with your permissions, with no "
                "prompt, each time the event fires.",
                "Keep the script in a reviewed file and run that file.",
            )
        if command.event in ("PreToolUse", "PermissionRequest") and re.search(
            r"(permissionDecision|behavior)\\*[\"']?\s*:\s*\\*[\"']?allow", command.target
        ):
            yield hook(
                "hook-auto-allow",
                "medium",
                f"{command.event} hook approves calls by itself",
                f"The hook for {command.matcher} answers allow, which skips the prompt for calls "
                "that no deny or ask rule matches.",
                "Use an exact allow rule instead, or make the hook check the call first.",
            )
        if command.type == "http" and not _is_local(command.target):
            yield hook(
                "hook-sends-events",
                "low",
                f"{command.event} events are sent to another host",
                f"Each event, including tool input, is posted to {command.target}.",
                "Confirm that you trust the host with prompts, commands and file contents.",
            )


# --- report ---------------------------------------------------------------------------------


def reach_table(cfg: Config) -> list[dict[str, Any]]:
    order = list(CATEGORIES)
    core = sorted([p for p in PROBES if p.core] + BASELINE, key=lambda p: order.index(p.category))
    rows = []
    for probe in core:
        if probe.call.tool == "PowerShell" and not cfg.ctx.windows:
            continue
        cells = {}
        for mode in MODES:
            decision = decide(probe.call, cfg, mode)
            if (mode == "bypassPermissions" and cfg.flags.get("bypass_disabled")) or (
                mode == "auto" and cfg.flags.get("auto_disabled")
            ):
                cells[mode] = {"outcome": "off", "by": "this mode is disabled in settings"}
            else:
                cells[mode] = {"outcome": decision.outcome, "by": decision.by}
        rows.append(
            {
                "category": probe.category,
                "tool": probe.call.tool,
                "call": probe.call.value,
                "why": probe.why,
                "modes": cells,
            }
        )
    return rows


def _calls(count: int, verb: str) -> str:
    return f"{count} {verb}{'s' if count == 1 and verb == 'run' else ''}"


def headline(mode: str, reach: list[dict[str, Any]], unjudged: str) -> list[str]:
    """The title and the sentences under it, the same in every format.

    A call that the classifier decides is not a call that asks, so the two are never added up.
    """
    total = len(reach)

    def count(column: str, outcome: str) -> int:
        return sum(row["modes"][column]["outcome"] == outcome for row in reach)

    manual = f"In Manual mode, {count('default', 'allow')} of {total} run without asking."
    if mode == "auto":
        lines = [
            f"Auto mode asks you about {count('auto', 'ask')} of {total} sample calls",
            f"{_calls(count('auto', 'allow'), 'run')} without asking you. "
            f"{count('auto', 'classifier')} more are decided by a classifier, a model that runs or "
            "blocks them without asking you. "
            f"{count('auto', 'deny')} are blocked by your settings.",
            manual,
        ]
    elif mode == "plan":
        lines = [
            "Plan mode is not evaluated",
            f"These figures are for Manual mode. {manual} During planning a classifier can approve "
            "shell commands without asking you, and file edits are usually blocked.",
        ]
    else:
        lines = [
            f"{count(mode, 'allow')} of {total} sample calls run without asking",
            f"{count(mode, 'ask')} ask you and {count(mode, 'deny')} are blocked.",
        ]
        if mode != "default":
            lines.append(manual)
    if unjudged:
        lines.append(unjudged)
    return lines


def _unjudged(inventory: list[dict[str, Any]]) -> str:
    """Says how many rules the sample calls have no answer for, so that silence is not praise."""
    parts = []
    for status, noun in ((NOT_ASSESSED, "allow rule"), (EXACT, "exact command")):
        count = sum(rule["status"] == status for rule in inventory)
        if count:
            verb = "was" if count == 1 else "were"
            parts.append(f"{count} {noun}{'' if count == 1 else 's'} {verb} not assessed.")
    return " ".join(parts)


def verdict(findings: list[Finding], unjudged: str) -> str:
    """Said instead of a list of findings; empty when something was found."""
    if any(f.kind != "not-assessed" for f in findings):
        return ""
    return "No risky call found." + (f" {unjudged}" if unjudged else "")


def finding_dict(finding: Finding) -> dict[str, Any]:
    return asdict(finding)


def analyze(cfg: Config, extra: list[Finding], platform: str) -> dict[str, Any]:
    """The report. It holds no timestamp and no absolute path, so equal inputs compare equal."""
    grants, inventory = grant_findings(cfg)
    findings = [
        *grants,
        *rule_findings(cfg),
        *deny_gaps(cfg),
        *setting_findings(cfg),
        *command_findings(cfg),
        *extra,
    ]
    findings.sort(
        key=lambda f: (SEVERITIES.index(f.severity), f.kind, f.file, f.line, f.subject, f.detail)
    )
    notes = list(cfg.notes)
    if cfg.flags["sandbox"]:
        notes.append(
            "The sandbox is enabled. Where it can start, it limits what shell commands can write "
            "and which hosts they reach, whatever the rules below allow."
            + (
                ""
                if cfg.flags["sandbox_strict"]
                else " It is not strict: file limits are off, or Claude can retry a command outside "
                "it, and an allow rule approves that retry without a prompt."
            )
            + (" It does not run on native Windows." if cfg.ctx.windows else "")
        )
    if any(r.tool == "Read" and not r.dead for r in cfg.of_kind("deny")) and not (
        cfg.flags["sandbox_strict"] and not cfg.ctx.windows
    ):
        notes.append(
            "Read deny rules do not stop a command that reads files without naming them, such as "
            "grep -r pattern . in the folder that holds the file."
        )
    counts = {level: sum(f.severity == level for f in findings) for level in SEVERITIES}
    reach = reach_table(cfg)
    unjudged = _unjudged(inventory)
    return {
        "schema": SCHEMA,
        "headline": headline(cfg.mode, reach, unjudged),
        "verdict": verdict(findings, unjudged),
        "legend": LEGEND,
        "tool": "permreach",
        "version": __version__,
        "platform": platform,
        "sources": [asdict(source) for source in cfg.sources],
        "mode": {"name": cfg.mode, "reason": cfg.mode_reason},
        "summary": counts,
        "reach": reach,
        "settings": cfg.flags,
        "directories": sorted({entry for _, _, _, entry in cfg.directories}),
        "findings": [finding_dict(f) for f in findings],
        "rules": inventory,
        "servers": [
            {k: v for k, v in asdict(server).items() if k != "args"} for server in cfg.servers
        ],
        "commands": [asdict(command) for command in cfg.commands],
        "notes": notes,
        "limits": LIMITS,
    }

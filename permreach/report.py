"""Renders the report dictionary as text, JSON or SARIF, and compares two JSON reports."""

from __future__ import annotations

import json
import textwrap
from typing import Any
from urllib.parse import quote

from permreach.analyze import MODE_NAMES, MODES, SCHEMA, SEVERITIES, decide, own_call, show
from permreach.config import Config, parse
from permreach.probes import CATEGORIES
from permreach.rules import Context, Rule, normalise, parse_rule, resolve

OUTCOMES = {
    "allow": "runs",
    "classifier": "classifier decides",
    "ask": "asks",
    "deny": "blocked",
    "off": "off",
}
REPOSITORY = "https://github.com/sumedhasedhain/permreach"


def shown_mode(report: dict[str, Any]) -> str:
    """The reach-table column for the mode sessions start in. Plan mode has none of its own."""
    name = report["mode"]["name"]
    return name if name in MODES else "default"


def when(finding: dict[str, Any]) -> str:
    """The modes and conditions under which a finding applies."""
    names = ", ".join(MODE_NAMES[m] for m in finding["modes"])
    runs = f"Runs unprompted in: {names}." if names else ""
    return f"{runs} {finding['condition']}".strip()


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def to_text(report: dict[str, Any]) -> str:
    lines: list[str] = []
    mode = report["mode"]

    def wrap(text: str, indent: str, hang: str = "") -> None:
        lines.extend(
            textwrap.wrap(
                text,
                98,
                initial_indent=indent,
                subsequent_indent=indent + hang,
                break_long_words=False,
                break_on_hyphens=False,
            )
        )

    lines.append(report["headline"][0])
    for sentence in report["headline"][1:]:
        wrap(sentence, "  ")
    lines += ["", "FILES"]
    for source in report["sources"]:
        detail = f" ({source['detail']})" if source["detail"] else ""
        lines.append(f"  {source['status']:<9} {source['scope']:<8} {source['label']}{detail}")
    lines += ["", f"START MODE  {MODE_NAMES[mode['name']]}"]
    wrap(mode["reason"], "  ")

    column = shown_mode(report)
    lines += ["", f"REACH  what happens to each sample call: {MODE_NAMES[column]} | Manual"]
    lines.append(f"  {report['legend']}")
    category = ""
    for row in report["reach"]:
        if row["category"] != category:
            category = row["category"]
            lines.append(f"  {CATEGORIES[category][1]}")
        start, manual = row["modes"][column], row["modes"]["default"]
        call = row["call"] if row["tool"] == "Bash" else f"{row['tool']}: {row['call']}"
        lines.append(f"    {OUTCOMES[start['outcome']]:<20}{OUTCOMES[manual['outcome']]:<9}{call}")

    summary = ", ".join(f"{report['summary'][level]} {level}" for level in SEVERITIES)
    lines += ["", f"FINDINGS  {summary}"]
    if report["verdict"]:
        lines.append(f"  {report['verdict']} The limits below still apply.")
    for finding in report["findings"]:
        lines += ["", f"  {finding['severity'].upper():<7} {finding['title']}"]
        lines.append(f"          {finding['file']}:{finding['line']}")
        wrap(finding["detail"], "          ")
        wrap(when(finding), "          ")
        if finding["advice"]:
            wrap(f"Fix: {finding['advice']}", "          ")
        lines += [f"            {rule}" for rule in finding["suggestions"]]

    allowed = [rule for rule in report["rules"] if rule["kind"] == "allow"]
    if allowed:
        lines += ["", "ALLOW RULES"]
        width = max(len(rule["status"]) for rule in allowed)
        for rule in allowed:
            lines.append(
                f"  {rule['status']:<{width}}  {rule['rule']}  {rule['file']}:{rule['line']}"
            )

    if report["servers"]:
        lines += ["", "MCP SERVERS"]
        for server in report["servers"]:
            lines.append(f"  {server['name']}  [{server['scope']}, {server['state']}]")
            lines.append(f"    {server['target']}")
    if report["commands"]:
        lines += ["", "COMMANDS THE AGENT RUNS BY ITSELF"]
        for command in report["commands"]:
            matcher = f" ({command['matcher']})" if command["matcher"] else ""
            lines.append(f"  {command['event']}{matcher}  {command['file']}:{command['line']}")
            lines.append(f"    {command['target']}")
    lines += ["", "NOTES AND LIMITS"]
    for note in report["notes"] + report["limits"]:
        wrap(f"- {note}", "  ", "  ")
    return "\n".join(lines) + "\n"


# --- SARIF ----------------------------------------------------------------------------------

_LEVEL = {"high": "error", "medium": "warning", "low": "note", "note": "note"}
_SCORE = {"high": "8.0", "medium": "5.0", "low": "3.0", "note": "1.0"}


def _location(finding: dict[str, Any]) -> dict[str, Any]:
    """Project files are relative to the repository; others get a named base with no real path."""
    file = finding["file"]
    base = {"~/": "HOME", "<managed>/": "MANAGED"}
    artifact = {"uri": file}
    for prefix, name in base.items():
        if file.startswith(prefix):
            artifact = {"uri": file.removeprefix(prefix), "uriBaseId": name}
    artifact["uri"] = quote(artifact["uri"])
    return {
        "physicalLocation": {
            "artifactLocation": artifact,
            "region": {"startLine": finding["line"]},
        }
    }


def to_sarif(report: dict[str, Any]) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for finding in report["findings"]:
        kind = finding["kind"]
        name = CATEGORIES[kind][1] if kind in CATEGORIES else kind.replace("-", " ").capitalize()
        rules.setdefault(
            kind,
            {
                "id": kind,
                "shortDescription": {"text": name},
                "helpUri": finding["source"],
                "properties": {
                    "tags": ["security"],
                    "security-severity": _SCORE[finding["severity"]],
                },
            },
        )
        parts = [finding["title"], finding["detail"], when(finding), finding["advice"]]
        parts += finding["suggestions"]
        results.append(
            {
                "ruleId": kind,
                "level": _LEVEL[finding["severity"]],
                "message": {"text": "\n".join(part for part in parts if part)},
                "locations": [_location(finding)],
                "partialFingerprints": {"permreach/v1": _key(finding)},
            }
        )
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "permreach",
                        "version": report["version"],
                        "informationUri": REPOSITORY,
                        "rules": list(rules.values()),
                    }
                },
                "originalUriBaseIds": {
                    "HOME": {"description": {"text": "The scanned home directory"}},
                    "MANAGED": {"description": {"text": "The scanned managed settings directory"}},
                },
                "results": results,
                "properties": {key: report[key] for key in ("headline", "legend", "verdict")},
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


# --- comparison -----------------------------------------------------------------------------

_RANK = {"off": 0, "deny": 0, "ask": 1, "classifier": 2, "allow": 3}


def load_report(raw: str, label: str) -> dict[str, Any]:
    """Validate the parts of a saved report that the comparison reads."""
    try:
        report = parse(raw)
    except ValueError as error:
        raise ValueError(f"{label}: {error}") from None
    if report.get("tool") != "permreach" or report.get("schema") != SCHEMA:
        raise ValueError(
            f"{label} is not a permreach JSON report with schema {SCHEMA}. Create one with "
            "'permreach scan --format json -o FILE'"
        )
    try:
        for finding in report["findings"]:
            if finding["severity"] not in SEVERITIES or not isinstance(finding["examples"], list):
                raise TypeError
            _key(finding), str(finding["title"]), [str(e["category"]) for e in finding["examples"]]
        for row in report["reach"]:
            _row(row), [_RANK[row["modes"][mode]["outcome"]] for mode in MODES]
        str(report["platform"]), _LOOSENESS[report["mode"]["name"]]
        [_rule(rule) + str(rule["scope"] + rule["status"]) for rule in report["rules"]]
        _started(report), [resolve(entry, Context()) for entry in report["directories"]]
        dict(report["settings"])
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError(f"{label} is damaged: a field is missing or has the wrong type") from None
    return report


def _key(finding: dict[str, Any]) -> str:
    return " | ".join(str(finding[k]) for k in ("kind", "file", "subject"))


def _row(row: dict[str, Any]) -> str:
    return f"{row['tool']}: {row['call']}"


def _rule(rule: dict[str, Any]) -> str:
    return f"{rule['kind']} {rule['rule']} in {rule['file']}"


# How much each start mode lets through, least first.
_LOOSENESS = {
    name: rank
    for rank, name in enumerate(
        ("plan", "dontAsk", "default", "acceptEdits", "auto", "bypassPermissions")
    )
}
_LIMITS = {
    "sandbox": "the sandbox",
    "sandbox_strict": "the strict sandbox",
    "block_reads": "the block on reads outside the working directories",
    "block_writes": "the block on writes outside the working directories",
    "bypass_disabled": "the ban on bypass mode",
    "auto_disabled": "the ban on auto mode",
    "deny_prompts": "denyInsteadOfPrompting",
}


def _started(report: dict[str, Any]) -> dict[str, int]:
    """What the agent starts by itself: 2 without a question, 1 after asking."""
    found: dict[str, int] = {}
    for server in report["servers"]:
        state = str(server["state"])
        if state != "rejected" and not state.startswith("not loaded"):
            key = f"MCP server {server['name']}: {server['target']}"
            found[key] = max(found.get(key, 0), 1 if state.startswith("asks") else 2)
    for command in report["commands"]:
        found[f"{command['event']} ({command['matcher'] or '*'}) runs: {command['target']}"] = 2
    return found


def _rebuild(report: dict[str, Any]) -> tuple[Config, dict[str, Rule]]:
    """The live rules of a saved report, ready for `decide`."""
    ctx = Context(windows=report["platform"] == "windows")
    extra = tuple(resolve(entry, ctx) for entry in report["directories"])
    rules = {
        _rule(r): parse_rule(r["rule"], r["kind"], r["scope"], r["file"])
        for r in report["rules"]
        if r["status"] != "no effect"
    }
    ctx = Context(ctx.home, ctx.cwd, extra, ctx.windows)
    return Config(ctx, rules=list(rules.values())), rules


def _rule_changes(
    old: dict[str, Any], new: dict[str, Any], reported: set[str]
) -> tuple[list[str], list[str]]:
    """Tries a sample call taken from each changed rule against both rule sets."""
    (was_cfg, was), (now_cfg, now) = _rebuild(old), _rebuild(new)
    widened: list[str] = []
    narrowed: list[str] = []
    for key in sorted(was.keys() ^ now.keys()):
        rule = now.get(key) or was[key]
        if normalise(rule.raw) in reported:
            continue  # its finding already says so
        call = own_call(rule)
        # Auto mode suspends broad allow rules, so replacing one by a narrow rule would look wider.
        modes = [m for m in MODES if m != "auto" or rule.kind != "allow"]
        for mode in modes:
            before = decide(call, was_cfg, mode).outcome
            after = decide(call, now_cfg, mode).outcome
            if _RANK[before] != _RANK[after]:
                target = widened if _RANK[after] > _RANK[before] else narrowed
                target.append(
                    f"{rule.kind} rule {rule.raw} ({rule.file}) "
                    f"{'added' if key in now else 'removed'}: in {MODE_NAMES[mode]} mode "
                    f"`{show(call)}` {OUTCOMES[before]} -> {OUTCOMES[after]}"
                )
                break
    return widened, narrowed


def _setup_changes(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """What `new` starts, reads or no longer limits, compared with `old`."""
    found = []
    before = _started(old)
    for key, level in _started(new).items():
        if level > before.get(key, 0):
            found.append(key + (" (now starts without a question)" if key in before else ""))
    extra = set(new["directories"]) - set(old["directories"])
    found += [f"additional directory {entry}" for entry in sorted(extra)]
    for key, name in _LIMITS.items():
        if old["settings"].get(key) and not new["settings"].get(key):
            found.append(f"{name} is off")
    return found


# These describe a rule, not something the agent can newly do; rules are compared by themselves.
_ABOUT_RULES = ("deny-gap", "rule-no-effect", "path-anchor", "not-assessed", "mcp-several-tools")


def diff(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """What became possible, and what stopped being possible, between two reports."""
    if old["platform"] != new["platform"]:
        raise ValueError("the reports use different --platform values; scan both with the same one")
    before = {_key(f): f for f in old["findings"] if f["kind"] not in _ABOUT_RULES}
    after = {_key(f): f for f in new["findings"] if f["kind"] not in _ABOUT_RULES}
    widened: list[str] = []
    narrowed: list[str] = []
    for one, other, target in ((before, after, widened), (after, before, narrowed)):
        for key, finding in other.items():
            label = f"{finding['severity']}: {finding['title']} ({finding['file']})"
            if key not in one:
                target.append(label)
                continue
            past = one[key]
            had = {e["category"] for e in past["examples"]}
            gained = sorted({e["category"] for e in finding["examples"]} - had)
            stronger = SEVERITIES.index(finding["severity"]) < SEVERITIES.index(past["severity"])
            if stronger or gained:
                target.append(
                    label + (f", now {', '.join(gained)}" if gained and target is widened else "")
                )
    rows = {_row(row): row for row in old["reach"]}
    for row in new["reach"]:
        past = rows.get(_row(row))
        if past is None:
            continue
        for mode in MODES:
            was, now = past["modes"][mode]["outcome"], row["modes"][mode]["outcome"]
            text = f"{MODE_NAMES[mode]} mode, {_row(row)}: {OUTCOMES[was]} -> {OUTCOMES[now]}"
            if _RANK[now] != _RANK[was]:
                (widened if _RANK[now] > _RANK[was] else narrowed).append(text)
    subjects = {
        str(f["subject"])
        for one, other in ((before, after), (after, before))
        for key, f in other.items()
        if key not in one
    }
    wider, narrower = _rule_changes(old, new, subjects)
    widened += wider + _setup_changes(old, new)
    narrowed += narrower + [f"no longer: {change}" for change in _setup_changes(new, old)]
    was, now = old["mode"]["name"], new["mode"]["name"]
    if was != now:
        target = widened if _LOOSENESS[now] > _LOOSENESS[was] else narrowed
        target.insert(0, f"start mode {MODE_NAMES[was]} -> {MODE_NAMES[now]}")
    old_rules, new_rules = {_rule(r) for r in old["rules"]}, {_rule(r) for r in new["rules"]}
    return {
        "schema": SCHEMA,
        "widened": widened,
        "narrowed": narrowed,
        "rules_added": sorted(new_rules - old_rules),
        "rules_removed": sorted(old_rules - new_rules),
    }


def diff_text(result: dict[str, Any]) -> str:
    lines = []
    for title, sign, key in (
        ("WIDER REACH", "+", "widened"),
        ("NARROWER REACH", "-", "narrowed"),
        ("RULES ADDED", "+", "rules_added"),
        ("RULES REMOVED", "-", "rules_removed"),
    ):
        entries = result[key]
        lines.append(f"{title}  {len(entries) or 'none'}")
        lines += [f"  {sign} {entry}" for entry in entries]
        lines.append("")
    return "\n".join(lines)

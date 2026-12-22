"""Renders the report dictionary as text, JSON or SARIF, and compares two JSON reports."""

from __future__ import annotations

import json
import re
import textwrap
from typing import Any

from permreach.analyze import MODES, SCHEMA, SEVERITIES
from permreach.config import parse
from permreach.probes import CATEGORIES

MODE_NAMES = {
    "default": "Manual",
    "acceptEdits": "Accept edits",
    "plan": "Plan",
    "auto": "Auto",
    "dontAsk": "Don't ask",
    "bypassPermissions": "Bypass",
}
OUTCOMES = {
    "allow": "runs",
    "classifier": "classifier",
    "ask": "asks",
    "deny": "blocked",
    "off": "off",
}
REPOSITORY = "https://github.com/sumedhasedhain/permreach"


def shown_mode(report: dict[str, Any]) -> str:
    """The reach-table column for the mode sessions start in. Plan mode has none of its own."""
    name = report["mode"]["name"]
    return name if name in MODES else "default"


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def to_text(report: dict[str, Any]) -> str:
    lines: list[str] = []
    mode = report["mode"]

    def wrap(text: str, indent: str) -> None:
        lines.extend(
            textwrap.wrap(
                text,
                98,
                initial_indent=indent,
                subsequent_indent=indent,
                break_long_words=False,
                break_on_hyphens=False,
            )
        )

    lines += ["FILES"]
    for source in report["sources"]:
        detail = f" ({source['detail']})" if source["detail"] else ""
        lines.append(f"  {source['status']:<9} {source['scope']:<8} {source['label']}{detail}")
    lines += ["", f"START MODE  {MODE_NAMES[mode['name']]}"]
    wrap(mode["reason"], "  ")

    column = shown_mode(report)
    lines += ["", f"REACH  what happens to each sample call: {MODE_NAMES[column]} | Manual"]
    category = ""
    for row in report["reach"]:
        if row["category"] != category:
            category = row["category"]
            lines.append(f"  {CATEGORIES[category][1]}")
        start, manual = row["modes"][column], row["modes"]["default"]
        call = row["call"] if row["tool"] == "Bash" else f"{row['tool']}: {row['call']}"
        lines.append(f"    {OUTCOMES[start['outcome']]:<11}{OUTCOMES[manual['outcome']]:<11}{call}")

    summary = ", ".join(f"{report['summary'][level]} {level}" for level in SEVERITIES)
    lines += ["", f"FINDINGS  {summary}"]
    if not report["findings"]:
        lines.append("  None. The limits below still apply.")
    for finding in report["findings"]:
        lines += ["", f"  {finding['severity'].upper():<7} {finding['title']}"]
        lines.append(f"          {finding['file']}:{finding['line']}")
        wrap(finding["detail"], "          ")
        if finding["modes"]:
            names = ", ".join(MODE_NAMES[m] for m in finding["modes"])
            lines.append(f"          Runs unprompted in: {names}")
        if finding["condition"]:
            wrap(finding["condition"], "          ")
        if finding["advice"]:
            wrap(f"Fix: {finding['advice']}", "          ")
        lines += [f"            {rule}" for rule in finding["suggestions"]]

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
        wrap(f"- {note}", "  ")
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
    artifact["uri"] = re.sub(r"[^A-Za-z0-9._/-]", lambda m: f"%{ord(m[0]):02X}", artifact["uri"])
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
        parts = [finding["title"], finding["detail"], finding["condition"], finding["advice"]]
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
        str(report["mode"]["name"]), [_rule(rule) for rule in report["rules"]]
    except (KeyError, TypeError):
        raise ValueError(f"{label} is damaged: a finding or reach row lacks a field") from None
    return report


def _key(finding: dict[str, Any]) -> str:
    return " | ".join(str(finding[k]) for k in ("kind", "file", "subject"))


def _row(row: dict[str, Any]) -> str:
    return f"{row['tool']}: {row['call']}"


def _rule(rule: dict[str, Any]) -> str:
    return f"{rule['kind']} {rule['rule']} in {rule['file']}"


def diff(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """What became possible, and what stopped being possible, between two reports."""
    before = {_key(f): f for f in old["findings"]}
    after = {_key(f): f for f in new["findings"]}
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
    old_rules, new_rules = {_rule(r) for r in old["rules"]}, {_rule(r) for r in new["rules"]}
    return {
        "schema": SCHEMA,
        "widened": widened,
        "narrowed": narrowed,
        "rules_added": sorted(new_rules - old_rules),
        "rules_removed": sorted(old_rules - new_rules),
        "mode": [old["mode"]["name"], new["mode"]["name"]],
    }


def diff_text(result: dict[str, Any]) -> str:
    lines = []
    if result["mode"][0] != result["mode"][1]:
        lines += [f"START MODE  {result['mode'][0]} -> {result['mode'][1]}", ""]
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

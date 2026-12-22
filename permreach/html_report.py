"""The HTML report: one file, no script, no network request."""

from __future__ import annotations

import base64
import hashlib
import re
from html import escape
from typing import Any

from permreach.analyze import MODE_NAMES, MODES, SEVERITIES
from permreach.probes import CATEGORIES
from permreach.report import OUTCOMES, shown_mode, when

# Each outcome is drawn as a gate across a road: open, attended, automatic, or shut. The word is always there.
CSS = """
:root{--ground:#eceee8;--sheet:#f8f9f5;--ink:#17201c;--soft:#4b5751;--rule:#b9c0b8;--open:#a1261a;
--watch:#6f4a00;--shut:#1c5a3d;--mono:"Cascadia Mono",Consolas,ui-monospace,Menlo,monospace;
--sign:Bahnschrift,"DIN Alternate","Roboto Condensed","Arial Narrow",sans-serif}
*{box-sizing:border-box}
body{margin:0;background:var(--ground);color:var(--ink);font:16px/1.55 "Segoe UI",system-ui,sans-serif}
.barrier{height:14px;background:repeating-linear-gradient(115deg,var(--open) 0 34px,#f8f9f5 34px 68px)}
main,header,footer{max-width:1120px;margin:0 auto;padding-inline:24px}
h1,h2,h3{font-family:var(--sign);line-height:1.15;margin:0;font-weight:600}
h1{font-size:clamp(2rem,5vw,3.1rem);letter-spacing:-.01em;padding-top:30px}
h2{font-size:1.65rem;margin:52px 0 6px}
h3{font-size:1.12rem}
p{margin:.4em 0;max-width:72ch}
a{color:inherit;text-underline-offset:3px}
a:focus-visible,summary:focus-visible,[tabindex]:focus-visible{outline:3px solid var(--ink);outline-offset:3px}
code{font-family:var(--mono);font-size:.88em;overflow-wrap:anywhere}
.option{white-space:nowrap}
.soft{color:var(--soft)}
.lead{font-size:1.12rem}
.tally{display:flex;flex-wrap:wrap;gap:0 34px;margin:22px 0 0;padding:14px 0;border-block:2px solid var(--ink);
list-style:none;font-family:var(--sign);font-size:1.05rem}
.tally b{font-size:1.9rem;margin-right:7px}
table{border-collapse:collapse;width:100%;background:var(--sheet);margin-top:16px}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--rule);vertical-align:top}
thead th{font-family:var(--sign);font-weight:600;border-bottom:2px solid var(--ink)}
.group th{font-family:var(--sign);font-weight:600;background:var(--ground);padding-top:18px}
.call{font-weight:400;width:44%}
.call small{display:block;color:var(--soft);font-size:.86rem}
.start{background:#fff;box-shadow:inset 2px 0 var(--ink),inset -2px 0 var(--ink)}
.gate{white-space:nowrap;font-size:.92rem}
.gate i{display:inline-block;position:relative;width:26px;height:16px;margin-right:7px;vertical-align:-3px;
background:linear-gradient(currentColor,currentColor) 0 50%/100% 2px no-repeat}
.gate i::after{content:"";position:absolute;left:12px;top:0;width:4px;height:100%;background:currentColor}
.allow{color:var(--open);font-weight:600}.allow i::after{background:linear-gradient(currentColor 0 3px,transparent 3px 13px,currentColor 13px)}
.ask{color:var(--watch)}
.classifier i::after{left:8px;top:2px;width:12px;height:12px;background:var(--sheet);border:2px solid}
.ask i::after{background:repeating-linear-gradient(currentColor 0 3px,var(--sheet) 3px 5px)}
.deny{color:var(--shut)}.deny i,.off i{background-size:12px 2px}
.off{color:var(--soft)}
.finding{display:grid;grid-template-columns:104px 1fr;gap:0 20px;padding:20px 0;border-top:1px solid var(--rule)}
.level{margin:0;line-height:1.15;font-family:var(--sign);font-size:1.12rem;font-weight:600}
.level.high{color:var(--open)}.level.medium{color:var(--watch)}.level.low,.level.note{color:var(--soft)}
.fix{border-left:4px solid var(--shut);padding:2px 0 2px 14px;margin-top:12px}
.fix code{display:block}
details{border-top:1px solid var(--rule);padding:12px 0}
summary{cursor:pointer;font-family:var(--sign);font-size:1.12rem;font-weight:600}
.finding details{border:0;padding:8px 0 0}.finding summary{font:inherit;text-decoration:underline;text-underline-offset:3px}
footer{padding-block:30px 60px}
@media(max-width:940px){
main,header,footer{padding-inline:16px}
.reach thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.reach table,.reach tbody,.reach tr,.reach th,.reach td{display:block;width:auto}
.reach tbody tr:not(.group){display:grid;grid-template-columns:1fr 1fr;border-bottom:1px solid var(--rule);padding-bottom:8px}
.reach th,.reach td{border:0;padding:4px 12px}.reach .call{grid-column:1/-1;padding-top:12px}
.reach td::before{content:attr(data-mode);display:block;font-size:.8rem;color:var(--soft);font-weight:400}
.reach .start{box-shadow:inset 3px 0 var(--ink)}
.finding{grid-template-columns:1fr}
.list{overflow-x:auto}}
@media print{.barrier{display:none}body{background:#fff}}
"""


def _table(caption: str, heads: list[str], rows: list[list[str]]) -> str:
    """`rows` hold ready-made HTML cells."""
    head = "".join(f'<th scope="col">{escape(h)}</th>' for h in heads)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return (
        f'<div class="list" tabindex="0" role="region" aria-label="{escape(caption)}">'
        f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"
    )


def _code(text: str) -> str:
    return f"<code>{escape(text)}</code>"


def _prose(text: str) -> str:
    """Escapes first, so only the backticks of a sentence become markup."""
    text = re.sub(r"`(--?[a-z]{1,12})`", r'<code class="option">\1</code>', escape(text))
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", text)


def _reach(report: dict[str, Any]) -> str:
    start = shown_mode(report)
    order = [start, *(mode for mode in MODES if mode != start)]
    heads = "".join(
        f'<th scope="col" role="columnheader"{" class=start" if m == start else ""}>'
        f"{escape(MODE_NAMES[m])}{' (start)' if m == start else ''}</th>"
        for m in order
    )
    body, category = [], ""
    for row in report["reach"]:
        if row["category"] != category:
            category = row["category"]
            title = escape(CATEGORIES[category][1])
            body.append(
                f'<tr class="group" role="row"><th role="rowheader" scope="rowgroup" '
                f'colspan="{len(order) + 1}">{title}</th></tr>'
            )
        cells = "".join(
            f'<td role="cell" data-mode="{escape(MODE_NAMES[m])}" '
            f'class="gate {row["modes"][m]["outcome"]}{" start" if m == start else ""}" '
            f'title="{escape(row["modes"][m]["by"])}"><i aria-hidden="true"></i>'
            f"{escape(OUTCOMES[row['modes'][m]['outcome']])}</td>"
            for m in order
        )
        tool = "" if row["tool"] == "Bash" else f"{escape(row['tool'])}: "
        body.append(
            f'<tr role="row"><th role="rowheader" scope="row" class="call">{tool}{_code(row["call"])}'
            f"<small>{escape(row['modes'][start]['by'])}</small></th>{cells}</tr>"
        )
    return (
        '<div class="reach"><table role="table" aria-labelledby="reach"><thead role="rowgroup">'
        f'<tr role="row"><th scope="col" role="columnheader">Sample call</th>{heads}</tr></thead>'
        f'<tbody role="rowgroup">{"".join(body)}</tbody></table></div>'
    )


def _finding(finding: dict[str, Any]) -> str:
    parts = [f"<p>{_prose(finding['detail'])}</p>"]
    if when(finding):
        parts.append(f'<p class="soft">{escape(when(finding))}</p>')
    if len(finding["examples"]) > 1:
        rows = [
            [_code(e["call"]), _prose(e["why"]), f'<a href="{escape(e["source"])}">Reference</a>']
            for e in finding["examples"]
        ]
        table = _table(
            f"Sample calls for {finding['title']}", ["Call", "Why it matters", "Source"], rows
        )
        parts.append(f"<details><summary>{len(rows)} sample calls</summary>{table}</details>")
    else:
        parts.append(f'<p class="soft"><a href="{escape(finding["source"])}">Reference</a></p>')
    if finding["advice"]:
        rules = "".join(_code(rule) for rule in finding["suggestions"])
        parts.append(f'<div class="fix"><p>{_prose(finding["advice"])}</p>{rules}</div>')
    place = f"{finding['file']}:{finding['line']}"
    level = finding["severity"]
    return (
        f'<article class="finding"><p class="level {level}">{level.capitalize()}</p><div>'
        f"<h3>{escape(finding['title'])}</h3><p>{_code(place)}</p>{''.join(parts)}</div></article>"
    )


def _section(title: str, count: int, body: str, empty: str) -> str:
    inner = body if count else f"<p>{escape(empty)}</p>"
    return f"<details><summary>{escape(title)} ({count})</summary>{inner}</details>"


def to_html(report: dict[str, Any]) -> str:
    digest = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
    title, *sentences = map(escape, report["headline"])
    under = "".join(f"<p>{sentence}</p>" for sentence in sentences)
    tally = "".join(f"<li><b>{report['summary'][s]}</b>{s}</li>" for s in SEVERITIES)
    findings = "".join(map(_finding, report["findings"]))
    if report["verdict"]:
        verdict = escape(report["verdict"])
        findings = f"<p>{verdict} The limits below still apply.</p>{findings}"
    rules = _table(
        "Rules",
        ["Kind", "Rule", "File", "Result"],
        [
            [r["kind"], _code(r["rule"]), _code(f"{r['file']}:{r['line']}"), escape(r["status"])]
            for r in report["rules"]
        ],
    )
    servers = _table(
        "MCP servers",
        ["Name", "Starts or contacts", "Scope", "State"],
        [
            [escape(s["name"]), _code(s["target"]), escape(s["scope"]), escape(s["state"])]
            for s in report["servers"]
        ],
    )
    commands = _table(
        "Hooks and helper commands",
        ["Event", "Matcher", "Runs", "File"],
        [
            [
                escape(c["event"]),
                _code(c["matcher"] or "-"),
                _code(c["target"]),
                _code(f"{c['file']}:{c['line']}"),
            ]
            for c in report["commands"]
        ],
    )
    sources = _table(
        "Files",
        ["File", "Scope", "Status"],
        [
            [
                _code(s["label"]),
                escape(s["scope"]),
                escape(s["status"] + (f": {s['detail']}" if s["detail"] else "")),
            ]
            for s in report["sources"]
        ],
    )
    notes = "".join(f"<li>{escape(n)}</li>" for n in report["notes"] + report["limits"])
    legend = escape(report["legend"])
    policy = f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{policy}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>permreach report</title><style>{CSS}</style></head><body>
<div class="barrier"></div>
<header><h1>{title}</h1>
<div class="lead">{under}</div>
<p class="soft">Sessions start in <strong>{escape(MODE_NAMES[report["mode"]["name"]])}</strong> mode:
{escape(report["mode"]["reason"])}.</p>
<ul class="tally" aria-label="Findings by severity">{tally}</ul></header>
<main>
<h2 id="reach">Reach</h2>
<p class="soft">Each row is one concrete call, checked against every file read. Nothing was run.<br>
<strong>{legend}</strong></p>
{_reach(report)}
<h2>Findings</h2>
{findings}
<h2>What was read</h2>
{_section("Files", len(report["sources"]), sources, "No file was found.")}
{_section("Permission rules", len(report["rules"]), rules, "The files set no permission rules.")}
{_section("MCP servers", len(report["servers"]), servers, "No MCP server is configured.")}
{_section("Hooks and helper commands", len(report["commands"]), commands, "None is configured.")}
<h2>Notes and limits</h2><ul>{notes}</ul>
</main>
<footer class="soft">permreach {escape(report["version"])}</footer>
</body></html>
"""

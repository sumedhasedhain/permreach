"""Command line. Reads only the directories it is given and writes only the file -o names."""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
from pathlib import Path

from permreach import __version__
from permreach.analyze import SEVERITIES, analyze
from permreach.codex import load_codex
from permreach.config import load_claude, read_text
from permreach.html_report import to_html
from permreach.report import diff, diff_text, load_report, to_json, to_sarif, to_text

FORMATS = {"text": to_text, "json": to_json, "sarif": to_sarif, "html": to_html}
WHERE = """Name what to scan. permreach never looks anywhere on its own:
  permreach scan --home "$HOME" --project .
Add the managed settings directory if your organisation uses one:
  Windows  --managed "C:\\Program Files\\ClaudeCode"
  macOS    --managed "/Library/Application Support/ClaudeCode"
  Linux    --managed /etc/claude-code"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="permreach",
        description="Shows what an AI coding agent's permission settings actually allow.",
        epilog="Exit codes: 0 done, 1 threshold met or reach widened, 2 the command could not run.",
    )
    parser.add_argument("--version", action="version", version=f"permreach {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser(
        "scan",
        help="report what the settings allow",
        description="Reads settings and reports what they allow. Changes nothing, runs nothing.",
        epilog=WHERE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument(
        "--home", type=Path, metavar="DIR", help="directory that holds .claude and .codex"
    )
    scan.add_argument("--project", type=Path, metavar="DIR", help="root folder of the project")
    scan.add_argument("--managed", type=Path, metavar="DIR", help="managed settings directory")
    scan.add_argument(
        "--root",
        type=Path,
        metavar="DIR",
        help="directory with home, project and managed subfolders, in place of the three above",
    )
    scan.add_argument("--format", choices=FORMATS, default="text")
    scan.add_argument("-o", "--output", type=Path, metavar="FILE", help="write here, not to stdout")
    scan.add_argument(
        "--platform",
        choices=("windows", "posix"),
        default="windows" if os.name == "nt" else "posix",
        help="path and sandbox rules to apply (default: this machine's)",
    )
    scan.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        help="exit with 1 when a finding is at least this severe",
    )

    compare = commands.add_parser(
        "diff",
        help="compare two JSON reports",
        description="Compares two JSON reports. Exits with 1 when the new one reaches further.",
    )
    compare.add_argument("old", type=Path)
    compare.add_argument("new", type=Path)
    compare.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def _directories(args: argparse.Namespace) -> list[Path | None]:
    given = [args.home, args.project, args.managed]
    if args.root:
        if any(given):
            raise ValueError("use either --root or --home, --project and --managed, not both")
        if not args.root.is_dir():
            raise ValueError(f"--root {args.root} is not a directory")
        found = [args.root / name for name in ("home", "project", "managed")]
        given = [path if path.is_dir() else None for path in found]
        if not any(given):
            raise ValueError(f"--root {args.root} has no home, project or managed subfolder")
    elif not any(given):
        raise ValueError(WHERE)
    for path in given:
        if path and not path.is_dir():
            raise ValueError(f"{path} is not a directory")
    return given


def _write(path: Path, text: str, inputs: list[Path | None]) -> None:
    """Write the report, refusing any place where agent configuration lives."""
    target = path.resolve()
    names = {".claude", ".codex", "managed-settings.d"}
    if names & {part.lower() for part in target.parts} or target.name.lower() in (
        ".mcp.json",
        ".claude.json",
    ):
        raise ValueError(f"{path} is agent configuration; choose another place for the report")
    if inputs[2] and target.is_relative_to(inputs[2].resolve()):
        raise ValueError(f"{path} is inside the managed settings directory; choose another place")
    try:
        path.write_text(text, encoding="utf-8", newline="\n")
    except OSError as error:
        raise ValueError(f"cannot write {path}: {error.strerror}") from None


def _scan(args: argparse.Namespace) -> int:
    home, project, managed = directories = _directories(args)
    cfg = load_claude(home, project, managed, args.platform == "windows")
    report = analyze(cfg, load_codex(cfg, home, project), args.platform)
    text = FORMATS[args.format](report)
    if args.output:
        _write(args.output, text, directories)
    else:
        sys.stdout.write(text)
    if args.fail_on:
        worst = SEVERITIES[: SEVERITIES.index(args.fail_on) + 1]
        return int(any(report["summary"][level] for level in worst))
    return 0


def _diff(args: argparse.Namespace) -> int:
    reports = []
    for path in (args.old, args.new):
        try:
            raw = read_text(path)
        except ValueError as error:
            raise ValueError(f"{path}: {error}") from None
        reports.append(load_report(raw, str(path)))
    result = diff(*reports)
    text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    sys.stdout.write(text if args.format == "json" else diff_text(result))
    return int(bool(result["widened"]))


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # a piped Windows stream is not UTF-8 by default
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace", newline="\n")
    args = build_parser().parse_args(argv)
    try:
        return _scan(args) if args.command == "scan" else _diff(args)
    except ValueError as error:
        print(f"permreach: {error}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        sys.stderr.close()
        return 0
    except Exception as error:  # exit code 1 must keep its meaning; the text may hold a secret
        print(f"permreach: unexpected {type(error).__name__}. Please report it.", file=sys.stderr)
        return 2

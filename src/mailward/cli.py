"""Command-line interface for mailward."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from . import WATERMARK, __version__
from .engine import FAIL_ON, PROFILES, lint, should_fail
from .report import render
from .rules import rule_list
from .snapshot import SnapshotError, TEMPLATE, load_snapshot

FORMATS = ("text", "json", "markdown")


def _write(text: str, out: str | None) -> None:
    if out is None or out == "-":
        sys.stdout.write(text)
        sys.stdout.flush()
        return
    target = Path(out)
    if target.parent and str(target.parent) not in {"", "."}:
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8", newline="\n")


def _cmd_lint(args: argparse.Namespace) -> int:
    snapshot = load_snapshot(args.snapshot)
    report = lint(snapshot, args.profile)
    _write(render(report, args.format), args.out)
    return 1 if should_fail(report, args.fail_on) else 0


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = rule_list()
    if args.json:
        payload = [
            {
                "id": r.id,
                "title": r.title,
                "area": r.area,
                "reference": r.reference,
                "description": r.description,
                "fix": r.fix,
            }
            for r in rules
        ]
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return 0
    for rule in rules:
        print(f"[{rule.id}] {rule.title} ({rule.area}, {rule.reference})")
        print(f"    {rule.description}")
        print(f"    fix: {rule.fix}")
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.out)
    if target.exists() and not args.force:
        raise ValueError(f"{target} already exists (use --force to overwrite)")
    if target.parent and str(target.parent) not in {"", "."}:
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(TEMPLATE, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {target}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailward",
        description="Offline linter for SPF, DMARC and DKIM TXT records.",
    )
    parser.add_argument("--version", action="version", version=f"mailward {__version__} ({WATERMARK})")
    sub = parser.add_subparsers(dest="command", required=True)

    lint_parser = sub.add_parser("lint", help="lint an offline TXT snapshot")
    lint_parser.add_argument("snapshot", help="path to the snapshot JSON file")
    lint_parser.add_argument("--profile", choices=PROFILES, default="bis", help="rule profile (default: bis, RFC 9989)")
    lint_parser.add_argument("--format", choices=FORMATS, default="text")
    lint_parser.add_argument("--out", default=None, help="write the report to a file")
    lint_parser.add_argument("--fail-on", choices=FAIL_ON, default="error", help="lowest severity that exits 1 (default: error)")
    lint_parser.set_defaults(func=_cmd_lint)

    rules_parser = sub.add_parser("rules", help="list the rule catalog")
    rules_parser.add_argument("--json", action="store_true")
    rules_parser.set_defaults(func=_cmd_rules)

    init_parser = sub.add_parser("init", help="write a starter snapshot")
    init_parser.add_argument("--out", default="mailward.snapshot.json")
    init_parser.add_argument("--force", action="store_true")
    init_parser.set_defaults(func=_cmd_init)
    return parser


def main(argv: list[str] | None = None) -> int:
    # Redirected stdout/stderr use the locale encoding on Windows; write UTF-8
    # so JSON and report bytes are the same on every platform.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (SnapshotError, ValueError, OSError) as exc:
        sys.stderr.write(f"mailward: error: {exc}\n")
        return 2

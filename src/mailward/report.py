"""Report renderers for mailward (text, JSON, Markdown)."""

from __future__ import annotations

import json


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def to_text(report: dict) -> str:
    counts = report["summary"]
    lines = [
        f"{report['tool']} {report['version']} ({report['watermark']})",
        f"domain: {report['domain']} · profile: {report['profile']} ({report['policy_name']}) · digest: {report['digest']}",
        f"verdict: {report['verdict']} · {counts['error']} errors, {counts['warning']} warnings, {counts['info']} info",
        "",
        f"FINDINGS ({len(report['findings'])})",
    ]
    if not report["findings"]:
        lines.append("  no findings")
    for item in report["findings"]:
        lines.append(f"  [{item['rule']}] {item['severity'].upper()}  {item['title']}")
        lines.append(f"      {item['message']}")
        if item["evidence"]:
            lines.append(f"      evidence: {item['evidence']}")
        lines.append(f"      ref: {item['reference']}")
    lines.extend(["", f"NOTE: {report['disclaimer']}", ""])
    return "\n".join(lines)


def _cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def to_markdown(report: dict) -> str:
    counts = report["summary"]
    lines = [
        f"# mailward report: {report['domain']}",
        "",
        f"- **Verdict:** {report['verdict']} ({counts['error']} errors, {counts['warning']} warnings, {counts['info']} info)",
        f"- **Profile:** {report['profile']} ({report['policy_name']})",
        f"- **Snapshot digest:** `{report['digest']}`",
        f"- **Tool:** {report['tool']} {report['version']} ({report['watermark']})",
        "",
    ]
    if not report["findings"]:
        lines.append("No findings.")
    else:
        lines.append("| Rule | Severity | Title | Message | Reference |")
        lines.append("| --- | --- | --- | --- | --- |")
        for item in report["findings"]:
            lines.append(
                f"| {item['rule']} | {item['severity']} | {_cell(item['title'])} | {_cell(item['message'])} | {_cell(item['reference'])} |"
            )
    lines.extend(["", f"> {report['disclaimer']}", ""])
    return "\n".join(lines)


def render(report: dict, fmt: str) -> str:
    if fmt == "json":
        return to_json(report)
    if fmt == "markdown":
        return to_markdown(report)
    if fmt == "text":
        return to_text(report)
    raise ValueError(f"unknown format {fmt!r}")

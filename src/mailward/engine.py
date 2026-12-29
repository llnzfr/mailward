"""Lint orchestration for mailward."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from . import WATERMARK, __version__
from .dkim import analyze_dkim, is_dkim_record
from .dmarc import analyze_dmarc, is_dmarc_record, policy_of
from .rules import RULES
from .snapshot import Snapshot
from .spf import MAX_LOOKUPS, count_lookups, parse_spf, static_checks

PROFILES = ("bis", "legacy")
SEVERITIES = ("info", "warning", "error")
SEVERITY_RANK = {"info": 0, "warning": 1, "error": 2}
FAIL_ON = ("error", "warning", "info", "none")


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    title: str
    reference: str
    message: str
    evidence: str


def _finding(rule_id: str, severity: str, message: str, evidence: str) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule=rule.id,
        severity=severity,
        title=rule.title,
        reference=rule.reference,
        message=message,
        evidence=evidence,
    )


def _record_spf(domain: str, snapshot: Snapshot):
    def resolver(name: str) -> str | None:
        if "%" in name:
            return None
        try:
            values = snapshot.txt(name)
        except ValueError:
            return None
        for txt in values:
            if txt.strip().lower().startswith("v=spf1"):
                return txt
        return None

    return resolver


def _lint_spf(snapshot: Snapshot, findings: list[Finding]) -> bool:
    domain = snapshot.domain
    candidates = [txt for txt in snapshot.txt(domain) if txt.strip().lower().startswith("v=spf1")]
    if not candidates:
        findings.append(_finding("SPF001", "error", f"no TXT record starting with v=spf1 for {domain}", domain))
        return False
    if len(candidates) > 1:
        findings.append(
            _finding("SPF002", "error", f"{len(candidates)} SPF records found for {domain}", f"{len(candidates)} records")
        )
    record = candidates[0]
    parsed = parse_spf(record)
    for rule_id, severity, message, evidence in static_checks(parsed):
        findings.append(_finding(rule_id, severity, message, evidence))
    total, cycles, unresolved = count_lookups(domain, _record_spf(domain, snapshot))
    for cycle in cycles:
        findings.append(_finding("SPF009", "error", f"include/redirect loop reaches {cycle}", cycle))
    if total > MAX_LOOKUPS:
        tail = "; unresolved includes can add more" if unresolved else ""
        findings.append(
            _finding("SPF005", "error", f"record needs at least {total} DNS lookups (limit {MAX_LOOKUPS}){tail}", f"{total} lookups")
        )
    return True


def _lint_dmarc(snapshot: Snapshot, profile: str, findings: list[Finding]) -> str | None:
    domain = snapshot.domain
    name = f"_dmarc.{domain}"
    records = [txt for txt in snapshot.txt(name) if is_dmarc_record(txt)]
    if not records:
        for parent in snapshot.ancestors(domain):
            parent_name = f"_dmarc.{parent}"
            inherited = [txt for txt in snapshot.txt(parent_name) if is_dmarc_record(txt)]
            if inherited:
                findings.append(
                    _finding(
                        "DMARC002",
                        "info",
                        f"no DMARC record at {name}; the snapshot has _dmarc.{parent}",
                        parent_name,
                    )
                )
                records, name = inherited, parent_name
                break
        else:
            findings.append(_finding("DMARC001", "error", f"no DMARC record at {name}", name))
            return None
    if len(records) > 1:
        findings.append(_finding("DMARC016", "error", f"{len(records)} DMARC records found at {name}", name))
    record = records[0]
    for rule_id, severity, message, evidence in analyze_dmarc(record, profile):
        findings.append(_finding(rule_id, severity, message, evidence))
    return policy_of(record, profile)


def _lint_dkim(snapshot: Snapshot, findings: list[Finding]) -> int:
    domain = snapshot.domain
    suffix = f"._domainkey.{domain}"
    selectors = [name for name in snapshot.names_under(f"_domainkey.{domain}") if name.endswith(suffix)]
    checked = 0
    for name in selectors:
        records = [txt for txt in snapshot.txt(name) if is_dkim_record(txt)]
        if not records:
            continue
        checked += 1
        if len(records) > 1:
            findings.append(_finding("DKIM004", "error", f"{len(records)} TXT records found at {name}", name))
        for rule_id, severity, message, evidence in analyze_dkim(records[0]):
            findings.append(_finding(rule_id, severity, message, f"{name}: {evidence}" if evidence else name))
    if checked == 0:
        findings.append(
            _finding("DKIM001", "info", f"no selector key record *{suffix} in the snapshot; DKIM was not assessed", f"*{suffix}")
        )
    return checked


def lint(snapshot: Snapshot, profile: str = "bis") -> dict:
    """Lint a snapshot and return the full report dictionary."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; expected one of {', '.join(PROFILES)}")
    findings: list[Finding] = []
    has_spf = _lint_spf(snapshot, findings)
    dmarc_policy = _lint_dmarc(snapshot, profile, findings)
    dkim_keys = _lint_dkim(snapshot, findings)
    if dmarc_policy in ("quarantine", "reject") and not has_spf and dkim_keys == 0:
        findings.append(
            _finding(
                "DMARC015",
                "error",
                f"policy p={dmarc_policy} cannot pass: the snapshot has no SPF record and no DKIM key for {snapshot.domain}",
                snapshot.domain,
            )
        )
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.rule, f.evidence, f.message))
    counts = {severity: sum(1 for f in findings if f.severity == severity) for severity in SEVERITIES}
    verdict = "FAIL" if counts["error"] else ("WARN" if counts["warning"] else "OK")
    return {
        "tool": "mailward",
        "version": __version__,
        "watermark": WATERMARK,
        "domain": snapshot.domain,
        "profile": profile,
        "policy_name": "RFC 9989 (DMARCbis)" if profile == "bis" else "RFC 7489 (legacy)",
        "digest": snapshot.digest(),
        "verdict": verdict,
        "summary": counts,
        "findings": [asdict(f) for f in findings],
        "rules_total": len(RULES),
        "disclaimer": (
            "Offline static lint only. Records absent from the snapshot are not evaluated; "
            "DNS resolution, void lookups and receiver behavior can differ."
        ),
    }


def should_fail(report: dict, fail_on: str = "error") -> bool:
    """Return True when the report reaches the requested failure threshold."""
    if fail_on not in FAIL_ON:
        raise ValueError(f"unknown fail-on value {fail_on!r}")
    if fail_on == "none":
        return False
    counts = report["summary"]
    threshold = SEVERITY_RANK[fail_on]
    return any(counts[severity] > 0 for severity in SEVERITIES if SEVERITY_RANK[severity] >= threshold)

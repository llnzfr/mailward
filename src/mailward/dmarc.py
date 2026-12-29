"""Offline DMARC record parser and checks.

Default profile is ``bis`` (RFC 9989, May 2026, which obsoletes RFC 7489 and
RFC 9091). The ``legacy`` profile applies RFC 7489 rules such as ``pct``.
"""

from __future__ import annotations

import re

RawFinding = tuple[str, str, str, str]  # (rule_id, severity, message, evidence)

POLICIES = ("none", "quarantine", "reject")
ALIGNMENTS = ("r", "s")
PSD_VALUES = ("y", "n", "u")
T_VALUES = ("n", "y")
FO_VALUES = ("0", "1", "d", "s")
MAILTO_RE = re.compile(r"[^@\s,]+@[^@\s,]+\.[^@\s,]+")


def split_tags(record: str) -> list[tuple[str, str | None]]:
    """Split a tag=value record on semicolons; a chunk without '=' keeps value None."""
    tags: list[tuple[str, str | None]] = []
    for raw in record.split(";"):
        chunk = raw.strip()
        if not chunk:
            continue
        if "=" in chunk:
            name, value = chunk.split("=", 1)
            tags.append((name.strip().lower(), value.strip()))
        else:
            tags.append((chunk.lower(), None))
    return tags


def is_dmarc_record(txt: str) -> bool:
    """A TXT record belongs to DMARC when it carries a v=DMARC1 tag."""
    return any(
        name == "v" and value is not None and value == "DMARC1" or (
            name == "v" and value is not None and value.lower() == "dmarc1"
        )
        for name, value in split_tags(txt)
    )


def valid_mailto(uri: str) -> bool:
    """Validate a mailto: reporting URI with an optional !<size> suffix."""
    if not uri.lower().startswith("mailto:"):
        return False
    address = uri[7:]
    if "!" in address:
        address = address.rsplit("!", 1)[0]
    return bool(MAILTO_RE.fullmatch(address))


def policy_of(record: str, profile: str = "bis") -> str | None:
    """Return the effective p= policy, or None when absent (legacy) or invalid."""
    tags = {name: value for name, value in split_tags(record) if value is not None}
    value = tags.get("p")
    if value is None:
        return "none" if profile == "bis" else None
    return value if value in POLICIES else None


def analyze_dmarc(record: str, profile: str = "bis") -> list[RawFinding]:
    """Check a single DMARC record and return raw findings."""
    findings: list[RawFinding] = []
    pairs = split_tags(record)
    tags: dict[str, str] = {}
    order: list[str] = []
    duplicates: set[str] = set()
    for name, value in pairs:
        if value is None:
            findings.append(("DMARC022", "error", f"malformed tag {name!r} (missing '=')", record[:120]))
            continue
        if name in tags:
            duplicates.add(name)
            continue
        tags[name] = value
        order.append(name)
    for name in sorted(duplicates):
        findings.append(("DMARC011", "error", f"tag {name}= appears more than once", name))

    if not order or order[0] != "v" or tags.get("v") != "DMARC1":
        first = f"v={tags['v']}" if order and order[0] == "v" else (order[0] if order else "empty record")
        findings.append(("DMARC003", "error", "the record must start with v=DMARC1", first))

    known = {"v", "p", "sp", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri", "pct"}
    if profile == "bis":
        known |= {"np", "psd", "t"}
    for name in order:
        if name not in known:
            findings.append(("DMARC012", "warning", f"unknown tag {name}= (ignored by receivers)", name))

    policy = tags.get("p")
    if policy is None:
        if profile == "legacy":
            findings.append(("DMARC004", "error", "required tag p= is missing", "p missing"))
        else:
            findings.append(
                ("DMARC004", "warning", "p= is missing; RFC 9989 treats the record as p=none", "p missing")
            )
            policy = "none"
    elif policy not in POLICIES:
        findings.append(("DMARC005", "error", f"invalid p={policy!r}; expected none, quarantine or reject", policy))
        policy = None
    if policy == "none":
        findings.append(("DMARC006", "warning", "p=none applies no enforcement (monitoring only)", "p=none"))

    pct = tags.get("pct")
    if pct is not None:
        if profile == "legacy":
            if not pct.isdigit() or not 1 <= int(pct) <= 100:
                findings.append(("DMARC008", "error", f"invalid pct={pct!r}; expected 1-100", pct))
            elif int(pct) < 100:
                findings.append(
                    ("DMARC007", "warning", f"pct={pct} applies the policy to only {pct}% of failing mail", f"pct={pct}")
                )
        else:
            findings.append(
                (
                    "DMARC007",
                    "warning",
                    "pct is removed by RFC 9989 (Appendix A.6); receivers ignore it",
                    f"pct={pct}",
                )
            )

    sp = tags.get("sp")
    if sp is not None:
        if sp not in POLICIES:
            findings.append(("DMARC017", "error", f"invalid sp={sp!r}; expected none, quarantine or reject", sp))
        elif sp == "none" and policy in ("quarantine", "reject"):
            findings.append(
                ("DMARC009", "warning", "sp=none leaves subdomains unenforced while p= enforces a policy", "sp=none")
            )

    if profile == "bis":
        np_value = tags.get("np")
        if np_value is not None and np_value not in POLICIES:
            findings.append(("DMARC019", "error", f"invalid np={np_value!r}; expected none, quarantine or reject", np_value))
        psd = tags.get("psd")
        if psd is not None and psd not in PSD_VALUES:
            findings.append(("DMARC020", "error", f"invalid psd={psd!r}; expected y, n or u", psd))
        t_flag = tags.get("t")
        if t_flag is not None and t_flag not in T_VALUES:
            findings.append(("DMARC021", "error", f"invalid t={t_flag!r}; expected n or y", t_flag))

    for name in ("adkim", "aspf"):
        value = tags.get(name)
        if value is not None and value not in ALIGNMENTS:
            findings.append(("DMARC018", "warning", f"{name}={value!r} is invalid; receivers ignore the tag", value))

    fo = tags.get("fo")
    if fo is not None:
        values = [v.strip() for v in fo.split(":") if v.strip()]
        if not values or any(v not in FO_VALUES for v in values) or len(set(values)) != len(values):
            findings.append(("DMARC023", "warning", f"invalid fo={fo!r}; expected colon-separated 0/1/d/s", fo))
    rf = tags.get("rf")
    if rf is not None and rf.lower() != "afrf":
        findings.append(("DMARC023", "warning", f"unsupported rf={rf!r}; expected afrf", rf))
    ri = tags.get("ri")
    if ri is not None and (not ri.isdigit() or int(ri) <= 0):
        findings.append(("DMARC024", "warning", f"invalid ri={ri!r}; expected a positive integer of seconds", ri))

    for name in ("rua", "ruf"):
        value = tags.get(name)
        if value is None:
            continue
        uris = [u.strip() for u in value.split(",") if u.strip()]
        bad = [u for u in uris if not valid_mailto(u)]
        if not uris or bad:
            displayed = ", ".join(bad) if bad else "(empty)"
            findings.append(("DMARC013", "error", f"{name}= has malformed reporting URI(s): {displayed}", value[:100]))
    if tags.get("ruf") is not None:
        findings.append(
            ("DMARC014", "warning", "ruf= requests forensic reports, which few receivers send", tags["ruf"][:80])
        )
    if "rua" not in tags:
        findings.append(("DMARC010", "warning", "no rua= aggregate report address; the domain gets no DMARC visibility", "rua missing"))
    return findings

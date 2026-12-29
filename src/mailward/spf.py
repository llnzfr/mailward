"""Offline SPF record parser and static checks (RFC 7208)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

RawFinding = tuple[str, str, str, str]  # (rule_id, severity, message, evidence)

LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})
MECHANISMS = LOOKUP_MECHANISMS | {"all", "ip4", "ip6"}
QUALIFIERS = "+-~?"
MODIFIER_RE = re.compile(r"^([A-Za-z][A-Za-z0-9._-]*)=(.*)$")
DOMAIN_SPEC_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9._%-]*[A-Za-z0-9_])?$")
MACRO_RE = re.compile(r"%\{[^}]*\}")
MAX_LOOKUPS = 10
MAX_OCTETS = 512


@dataclass
class SpfTerm:
    qualifier: str
    name: str
    argument: str | None
    raw: str
    lookup: bool


@dataclass
class SpfRecord:
    raw: str
    terms: list[SpfTerm] = field(default_factory=list)
    modifiers: list[tuple[str, str]] = field(default_factory=list)
    problems: list[tuple[str, str, str]] = field(default_factory=list)

    @property
    def has_all(self) -> bool:
        return any(term.name == "all" for term in self.terms)

    @property
    def redirect(self) -> str | None:
        for name, value in self.modifiers:
            if name == "redirect":
                return value
        return None

    def lookup_targets(self) -> list[str]:
        """Domain names this record asks DNS about (include, redirect)."""
        targets = [term.argument for term in self.terms if term.name == "include" and term.argument]
        if self.redirect:
            targets.append(self.redirect)
        return targets


def valid_domain_spec(value: str) -> bool:
    """Validate a domain-spec, allowing macros such as %{d} and %{ir}.%{v}."""
    if not value or len(value) > 253 or any(ch.isspace() for ch in value):
        return False
    if value.count("%{") != value.count("}") or value.count("%{") != value.count("{"):
        return False
    leftover = MACRO_RE.sub("x", value)
    if not DOMAIN_SPEC_RE.match(leftover):
        return False
    if value.startswith(".") or value.endswith(".") or ".." in value:
        return False
    return True


def parse_spf(record: str) -> SpfRecord:
    """Parse an SPF record into terms, modifiers and syntax problems."""
    parsed = SpfRecord(raw=record)
    tokens = record.split()
    if not tokens:
        parsed.problems.append(("SPF003", "error", "SPF record is empty"))
        return parsed
    if tokens[0].lower() != "v=spf1":
        parsed.problems.append(
            ("SPF003", "error", f"SPF record must start with 'v=spf1', found {tokens[0]!r}")
        )
    for token in tokens[1:]:
        modifier = MODIFIER_RE.match(token)
        if modifier:
            name, value = modifier.group(1).lower(), modifier.group(2)
            parsed.modifiers.append((name, value))
            if name not in ("redirect", "exp"):
                continue  # RFC 7208: unknown modifiers are ignored
            if name == "redirect" and not valid_domain_spec(value):
                parsed.problems.append(("SPF012", "error", f"invalid redirect target {value!r}"))
            if name == "exp" and not path_like_domain(value):
                parsed.problems.append(("SPF012", "error", f"invalid exp target {value!r}"))
            continue

        qualifier = "+"
        body = token
        if body[0] in QUALIFIERS:
            qualifier, body = body[0], body[1:]
        if not body:
            parsed.problems.append(("SPF004", "error", f"empty mechanism in term {token!r}"))
            continue

        if ":" in body:
            name, argument = body.split(":", 1)
        else:
            name, argument = body, None
        lowered = name.lower()
        # a, mx and ptr accept an optional /cidr suffix after the domain.
        if lowered in ("a", "mx", "ptr") and argument is not None and "/" in argument:
            argument = argument.split("/", 1)[0]
        if argument is None and "/" in lowered:
            base = lowered.split("/", 1)[0]
            if base in ("a", "mx", "ptr"):
                lowered = base
        name = lowered

        if name not in MECHANISMS:
            parsed.problems.append(("SPF004", "error", f"unknown mechanism {token!r}"))
            continue
        if name in ("include", "exists"):
            if not argument:
                parsed.problems.append(("SPF012", "error", f"{name} needs a domain-spec: {token!r}"))
            elif not valid_domain_spec(argument):
                parsed.problems.append(("SPF012", "error", f"invalid {name} target {argument!r}"))
        elif name in ("a", "mx", "ptr") and argument is not None and not valid_domain_spec(argument):
            parsed.problems.append(("SPF012", "error", f"invalid {name} domain {argument!r}"))
        elif name == "ip4":
            try:
                ipaddress.IPv4Network(argument or "", strict=False)
            except ValueError:
                parsed.problems.append(("SPF012", "error", f"invalid ip4 network {argument!r}"))
        elif name == "ip6":
            try:
                ipaddress.IPv6Network(argument or "", strict=False)
            except ValueError:
                parsed.problems.append(("SPF012", "error", f"invalid ip6 network {argument!r}"))
        elif name == "all" and argument is not None:
            parsed.problems.append(("SPF012", "error", f"'all' takes no argument: {token!r}"))
        parsed.terms.append(
            SpfTerm(
                qualifier=qualifier,
                name=name,
                argument=argument,
                raw=token,
                lookup=name in LOOKUP_MECHANISMS,
            )
        )
    return parsed


def path_like_domain(value: str) -> bool:
    """exp= accepts a domain-spec; an empty or whitespace value is invalid."""
    return bool(value) and not any(ch.isspace() for ch in value)


def static_checks(parsed: SpfRecord) -> list[RawFinding]:
    """Checks that need only the record text (no other snapshot records)."""
    findings: list[RawFinding] = []
    for rule_id, severity, message in parsed.problems:
        findings.append((rule_id, severity, message, parsed.raw[:120]))

    seen_all = False
    unreachable = 0
    redirect_names = [name for name, _ in parsed.modifiers if name in ("redirect", "exp")]
    for name in ("redirect", "exp"):
        count = redirect_names.count(name)
        if count > 1:
            findings.append(("SPF010", "error", f"{name}= modifier appears {count} times", parsed.raw[:120]))

    for term in parsed.terms:
        if seen_all:
            unreachable += 1
            continue
        if term.name == "all":
            seen_all = True
            if term.qualifier == "+":
                findings.append(
                    (
                        "SPF007",
                        "error",
                        "'+all' (or bare 'all') authorizes every host to send mail for the domain",
                        term.raw,
                    )
                )
            elif term.qualifier == "?":
                findings.append(
                    ("SPF007", "warning", "'?all' expresses no policy for other hosts (neutral result)", term.raw)
                )
        elif term.name == "ptr":
            findings.append(
                ("SPF006", "warning", "'ptr' is slow and unreliable; RFC 7208 says it SHOULD NOT be used", term.raw)
            )
    if unreachable:
        findings.append(
            (
                "SPF008",
                "warning",
                f"{unreachable} term(s) after 'all' are never evaluated",
                parsed.raw[:120],
            )
        )
    if parsed.has_all and parsed.redirect:
        findings.append(
            ("SPF015", "warning", "redirect= is unreachable because an 'all' mechanism is present", parsed.raw[:120])
        )
    if not parsed.has_all and not parsed.redirect and not any(term.name == "include" for term in parsed.terms):
        findings.append(
            (
                "SPF014",
                "warning",
                "no 'all' mechanism and no redirect=; unmatched mail gets a neutral result",
                parsed.raw[:120],
            )
        )
    includes = [term.argument for term in parsed.terms if term.name == "include" and term.argument]
    duplicates = sorted({value for value in includes if includes.count(value) > 1})
    for value in duplicates:
        findings.append(("SPF013", "warning", f"include:{value} is listed more than once", value))
    octets = len(parsed.raw.encode("utf-8"))
    if octets > MAX_OCTETS:
        findings.append(
            (
                "SPF011",
                "warning",
                f"record is {octets} octets; DNS answers above {MAX_OCTETS} octets may be truncated over UDP",
                f"{octets} octets",
            )
        )
    return findings


def count_lookups(domain: str, resolver, seen: set[str] | None = None) -> tuple[int, list[str], bool]:
    """Count DNS-querying terms reachable from ``domain`` using snapshot records.

    ``resolver(name)`` returns the first SPF record for a name or None. Returns
    ``(lookups, cycles, unresolved)`` where ``lookups`` is a lower bound when an
    include or redirect target is not present in the snapshot.
    """
    seen = set() if seen is None else seen
    key = domain.lower().rstrip(".")
    if key in seen:
        return 0, [key], False
    record_text = resolver(key)
    if record_text is None:
        return 0, [], True
    parsed = parse_spf(record_text)
    own = sum(1 for term in parsed.terms if term.lookup)
    if parsed.redirect:
        own += 1
    total = own
    cycles: list[str] = []
    unresolved = False
    seen = seen | {key}
    targets = [term.argument for term in parsed.terms if term.name == "include" and term.argument]
    if parsed.redirect:
        targets.append(parsed.redirect)
    for target in targets:
        if target.lower().rstrip(".") in seen:
            cycles.append(target.rstrip("."))
            continue
        child_text = resolver(target)
        if child_text is None:
            unresolved = True
            continue
        child_lookups, child_cycles, child_unresolved = count_lookups(target, resolver, seen)
        total += child_lookups
        cycles.extend(child_cycles)
        unresolved = unresolved or child_unresolved
    return total, sorted(set(cycles)), unresolved

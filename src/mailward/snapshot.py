"""Snapshot loading, normalization and digest for mailward.

A snapshot is a JSON file with the TXT records copied from a DNS zone::

    {
      "domain": "example.com",
      "records": {
        "example.com": ["v=spf1 include:_spf.example.net -all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]
      }
    }

Nothing is resolved over the network: mailward lints only what the snapshot
contains. Records that are not in the snapshot are reported as unresolved.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
MAX_NAME = 253


class SnapshotError(ValueError):
    """Raised when a snapshot file or value is malformed."""


def normalize_name(name: str) -> str:
    """Lowercase a DNS name, drop the trailing dot and validate its labels."""
    if not isinstance(name, str):
        raise SnapshotError(f"DNS name must be a string, got {type(name).__name__}")
    normalized = name.strip().lower().rstrip(".")
    if not normalized:
        raise SnapshotError("DNS name is empty")
    if len(normalized) > MAX_NAME:
        raise SnapshotError(f"DNS name is longer than {MAX_NAME} characters: {name!r}")
    for label in normalized.split("."):
        if not _LABEL.match(label):
            raise SnapshotError(f"invalid DNS label {label!r} in {name!r}")
    return normalized


def normalize_domain(domain: str) -> str:
    normalized = normalize_name(domain)
    if "." not in normalized:
        raise SnapshotError(f"domain needs at least one dot: {domain!r}")
    return normalized


class Snapshot:
    """Read-only view over a set of TXT records keyed by owner name."""

    def __init__(self, domain: str, records: dict[str, object]) -> None:
        self.domain = normalize_domain(domain)
        self.records: dict[str, tuple[str, ...]] = {}
        if not isinstance(records, dict):
            raise SnapshotError("'records' must be an object mapping names to TXT lists")
        for raw_name, raw_values in records.items():
            key = normalize_name(raw_name)
            values = [raw_values] if isinstance(raw_values, str) else raw_values
            if not isinstance(values, (list, tuple)) or not all(isinstance(v, str) for v in values):
                raise SnapshotError(f"records for {raw_name!r} must be a list of TXT strings")
            cleaned = tuple(v.strip() for v in values if v.strip())
            if cleaned:
                self.records[key] = cleaned

    def txt(self, name: str) -> list[str]:
        """Return TXT strings for a name (empty list when absent)."""
        return list(self.records.get(normalize_name(name), ()))

    def names_under(self, suffix: str) -> list[str]:
        """Return sorted record names ending with ``.<suffix>`` or equal to it."""
        suffix = normalize_name(suffix)
        return sorted(n for n in self.records if n == suffix or n.endswith("." + suffix))

    def ancestors(self, name: str) -> list[str]:
        """Return parent names from the closest parent up to the TLD."""
        labels = normalize_name(name).split(".")
        return [".".join(labels[i:]) for i in range(1, len(labels) - 1)]

    def digest(self) -> str:
        """Stable SHA-256 digest of the normalized snapshot."""
        canonical = json.dumps(
            {
                "domain": self.domain,
                "records": {name: list(values) for name, values in sorted(self.records.items())},
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_snapshot(path: str | Path) -> Snapshot:
    """Load and validate a snapshot JSON file."""
    target = Path(path)
    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise SnapshotError(f"cannot read snapshot {target}: {exc.strerror or exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"snapshot is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise SnapshotError("snapshot must be a JSON object with 'domain' and 'records'")
    unknown = set(data) - {"domain", "records", "comment", "source"}
    if unknown:
        raise SnapshotError(f"unknown snapshot keys: {', '.join(sorted(unknown))}")
    if not isinstance(data.get("domain"), str):
        raise SnapshotError("snapshot 'domain' must be a string")
    if not isinstance(data.get("records"), dict):
        raise SnapshotError("snapshot 'records' must be an object mapping names to TXT lists")
    return Snapshot(data["domain"], data["records"])


TEMPLATE: dict[str, object] = {
    "domain": "example.com",
    "comment": (
        "Offline TXT snapshot for mailward. Paste the TXT records your DNS provider shows "
        "for the domain, _dmarc.<domain> and <selector>._domainkey.<domain>."
    ),
    "records": {
        "example.com": ["v=spf1 include:_spf.example.net -all"],
        "_spf.example.net": ["v=spf1 ip4:192.0.2.0/24 ip4:198.51.100.10 -all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    },
}

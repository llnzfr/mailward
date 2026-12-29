"""Offline DKIM key record parser and checks (RFC 6376, RFC 8301, RFC 8463)."""

from __future__ import annotations

import base64
import binascii

RawFinding = tuple[str, str, str, str]  # (rule_id, severity, message, evidence)

KNOWN_KEY_TYPES = ("rsa", "ed25519")


def split_tags(record: str) -> list[tuple[str, str | None]]:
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


def is_dkim_record(txt: str) -> bool:
    """A selector TXT record belongs to DKIM when it has a p= tag or v=DKIM1."""
    for name, value in split_tags(txt):
        if name == "p":
            return True
        if name == "v" and value is not None and value.upper() == "DKIM1":
            return True
    return False


def _read_tlv(data: bytes, offset: int) -> tuple[int, int, int] | None:
    """Read one DER TLV; return (tag, content_start, content_end) or None."""
    if offset < 0 or offset + 2 > len(data):
        return None
    tag = data[offset]
    first = data[offset + 1]
    pos = offset + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            return None
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        return None
    return tag, pos, end


def rsa_key_bits_from_spki(der: bytes) -> int | None:
    """Return the RSA modulus bit length from a DER SubjectPublicKeyInfo.

    Returns None when the bytes are not a well-formed RSA SPKI structure.
    """
    outer = _read_tlv(der, 0)
    if outer is None or outer[0] != 0x30:
        return None
    algorithm = _read_tlv(der, outer[1])
    if algorithm is None or algorithm[0] != 0x30:
        return None
    oid = _read_tlv(der, algorithm[1])
    if oid is None or oid[0] != 0x06:
        return None
    bit_string = _read_tlv(der, algorithm[2])
    if bit_string is None or bit_string[0] != 0x03:
        return None
    start, end = bit_string[1], bit_string[2]
    if end - start < 3 or der[start] != 0:
        return None
    inner = der[start + 1:end]
    sequence = _read_tlv(inner, 0)
    if sequence is None or sequence[0] != 0x30:
        return None
    modulus = _read_tlv(inner, sequence[1])
    if modulus is None or modulus[0] != 0x02:
        return None
    raw = inner[modulus[1]:modulus[2]]
    if not raw:
        return None
    return int.from_bytes(raw, "big").bit_length()


def analyze_dkim(record: str) -> list[RawFinding]:
    """Check a single DKIM key record and return raw findings."""
    findings: list[RawFinding] = []
    pairs = split_tags(record)
    tags: dict[str, str] = {}
    order: list[str] = []
    duplicates: set[str] = set()
    for name, value in pairs:
        if value is None:
            findings.append(("DKIM014", "error", f"malformed tag {name!r} (missing '=')", record[:100]))
            continue
        if name in tags:
            duplicates.add(name)
            continue
        tags[name] = value
        order.append(name)
    for name in sorted(duplicates):
        findings.append(("DKIM014", "error", f"tag {name}= appears more than once", name))

    if "v" in tags and (order[0] != "v" or tags["v"] != "DKIM1"):
        findings.append(("DKIM002", "error", "v= must be the first tag and equal DKIM1", f"v={tags['v']}"))
    if "p" not in tags:
        findings.append(("DKIM003", "error", "required p= tag is missing", record[:100]))
    elif not tags["p"]:
        findings.append(("DKIM003", "error", "p= is empty: the key is revoked", "p="))

    key_type = tags.get("k", "rsa").lower()
    if key_type not in KNOWN_KEY_TYPES:
        findings.append(("DKIM005", "warning", f"unsupported key type k={key_type!r}; expected rsa or ed25519", key_type))

    if tags.get("h") is not None:
        hashes = [h.strip().lower() for h in tags["h"].split(":") if h.strip()]
        if "sha1" in hashes:
            findings.append(("DKIM007", "warning", "h= accepts sha1, which is deprecated for DKIM", tags["h"]))
    if tags.get("t") is not None:
        flags = [f.strip() for f in tags["t"].split(":") if f.strip()]
        if "y" in flags:
            findings.append(("DKIM008", "warning", "t=y marks the key as testing; failures may be ignored", tags["t"]))
    if "g" in tags:
        findings.append(("DKIM012", "warning", "g= granularity is obsolete and ignored by most implementations", f"g={tags['g']}"))
    if "s" in tags:
        services = [s.strip().lower() for s in tags["s"].split(":") if s.strip()]
        if services and "*" not in services and "email" not in services:
            findings.append(("DKIM013", "warning", f"s={tags['s']} does not include email", tags["s"]))

    p_value = tags.get("p")
    if p_value:
        compact = "".join(p_value.split())
        der: bytes | None
        try:
            der = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            findings.append(("DKIM009", "error", "p= is not valid base64", compact[:40] + "..."))
            der = None
        if der is not None:
            if key_type == "rsa":
                bits = rsa_key_bits_from_spki(der)
                if bits is None:
                    findings.append(("DKIM010", "error", "p= does not decode to an RSA SubjectPublicKeyInfo", f"{len(der)} bytes"))
                elif bits < 1024:
                    findings.append(
                        ("DKIM006", "error", f"RSA key is {bits} bits; RFC 8301 forbids keys below 1024 bits", f"{bits} bits")
                    )
                elif bits < 2048:
                    findings.append(
                        ("DKIM006", "warning", f"RSA key is {bits} bits; 2048 bits is current practice", f"{bits} bits")
                    )
            elif key_type == "ed25519" and len(der) != 32:
                findings.append(("DKIM011", "warning", f"Ed25519 public key is {len(der)} bytes; expected 32", f"{len(der)} bytes"))
    return findings

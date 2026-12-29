# mailward

![mailward banner](assets/banner.svg)

[![CI](https://github.com/llnzfr/mailward/actions/workflows/ci.yml/badge.svg)](https://github.com/llnzfr/mailward/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)
![stdlib only](https://img.shields.io/badge/dependencies-none-2f855a)
![License MIT](https://img.shields.io/badge/license-MIT-f59e0b)

**Offline linter for SPF, DMARC and DKIM TXT records — with stable rule IDs, RFC 9989 support and CI exit codes.**

`mailward` reads a JSON snapshot of the TXT records you copied from your DNS zone and returns a deterministic report: RFC 7208 SPF checks (including recursive lookup counting across the snapshot), DMARC checks for both RFC 9989 (`bis`, May 2026) and RFC 7489 (`legacy`), and DKIM key checks with pure-stdlib DER parsing for RSA key size. No DNS queries, no network code, no telemetry. Python 3.11+ standard library only.

```
snapshot.json ──▶ SPF parser + lookup counter ──▶ 53 rule IDs ──▶ verdict + findings
                  DMARC parser (bis / legacy)        ├── text / JSON / Markdown
                  DKIM tags + DER key size           └── exit 0 / 1 / 2
```

## Why this exists

- The FBI IC3 2025 Internet Crime Report lists **Phishing/Spoofing as the most-reported crime type of 2025 with 72,984 complaints**, and total reported losses passed **$20 billion**.
- **RFC 9989** (May 2026) obsoletes RFC 7489 and RFC 9091 for DMARC. It removes the `pct` tag, adds `np`, `psd` and `t`, and treats a missing `p` as `p=none` instead of a required tag. Many checklists and scripts still encode the RFC 7489 rules.
- Existing open-source checkers (`checkdmarc`, `parsedmarc`, SPF libraries) resolve records over live DNS. That is useful, but it is not reproducible in CI, cannot lint a zone file before publishing, and cannot answer "what will the linter say about these exact records" months later.

`mailward` takes the opposite approach: the snapshot is the input, the report is deterministic, and the digest of the snapshot is printed with every verdict. Records that are missing from the snapshot are never guessed: they are reported as unresolved.

**Scope limit:** offline static lint only. It cannot prove how a receiver will authenticate a message, and it never sends or resolves DNS.

## Quick start

```console
$ python -m pip install .
$ mailward lint examples/example.com.snapshot.json
mailward 1.0.0 (llnzfr)
domain: example.com · profile: bis (RFC 9989 (DMARCbis)) · digest: sha256:ccf5c71dc369a29ce17a2d75f6ebac3935bcfc4e98f64662dda47219bda73282
verdict: OK · 0 errors, 0 warnings, 0 info

FINDINGS (0)
  no findings

NOTE: Offline static lint only. Records absent from the snapshot are not evaluated; DNS resolution, void lookups and receiver behavior can differ.
```

A snapshot with common mistakes ([`examples/broken.snapshot.json`](examples/broken.snapshot.json)):

```console
$ mailward lint examples/broken.snapshot.json --fail-on error; echo "exit=$?"
mailward 1.0.0 (llnzfr)
domain: broken.example · profile: bis (RFC 9989 (DMARCbis)) · digest: sha256:77ed37c5f52043112b8ad091673874004cd821ad8f151c6787306e13bb0d94c8
verdict: FAIL · 6 errors, 8 warnings, 0 info

FINDINGS (14)
  [DKIM002] ERROR  DKIM version tag must be v=DKIM1 first
      v= must be the first tag and equal DKIM1
      evidence: mail._domainkey.broken.example: v=DKIM1
      ref: RFC 6376 §3.6.1
  [DKIM003] ERROR  Missing or empty p= public key
      p= is empty: the key is revoked
      ...
  [DMARC003] ERROR  v=DMARC1 must be the first tag
  [DMARC013] ERROR  Malformed rua or ruf URI
  [SPF005] ERROR  Too many DNS lookups
      record needs at least 11 DNS lookups (limit 10)
  [DKIM007] WARNING  SHA-1 listed in h= tag
  [DMARC006] WARNING  Policy is p=none (monitor only)
  [DMARC007] WARNING  pct tag is removed or weakens the policy
      pct is removed by RFC 9989 (Appendix A.6); receivers ignore it
  [SPF006] WARNING  Deprecated ptr mechanism
  [SPF007] WARNING  SPF all mechanism allows sending from any host
  [SPF008] WARNING  Unreachable terms after all
...
exit=1
```

The excerpt is shortened; the full report lists all 14 findings with evidence and RFC references.

Run from a checkout without installing:

```console
$ PYTHONPATH=src python -m mailward lint examples/example.com.snapshot.json
```

## Snapshot format

```json
{
  "domain": "example.com",
  "records": {
    "example.com": ["v=spf1 include:_spf.example.net -all"],
    "_spf.example.net": ["v=spf1 ip4:198.51.100.0/24 -all"],
    "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    "mail._domainkey.example.com": ["v=DKIM1; k=rsa; p=MIIBIjAN..."]
  }
}
```

- Names are lowercased, trailing dots are dropped and labels (including `_dmarc`, `_domainkey` and `_spf`) are validated.
- Extra top-level keys are rejected so typos do not pass silently. `comment` and `source` are allowed.
- `mailward init` writes a starter snapshot; `mailward rules` lists every rule.

## What it checks

### SPF (RFC 7208)

- Missing, multiple or malformed records; `v=spf1` must be the version token.
- Mechanisms `all`, `include`, `a`, `mx`, `ptr`, `ip4`, `ip6`, `exists`; qualifiers `+ - ~ ?`; CIDR suffixes (`a:host/24`, `mx//64`); `ip4`/`ip6` networks validated with `ipaddress`.
- Macros such as `%{d}` and `%{ir}.%{v}` are accepted; unbalanced or malformed arguments are flagged.
- `redirect=` and `exp=` modifiers, duplicate modifiers, unknown modifiers ignored as the RFC requires, duplicate includes.
- **Lookup budget:** the 10 DNS-querying terms limit is counted recursively through `include:` and `redirect=` targets that exist in the snapshot, with cycle detection. When a target is not in the snapshot the count is a lower bound and says so.
- `+all`/bare `all` is an error, `?all` a warning, `ptr` a warning, terms after `all` are unreachable, `redirect` after `all` is unreachable.
- Records over 512 octets warn about UDP truncation.

### DMARC (RFC 9989 `bis`, RFC 7489 `legacy`)

| Difference | `legacy` (RFC 7489) | `bis` (RFC 9989, default) |
| --- | --- | --- |
| Missing `p=` | error | warning; record treated as `p=none` |
| `pct=` | 1-100 valid; `<100` warns | always warns: removed, ignored by receivers |
| `np=`, `psd=`, `t=` | unknown tag | validated (`np` policy, `psd` y/n/u, `t` n/y) |

Both profiles check: `v=DMARC1` first, invalid `p`/`sp`, `p=none`, `sp=none` under an enforcing policy, missing or malformed `rua`/`ruf`, `ruf` warnings, duplicate and unknown tags, `adkim`/`aspf`, `fo`/`rf`/`ri`, and whether the declared policy can pass at all (no SPF and no DKIM key in the snapshot).

DMARC discovery is snapshot-local: if `_dmarc.<domain>` is absent, parent names present in the snapshot are tried and the inherited policy is reported as an informational finding.

### DKIM (RFC 6376, RFC 8301, RFC 8463)

- Every `<selector>._domainkey.<domain>` record in the snapshot is checked; when none exists, an informational finding says DKIM was not assessed (never "absent").
- `v=DKIM1` must be first when present; missing or empty `p=` (revoked key); multiple TXT records; unknown `k=`; `h=sha1`; `t=y`; obsolete `g=`; unusual `s=`.
- **RSA key size** is computed from the DER SubjectPublicKeyInfo in pure Python: below 1024 bits is an error (RFC 8301), below 2048 bits a warning. Ed25519 keys must be 32 bytes.
- Base64 and DER errors are reported instead of guessed.

### Rules

`mailward` ships 53 rule IDs (15 SPF, 24 DMARC, 14 DKIM). Every finding carries rule ID, severity, title, message, evidence and RFC reference.

| Area | IDs |
| --- | --- |
| SPF | SPF001-SPF015: missing/multiple records, version, mechanisms, lookup limit, `ptr`, `all`, unreachable terms, cycles, modifiers, size, arguments, duplicate includes, neutral default, redirect after `all` |
| DMARC | DMARC001-DMARC024: missing/inherited records, version order, `p`/`sp`/`np`/`psd`/`t` validation, `p=none`, `pct`, alignment, `fo`/`rf`/`ri`, reporting URIs, `ruf`, duplicate/unknown/malformed tags, multiple records, unpassable policy |
| DKIM | DKIM001-DKIM014: missing selectors, version order, `p=` missing/empty, multiple TXT, key type, RSA key size, SHA-1, testing flag, base64/DER errors, Ed25519 length, `g=`, `s=`, malformed tags |

Run `mailward rules` or `mailward rules --json` for descriptions and fix hints.

## Commands

```text
mailward lint SNAPSHOT [--profile bis|legacy] [--format text|json|markdown]
                       [--out FILE] [--fail-on error|warning|info|none]
mailward rules [--json]
mailward init [--out FILE] [--force]
```

- Exit codes for `lint`: `0` clean or below the threshold, `1` findings at or above `--fail-on` (default `error`), `2` usage or snapshot error.
- `--out` writes the report to a file and leaves stdout empty.

## Use in CI

```yaml
name: Mail records

on:
  pull_request:
    paths: ["dns/**", "mailward.snapshot.json"]

permissions:
  contents: read

jobs:
  mailward:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: python -m pip install .
      - name: Lint mail snapshot
        run: mailward lint mailward.snapshot.json --format markdown --out mailward.md --fail-on warning
      - name: Job summary
        if: always()
        run: cat mailward.md >> "$GITHUB_STEP_SUMMARY"
```

A bundled composite action is in [`action.yml`](action.yml). The repository CI runs the suite on Linux (Python 3.11-3.14) and Windows (3.12).

## Use as a library

```python
from mailward.engine import lint
from mailward.report import to_markdown
from mailward.snapshot import Snapshot

snapshot = Snapshot("example.com", {
    "example.com": ["v=spf1 include:_spf.example.net -all"],
    "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
})
report = lint(snapshot, profile="bis")
print(report["verdict"], report["summary"])
print(to_markdown(report))
```

Key modules: `snapshot` (load, normalize, digest), `spf` (parser, static checks, lookup counter), `dmarc` (tags, profiles), `dkim` (tags, DER key size), `engine` (orchestration, verdicts), `rules` (catalog), `report` and `cli`.

## Limits and safety

- Offline only: records not in the snapshot are not evaluated. An empty result is not proof that mail authenticates.
- Void lookups (RFC 7208 §4.6.4) and macro expansion depend on live DNS and are not decidable offline. They are not guessed.
- No Public Suffix List is bundled: DMARC inheritance only considers parent names present in the snapshot.
- DKIM selectors cannot be enumerated offline. Only selector records in the snapshot are checked; key size checks parse the DER structure and do not test whether the RSA modulus is a valid key pair for signing.
- The snapshot is treated as untrusted text: no code execution, bounded regexes, no network. Reports never echo more than a short evidence string.
- `mailward` is a linter, not an SMTP receiver. It does not check MTA-STS, TLS-RPT, BIMI, DNSSEC or actual message signatures.

## Development

```console
$ PYTHONPATH=src python -m unittest discover -s tests -v
$ PYTHONPATH=src python -m unittest discover -s tests -q
```

The suite has 144 tests covering snapshot normalization and digests, SPF parsing, recursive lookup counting and cycles, DMARC tags in both profiles, DER RSA/Ed25519 key checks, engine ordering and verdicts, report formats and CLI exit codes.

## Research notes

Checked while designing v1.0.0 (2026-12-29, real clock-checked research window 18:24:44-18:50:01 UTC):

- RFC 7208, *Sender Policy Framework (SPF)* (April 2014), <https://www.rfc-editor.org/rfc/rfc7208.txt>: §3.4 single record and 512-octet guidance, §4.6.4 ten DNS-querying terms and two void lookups, §5.1 mechanisms (including `ptr` SHOULD NOT), §6.1 `redirect`.
- RFC 7489, *DMARC* (March 2015), <https://www.rfc-editor.org/rfc/rfc7489.txt>: legacy tag rules kept behind `--profile legacy`.
- RFC 9989, *DMARC* (May 2026), <https://www.rfc-editor.org/rfc/rfc9989.txt>: obsoletes RFC 7489 and RFC 9091; tag table removes `pct` (Appendix A.6), adds `np`, `psd` (y/n/u) and `t` (n/y); `p` is RECOMMENDED and a missing `p` is treated as `p=none`.
- RFC 6376, *DKIM Signatures*, <https://www.rfc-editor.org/rfc/rfc6376.txt>, RFC 8301 (key and hash restrictions) and RFC 8463 (Ed25519).
- FBI IC3, *2025 Internet Crime Report*, <https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf>: Phishing/Spoofing 72,984 complaints (most-reported crime type in 2025); reported losses surpassed $20 billion.
- Prior art reviewed: `checkdmarc` (domainaware/checkdmarc README: live DNS validation of SPF, DMARC, MTA-STS, BIMI, SMTP TLS, DNSSEC with API/CLI), and DMARC report parsers such as `parsedmarc` (report ingestion, not record linting). Neither lints a pasted TXT snapshot offline.

The standards and statistics motivate the checks. They are not evidence that clean lint results prevent phishing; measure that in your own mail setup.

## Roadmap

- v1.1: optional PSL snapshot for organizational-domain fallback, `--strict-macros`, and a GitHub Actions annotation output.
- v1.2: MTA-STS and TLS-RPT record checks, BIMI record structural checks, and snapshot merge from zone-file fragments.
- v1.3: SARIF export, baseline mode for legacy findings, and an optional opt-in resolver mode that stays off by default.
- Later: DNSSEC presence hints only if they remain fully offline-testable.

## Support

If this project saves you time, you can support development at [7owy.fun](https://7owy.fun).

| Asset | Address |
|---|---|
| BTC | `bc1qnj5js9852vjmumhcdaha4mnhc7xts35s72cgwj` |
| ETH | `0x4d294f2d6Aa0561c57BaBF7Bb232F51cC478Ccbe` |
| SOL | `2td52UovFixDkG745QpEkVZaACpBnH1EdDWKej9oihLy` |

Stars, sanitized false-positive reports and small pull requests help too. Do not paste real credentials or private zone data into an issue.

## Links

- Repository: <https://github.com/llnzfr/mailward>
- Support: <https://7owy.fun>
- License: MIT, see [LICENSE](LICENSE)
- Changes: [CHANGELOG.md](CHANGELOG.md)

import base64
import unittest

from mailward.engine import lint, should_fail
from mailward.rules import RULES, rule_list
from mailward.snapshot import Snapshot, SnapshotError, normalize_name


def der_length(length):
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def tlv(tag, content):
    return bytes([tag]) + der_length(len(content)) + content


def rsa_key(bits=2048):
    modulus = (1 << (bits - 1)) | 1
    number = tlv(0x02, b"\x00" + modulus.to_bytes((bits + 7) // 8, "big"))
    exponent = tlv(0x02, b"\x01\x00\x01")
    sequence = tlv(0x30, number + exponent)
    algorithm = tlv(0x30, tlv(0x06, bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])) + tlv(0x05, b""))
    spki = tlv(0x30, algorithm + tlv(0x03, b"\x00" + sequence))
    return base64.b64encode(spki).decode("ascii")


GOOD_DKIM = f"v=DKIM1; k=rsa; p={rsa_key(2048)}"


def clean_records(domain="example.com"):
    return {
        domain: ["v=spf1 ip4:192.0.2.0/24 -all"],
        f"_dmarc.{domain}": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        f"mail._domainkey.{domain}": [GOOD_DKIM],
    }


def rule_ids(report):
    return [f["rule"] for f in report["findings"]]


class SnapshotTests(unittest.TestCase):
    def test_normalize_name(self):
        self.assertEqual(normalize_name(" Example.COM. "), "example.com")
        with self.assertRaises(SnapshotError):
            normalize_name("bad..name")
        with self.assertRaises(SnapshotError):
            normalize_name("-bad.example.com")
        with self.assertRaises(SnapshotError):
            normalize_name("")

    def test_snapshot_normalizes_and_strips(self):
        snap = Snapshot("Example.com.", {"EXAMPLE.COM.": ["  v=spf1 -all  ", ""], "_dmarc.example.com": "v=DMARC1; p=reject"})
        self.assertEqual(snap.domain, "example.com")
        self.assertEqual(snap.txt("example.com"), ["v=spf1 -all"])
        self.assertEqual(snap.txt("_dmarc.example.com"), ["v=DMARC1; p=reject"])
        self.assertEqual(snap.txt("missing.example.com"), [])

    def test_snapshot_rejects_bad_values(self):
        with self.assertRaises(SnapshotError):
            Snapshot("example.com", {"example.com": [1, 2]})
        with self.assertRaises(SnapshotError):
            Snapshot("example.com", {"bad..name": ["x"]})

    def test_ancestors(self):
        snap = Snapshot("a.b.example.com", {})
        self.assertEqual(snap.ancestors("a.b.example.com"), ["b.example.com", "example.com"])

    def test_digest_is_stable_and_order_independent(self):
        first = Snapshot("example.com", {"a.example.com": ["x"], "example.com": ["y"]})
        second = Snapshot("EXAMPLE.COM", {"example.com": ["y"], "a.example.com": ["x"]})
        self.assertTrue(first.digest().startswith("sha256:"))
        self.assertEqual(first.digest(), second.digest())
        third = Snapshot("example.com", {"a.example.com": ["z"], "example.com": ["y"]})
        self.assertNotEqual(first.digest(), third.digest())


class EngineTests(unittest.TestCase):
    def test_clean_snapshot_is_ok(self):
        report = lint(Snapshot("example.com", clean_records()))
        self.assertEqual(report["verdict"], "OK")
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["watermark"], "llnzfr")
        self.assertEqual(report["tool"], "mailward")
        self.assertEqual(report["version"], "1.0.0")
        self.assertEqual(report["summary"], {"info": 0, "warning": 0, "error": 0})
        self.assertEqual(report["profile"], "bis")
        self.assertIn("RFC 9989", report["policy_name"])

    def test_legacy_profile_label(self):
        report = lint(Snapshot("example.com", clean_records()), "legacy")
        self.assertIn("RFC 7489", report["policy_name"])

    def test_invalid_profile_raises(self):
        with self.assertRaises(ValueError):
            lint(Snapshot("example.com", clean_records()), "modern")

    def test_missing_spf(self):
        records = clean_records()
        del records["example.com"]
        report = lint(Snapshot("example.com", records))
        self.assertEqual(report["verdict"], "FAIL")
        self.assertIn("SPF001", rule_ids(report))

    def test_multiple_spf_records(self):
        records = clean_records()
        records["example.com"].append("v=spf1 ip4:198.51.100.1 -all")
        report = lint(Snapshot("example.com", records))
        self.assertIn("SPF002", rule_ids(report))

    def test_too_many_lookups_is_reported(self):
        records = clean_records()
        records["example.com"] = ["v=spf1 " + " ".join(["a"] * 11) + " -all"]
        report = lint(Snapshot("example.com", records))
        item = [f for f in report["findings"] if f["rule"] == "SPF005"][0]
        self.assertIn("at least 11", item["message"])

    def test_recursive_include_lookups_over_limit(self):
        records = clean_records()
        records["example.com"] = ["v=spf1 include:_spf.example.net " + " ".join(["a"] * 8) + " -all"]
        records["_spf.example.net"] = ["v=spf1 include:deep.example.net mx -all"]
        records["deep.example.net"] = ["v=spf1 ip4:192.0.2.1 -all"]
        report = lint(Snapshot("example.com", records))
        self.assertIn("SPF005", rule_ids(report))

    def test_recursive_include_at_limit_is_clean(self):
        records = clean_records()
        records["example.com"] = ["v=spf1 include:_spf.example.net " + " ".join(["a"] * 7) + " -all"]
        records["_spf.example.net"] = ["v=spf1 include:deep.example.net mx -all"]
        records["deep.example.net"] = ["v=spf1 ip4:192.0.2.1 -all"]
        report = lint(Snapshot("example.com", records))
        self.assertNotIn("SPF005", rule_ids(report))

    def test_include_cycle(self):
        records = clean_records()
        records["example.com"] = ["v=spf1 include:_spf.example.net -all"]
        records["_spf.example.net"] = ["v=spf1 include:example.com -all"]
        report = lint(Snapshot("example.com", records))
        self.assertIn("SPF009", rule_ids(report))

    def test_unresolved_include_note(self):
        records = clean_records()
        records["example.com"] = ["v=spf1 " + " ".join(["a"] * 10) + " include:missing.example.net -all"]
        report = lint(Snapshot("example.com", records))
        item = [f for f in report["findings"] if f["rule"] == "SPF005"][0]
        self.assertIn("at least 11", item["message"])
        self.assertIn("unresolved", item["message"])

    def test_missing_dmarc(self):
        records = clean_records()
        del records["_dmarc.example.com"]
        report = lint(Snapshot("example.com", records))
        self.assertIn("DMARC001", rule_ids(report))

    def test_inherited_dmarc_from_parent(self):
        records = {
            "sub.example.com": ["v=spf1 -all"],
            "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
            "mail._domainkey.sub.example.com": [GOOD_DKIM],
        }
        report = lint(Snapshot("sub.example.com", records))
        self.assertEqual(report["verdict"], "OK")
        self.assertEqual(rule_ids(report), ["DMARC002"])
        self.assertEqual(report["findings"][0]["severity"], "info")

    def test_enforcing_policy_without_spf_or_dkim(self):
        records = {"_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]}
        report = lint(Snapshot("example.com", records))
        found = rule_ids(report)
        self.assertIn("SPF001", found)
        self.assertIn("DMARC015", found)
        self.assertIn("DKIM001", found)

    def test_p_none_is_warn_not_fail(self):
        records = clean_records()
        records["_dmarc.example.com"] = ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"]
        report = lint(Snapshot("example.com", records))
        self.assertEqual(report["verdict"], "WARN")
        self.assertEqual(report["summary"]["warning"], 1)

    def test_missing_p_legacy_fails_bis_warns(self):
        records = clean_records()
        records["_dmarc.example.com"] = ["v=DMARC1; rua=mailto:dmarc@example.com"]
        legacy = lint(Snapshot("example.com", records), "legacy")
        self.assertEqual(legacy["verdict"], "FAIL")
        self.assertIn("DMARC004", rule_ids(legacy))
        bis = lint(Snapshot("example.com", records), "bis")
        self.assertEqual(bis["verdict"], "WARN")
        self.assertNotIn("DMARC005", rule_ids(bis))

    def test_bis_pct_warning(self):
        records = clean_records()
        records["_dmarc.example.com"] = ["v=DMARC1; p=reject; pct=50; rua=mailto:dmarc@example.com"]
        bis = lint(Snapshot("example.com", records), "bis")
        self.assertIn("DMARC007", rule_ids(bis))
        self.assertEqual(bis["verdict"], "WARN")

    def test_multiple_dmarc_records(self):
        records = clean_records()
        records["_dmarc.example.com"].append("v=DMARC1; p=none; rua=mailto:other@example.com")
        report = lint(Snapshot("example.com", records))
        self.assertIn("DMARC016", rule_ids(report))

    def test_dkim_absent_is_informational(self):
        records = clean_records()
        del records["mail._domainkey.example.com"]
        report = lint(Snapshot("example.com", records))
        self.assertEqual(report["verdict"], "OK")
        self.assertEqual(rule_ids(report), ["DKIM001"])

    def test_dkim_weak_key(self):
        records = clean_records()
        records["mail._domainkey.example.com"] = [f"v=DKIM1; k=rsa; p={rsa_key(512)}"]
        report = lint(Snapshot("example.com", records))
        self.assertEqual(report["verdict"], "FAIL")
        self.assertIn("DKIM006", rule_ids(report))

    def test_multiple_txt_at_selector(self):
        records = clean_records()
        records["mail._domainkey.example.com"].append(GOOD_DKIM)
        report = lint(Snapshot("example.com", records))
        self.assertIn("DKIM004", rule_ids(report))

    def test_dkim_errors_include_selector_evidence(self):
        records = clean_records()
        records["mail._domainkey.example.com"] = ["v=DKIM1; k=rsa; p="]
        report = lint(Snapshot("example.com", records))
        item = [f for f in report["findings"] if f["rule"] == "DKIM003"][0]
        self.assertIn("mail._domainkey.example.com", item["evidence"])

    def test_findings_sorted_errors_first(self):
        records = clean_records()
        records["_dmarc.example.com"] = ["v=DMARC1; p=none; zzz=1; rua=mailto:dmarc@example.com"]
        del records["mail._domainkey.example.com"]
        report = lint(Snapshot("example.com", records))
        severities = [f["severity"] for f in report["findings"]]
        rank = {"error": 0, "warning": 1, "info": 2}
        self.assertEqual(severities, sorted(severities, key=lambda s: rank[s]))
        self.assertEqual(severities[0], "warning")
        self.assertEqual(severities[-1], "info")

    def test_report_contains_rule_titles_and_references(self):
        report = lint(Snapshot("example.com", {"_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:d@example.com"]}))
        for finding in report["findings"]:
            self.assertIn(finding["rule"], RULES)
            self.assertEqual(finding["title"], RULES[finding["rule"]].title)
            self.assertTrue(finding["reference"].startswith("RFC"))

    def test_rules_catalog_is_consistent(self):
        catalog = rule_list()
        self.assertEqual(len(catalog), len(RULES))
        self.assertGreaterEqual(len(catalog), 50)
        ids = [rule.id for rule in catalog]
        self.assertEqual(ids, sorted(ids))
        areas = {rule.area for rule in catalog}
        self.assertEqual(areas, {"spf", "dmarc", "dkim"})
        for rule in catalog:
            self.assertTrue(rule.fix)

    def test_should_fail_thresholds(self):
        warn_report = lint(Snapshot("example.com", {**clean_records(), "_dmarc.example.com": ["v=DMARC1; p=none; rua=mailto:d@example.com"]}))
        self.assertEqual(warn_report["verdict"], "WARN")
        self.assertFalse(should_fail(warn_report, "error"))
        self.assertTrue(should_fail(warn_report, "warning"))
        self.assertTrue(should_fail(warn_report, "info"))
        self.assertFalse(should_fail(warn_report, "none"))
        ok_report = lint(Snapshot("example.com", clean_records()))
        self.assertFalse(should_fail(ok_report, "info"))
        with self.assertRaises(ValueError):
            should_fail(ok_report, "bogus")


if __name__ == "__main__":
    unittest.main()

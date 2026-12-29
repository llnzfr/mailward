import unittest

from mailward.dmarc import analyze_dmarc, is_dmarc_record, policy_of, split_tags, valid_mailto


def ids(findings):
    return [f[0] for f in findings]


def by_id(findings, rule):
    return [f for f in findings if f[0] == rule]


class DmarcHelpersTests(unittest.TestCase):
    def test_is_dmarc_record(self):
        self.assertTrue(is_dmarc_record("v=DMARC1; p=reject"))
        self.assertTrue(is_dmarc_record("p=reject; v=DMARC1"))
        self.assertFalse(is_dmarc_record("v=spf1 -all"))
        self.assertFalse(is_dmarc_record("v=DMARC2; p=none"))

    def test_split_tags(self):
        self.assertEqual(
            split_tags("v=DMARC1; p = reject ; rua=mailto:a@example.com;"),
            [("v", "DMARC1"), ("p", "reject"), ("rua", "mailto:a@example.com")],
        )
        self.assertEqual(split_tags("v=DMARC1; garbage"), [("v", "DMARC1"), ("garbage", None)])

    def test_valid_mailto(self):
        self.assertTrue(valid_mailto("mailto:dmarc@example.com"))
        self.assertTrue(valid_mailto("mailto:dmarc@example.com!10m"))
        self.assertFalse(valid_mailto("https://example.com/report"))
        self.assertFalse(valid_mailto("mailto:not-an-address"))
        self.assertFalse(valid_mailto("mailto:"))

    def test_policy_of(self):
        self.assertEqual(policy_of("v=DMARC1; p=reject", "bis"), "reject")
        self.assertEqual(policy_of("v=DMARC1; p=none", "legacy"), "none")
        self.assertEqual(policy_of("v=DMARC1; p=bogus", "bis"), None)
        self.assertEqual(policy_of("v=DMARC1; rua=mailto:a@example.com", "legacy"), None)
        self.assertEqual(policy_of("v=DMARC1; rua=mailto:a@example.com", "bis"), "none")


class DmarcRecordTests(unittest.TestCase):
    def test_clean_record(self):
        found = analyze_dmarc("v=DMARC1; p=reject; rua=mailto:dmarc@example.com; adkim=s; aspf=r; fo=1:d; rf=afrf; ri=3600")
        self.assertEqual(found, [])

    def test_valid_with_quarantine_and_pct_100_legacy(self):
        found = analyze_dmarc("v=DMARC1; p=quarantine; pct=100; rua=mailto:d@example.com", "legacy")
        self.assertEqual(found, [])

    def test_p_none_warns(self):
        found = analyze_dmarc("v=DMARC1; p=none; rua=mailto:d@example.com")
        self.assertEqual(ids(found), ["DMARC006"])

    def test_v_not_first(self):
        found = analyze_dmarc("p=reject; v=DMARC1; rua=mailto:d@example.com")
        self.assertIn("DMARC003", ids(found))

    def test_wrong_version_value(self):
        found = analyze_dmarc("v=dmarc1; p=reject; rua=mailto:d@example.com")
        self.assertIn("DMARC003", ids(found))

    def test_missing_p_legacy_is_error(self):
        found = analyze_dmarc("v=DMARC1; rua=mailto:d@example.com", "legacy")
        item = by_id(found, "DMARC004")[0]
        self.assertEqual(item[1], "error")
        self.assertNotIn("DMARC006", ids(found))

    def test_missing_p_bis_warns_and_defaults_to_none(self):
        found = analyze_dmarc("v=DMARC1; rua=mailto:d@example.com", "bis")
        self.assertEqual(by_id(found, "DMARC004")[0][1], "warning")
        self.assertIn("DMARC006", ids(found))

    def test_invalid_p_is_error(self):
        found = analyze_dmarc("v=DMARC1; p=block; rua=mailto:d@example.com")
        self.assertIn("DMARC005", ids(found))

    def test_legacy_pct_partial_is_warning(self):
        found = analyze_dmarc("v=DMARC1; p=reject; pct=50; rua=mailto:d@example.com", "legacy")
        self.assertEqual(by_id(found, "DMARC007")[0][1], "warning")

    def test_legacy_pct_invalid_values(self):
        for value in ("0", "101", "abc", "-1"):
            found = analyze_dmarc(f"v=DMARC1; p=reject; pct={value}; rua=mailto:d@example.com", "legacy")
            self.assertIn("DMARC008", ids(found), value)

    def test_bis_removes_pct(self):
        found = analyze_dmarc("v=DMARC1; p=reject; pct=100; rua=mailto:d@example.com", "bis")
        item = by_id(found, "DMARC007")[0]
        self.assertIn("RFC 9989", item[2])
        self.assertNotIn("DMARC008", ids(found))

    def test_sp_none_with_enforcing_policy(self):
        found = analyze_dmarc("v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com")
        self.assertIn("DMARC009", ids(found))

    def test_sp_none_with_p_none_is_fine(self):
        found = analyze_dmarc("v=DMARC1; p=none; sp=none; rua=mailto:d@example.com")
        self.assertNotIn("DMARC009", ids(found))

    def test_invalid_sp(self):
        found = analyze_dmarc("v=DMARC1; p=reject; sp=drop; rua=mailto:d@example.com")
        self.assertIn("DMARC017", ids(found))

    def test_missing_rua_warns(self):
        found = analyze_dmarc("v=DMARC1; p=reject")
        self.assertIn("DMARC010", ids(found))

    def test_duplicate_tag(self):
        found = analyze_dmarc("v=DMARC1; p=reject; p=none; rua=mailto:d@example.com")
        self.assertIn("DMARC011", ids(found))

    def test_unknown_tag(self):
        found = analyze_dmarc("v=DMARC1; p=reject; zzz=1; rua=mailto:d@example.com")
        self.assertIn("DMARC012", ids(found))

    def test_np_is_known_only_in_bis(self):
        record = "v=DMARC1; p=reject; np=reject; rua=mailto:d@example.com"
        self.assertEqual(analyze_dmarc(record, "bis"), [])
        self.assertIn("DMARC012", ids(analyze_dmarc(record, "legacy")))

    def test_invalid_np(self):
        found = analyze_dmarc("v=DMARC1; p=reject; np=bogus; rua=mailto:d@example.com", "bis")
        self.assertIn("DMARC019", ids(found))

    def test_psd_values(self):
        for value in ("y", "n", "u"):
            record = f"v=DMARC1; p=reject; psd={value}; rua=mailto:d@example.com"
            self.assertEqual(analyze_dmarc(record, "bis"), [])
        found = analyze_dmarc("v=DMARC1; p=reject; psd=x; rua=mailto:d@example.com", "bis")
        self.assertIn("DMARC020", ids(found))

    def test_t_flag(self):
        self.assertEqual(analyze_dmarc("v=DMARC1; p=reject; t=y; rua=mailto:d@example.com", "bis"), [])
        found = analyze_dmarc("v=DMARC1; p=reject; t=x; rua=mailto:d@example.com", "bis")
        self.assertIn("DMARC021", ids(found))

    def test_invalid_alignment(self):
        found = analyze_dmarc("v=DMARC1; p=reject; adkim=q; rua=mailto:d@example.com")
        self.assertIn("DMARC018", ids(found))

    def test_fo_and_rf_validation(self):
        self.assertNotIn("DMARC023", ids(analyze_dmarc("v=DMARC1; p=reject; fo=0:1:d:s; rua=mailto:d@example.com")))
        self.assertIn("DMARC023", ids(analyze_dmarc("v=DMARC1; p=reject; fo=z; rua=mailto:d@example.com")))
        self.assertIn("DMARC023", ids(analyze_dmarc("v=DMARC1; p=reject; fo=0:0; rua=mailto:d@example.com")))
        self.assertIn("DMARC023", ids(analyze_dmarc("v=DMARC1; p=reject; rf=smtp; rua=mailto:d@example.com")))

    def test_ri_validation(self):
        self.assertNotIn("DMARC024", ids(analyze_dmarc("v=DMARC1; p=reject; ri=86400; rua=mailto:d@example.com")))
        found = analyze_dmarc("v=DMARC1; p=reject; ri=0; rua=mailto:d@example.com")
        self.assertIn("DMARC024", ids(found))

    def test_malformed_reporting_uris(self):
        found = analyze_dmarc("v=DMARC1; p=reject; rua=mailto:d@example.com,https://example.com/r")
        self.assertIn("DMARC013", ids(found))
        found = analyze_dmarc("v=DMARC1; p=reject; rua=mailto:d@example.com!10m")
        self.assertNotIn("DMARC013", ids(found))

    def test_ruf_warns(self):
        found = analyze_dmarc("v=DMARC1; p=reject; rua=mailto:d@example.com; ruf=mailto:f@example.com")
        self.assertIn("DMARC014", ids(found))

    def test_malformed_chunk(self):
        found = analyze_dmarc("v=DMARC1; p=reject; rua=mailto:d@example.com; oops")
        self.assertIn("DMARC022", ids(found))


if __name__ == "__main__":
    unittest.main()

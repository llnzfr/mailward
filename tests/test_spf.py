import unittest

from mailward.spf import count_lookups, parse_spf, static_checks, valid_domain_spec


def rules(findings):
    return [item[0] for item in findings]


class SpfParseTests(unittest.TestCase):
    def test_simple_valid_record(self):
        parsed = parse_spf("v=spf1 ip4:192.0.2.0/24 include:_spf.example.net -all")
        self.assertEqual(parsed.problems, [])
        self.assertEqual([t.name for t in parsed.terms], ["ip4", "include", "all"])
        self.assertEqual(parsed.terms[0].argument, "192.0.2.0/24")
        self.assertEqual(parsed.terms[0].qualifier, "+")
        self.assertEqual(parsed.terms[2].qualifier, "-")
        self.assertTrue(parsed.has_all)
        self.assertEqual(static_checks(parsed), [])

    def test_version_is_case_insensitive(self):
        parsed = parse_spf("V=SPF1 -all")
        self.assertEqual(parsed.problems, [])
        self.assertEqual(rules(static_checks(parsed)), [])

    def test_wrong_version(self):
        parsed = parse_spf("ip4:192.0.2.1 -all")
        self.assertIn("SPF003", rules([(p[0], p[1], p[2], "") for p in parsed.problems]))

    def test_empty_record(self):
        parsed = parse_spf("   ")
        self.assertEqual(parsed.problems[0][0], "SPF003")

    def test_unknown_mechanism(self):
        parsed = parse_spf("v=spf1 frobnicate:example.com -all")
        self.assertIn("SPF004", [p[0] for p in parsed.problems])

    def test_qualifier_only_term(self):
        parsed = parse_spf("v=spf1 - -all")
        self.assertIn("SPF004", [p[0] for p in parsed.problems])

    def test_invalid_ip4(self):
        parsed = parse_spf("v=spf1 ip4:300.1.1.1 -all")
        self.assertIn("SPF012", [p[0] for p in parsed.problems])

    def test_ip4_without_cidr(self):
        parsed = parse_spf("v=spf1 ip4:192.0.2.10 -all")
        self.assertEqual(parsed.problems, [])

    def test_valid_ip6(self):
        parsed = parse_spf("v=spf1 ip6:2001:db8::/32 -all")
        self.assertEqual(parsed.problems, [])

    def test_invalid_ip6(self):
        parsed = parse_spf("v=spf1 ip6:2001:db8:::zz -all")
        self.assertIn("SPF012", [p[0] for p in parsed.problems])

    def test_ip6_without_argument(self):
        parsed = parse_spf("v=spf1 ip6 -all")
        self.assertIn("SPF012", [p[0] for p in parsed.problems])

    def test_include_needs_target(self):
        parsed = parse_spf("v=spf1 include -all")
        self.assertIn("SPF012", [p[0] for p in parsed.problems])

    def test_include_invalid_target(self):
        parsed = parse_spf("v=spf1 include:bad@target -all")
        self.assertIn("SPF012", [p[0] for p in parsed.problems])

    def test_include_with_macro(self):
        parsed = parse_spf("v=spf1 include:%{d}.spf.example -all")
        self.assertEqual(parsed.problems, [])

    def test_unbalanced_macro(self):
        parsed = parse_spf("v=spf1 include:%{d.spf.example -all")
        self.assertIn("SPF012", [p[0] for p in parsed.problems])

    def test_a_mx_ptr_cidr_suffixes(self):
        parsed = parse_spf("v=spf1 a:host.example/24 mx//64 mx:mail.example ptr:ptr.example/24 -all")
        self.assertEqual(parsed.problems, [])
        self.assertEqual([(t.name, t.argument) for t in parsed.terms[:4]], [
            ("a", "host.example"),
            ("mx", None),
            ("mx", "mail.example"),
            ("ptr", "ptr.example"),
        ])
        self.assertEqual(sum(1 for t in parsed.terms if t.lookup), 4)

    def test_exists_lookup(self):
        parsed = parse_spf("v=spf1 exists:%{i}.check.example -all")
        self.assertTrue(parsed.terms[0].lookup)

    def test_all_with_argument_is_invalid(self):
        parsed = parse_spf("v=spf1 all:yes -all")
        self.assertIn("SPF012", [p[0] for p in parsed.problems])

    def test_unknown_modifier_is_ignored(self):
        parsed = parse_spf("v=spf1 foo=bar -all")
        self.assertEqual(parsed.problems, [])
        self.assertEqual(static_checks(parsed), [])

    def test_redirect_and_exp_modifiers(self):
        parsed = parse_spf("v=spf1 redirect=_spf.example.com exp=why.example.com")
        self.assertEqual(parsed.problems, [])
        self.assertEqual(parsed.redirect, "_spf.example.com")

    def test_invalid_redirect_target(self):
        parsed = parse_spf("v=spf1 redirect=bad..example.com")
        self.assertIn("SPF012", [p[0] for p in parsed.problems])

    def test_empty_exp_target(self):
        parsed = parse_spf("v=spf1 exp= -all")
        self.assertIn("SPF012", [p[0] for p in parsed.problems])

    def test_valid_domain_spec_direct(self):
        self.assertTrue(valid_domain_spec("mail.example.com"))
        self.assertTrue(valid_domain_spec("%{ir}.%{v}._spf.example.com"))
        self.assertFalse(valid_domain_spec(""))
        self.assertFalse(valid_domain_spec(".example.com"))
        self.assertFalse(valid_domain_spec("example.com."))
        self.assertFalse(valid_domain_spec("a b.example.com"))


class SpfStaticTests(unittest.TestCase):
    def check(self, record):
        return static_checks(parse_spf(record))

    def test_plus_all_is_error(self):
        found = self.check("v=spf1 +all")
        self.assertEqual(found[0][0], "SPF007")
        self.assertEqual(found[0][1], "error")

    def test_bare_all_is_plus_all(self):
        found = self.check("v=spf1 ~all")
        self.assertEqual(found, [])
        found = self.check("v=spf1 all")
        self.assertEqual(found[0][0], "SPF007")
        self.assertEqual(found[0][1], "error")

    def test_question_all_is_warning(self):
        found = self.check("v=spf1 ?all")
        self.assertEqual(found[0][0], "SPF007")
        self.assertEqual(found[0][1], "warning")

    def test_softfail_and_fail_are_fine(self):
        self.assertEqual(self.check("v=spf1 ip4:192.0.2.1 ~all"), [])
        self.assertEqual(self.check("v=spf1 ip4:192.0.2.1 -all"), [])

    def test_ptr_is_deprecated_warning(self):
        found = self.check("v=spf1 ptr -all")
        self.assertEqual([f[0] for f in found], ["SPF006"])
        self.assertEqual(found[0][1], "warning")

    def test_unreachable_after_all(self):
        found = self.check("v=spf1 -all ip4:192.0.2.1 a mx")
        item = [f for f in found if f[0] == "SPF008"]
        self.assertEqual(len(item), 1)
        self.assertIn("3 term", item[0][2])

    def test_redirect_with_all_is_unreachable(self):
        found = self.check("v=spf1 -all redirect=_spf.example.com")
        self.assertIn("SPF015", [f[0] for f in found])

    def test_duplicate_redirect(self):
        found = self.check("v=spf1 redirect=a.example.com redirect=b.example.com")
        self.assertIn("SPF010", [f[0] for f in found])

    def test_duplicate_exp(self):
        found = self.check("v=spf1 -all exp=a.example.com exp=b.example.com")
        self.assertIn("SPF010", [f[0] for f in found])

    def test_duplicate_include(self):
        found = self.check("v=spf1 include:a.example.com include:a.example.com -all")
        self.assertIn("SPF013", [f[0] for f in found])

    def test_no_all_no_redirect(self):
        found = self.check("v=spf1 ip4:192.0.2.1")
        self.assertIn("SPF014", [f[0] for f in found])

    def test_redirect_only_has_no_neutral_warning(self):
        found = self.check("v=spf1 redirect=_spf.example.com")
        self.assertEqual(found, [])

    def test_long_record_warns(self):
        record = "v=spf1 " + " ".join(f"ip4:192.0.2.{i}" for i in range(60)) + " -all"
        self.assertGreater(len(record), 512)
        found = self.check(record)
        self.assertIn("SPF011", [f[0] for f in found])


class SpfLookupCountTests(unittest.TestCase):
    def test_direct_lookups(self):
        records = {"example.com": "v=spf1 a mx ip4:192.0.2.1 -all"}
        total, cycles, unresolved = count_lookups("example.com", records.get)
        self.assertEqual((total, cycles, unresolved), (2, [], False))

    def test_ten_is_allowed_eleven_is_not(self):
        ten = "v=spf1 " + " ".join(["a"] * 10) + " -all"
        eleven = "v=spf1 " + " ".join(["a"] * 11) + " -all"
        records = {"example.com": ten}
        self.assertEqual(count_lookups("example.com", records.get)[0], 10)
        records["example.com"] = eleven
        self.assertEqual(count_lookups("example.com", records.get)[0], 11)

    def test_include_adds_child_lookups(self):
        records = {
            "example.com": "v=spf1 include:_spf.example.net a mx -all",
            "_spf.example.net": "v=spf1 ip4:192.0.2.0/24 -all",
        }
        total, _, unresolved = count_lookups("example.com", records.get)
        self.assertEqual((total, unresolved), (3, False))

    def test_recursive_include_chain(self):
        records = {
            "example.com": "v=spf1 include:a.example.com " + " ".join(["a"] * 8) + " -all",
            "a.example.com": "v=spf1 include:b.example.com mx -all",
            "b.example.com": "v=spf1 ip4:192.0.2.1 -all",
        }
        total, cycles, unresolved = count_lookups("example.com", records.get)
        self.assertEqual(total, 1 + 8 + 1 + 1)
        self.assertEqual((cycles, unresolved), ([], False))

    def test_unresolved_include_is_lower_bound(self):
        records = {"example.com": "v=spf1 include:missing.example.net -all"}
        total, cycles, unresolved = count_lookups("example.com", records.get)
        self.assertEqual((total, cycles, unresolved), (1, [], True))

    def test_redirect_counts_as_lookup_and_is_followed(self):
        records = {
            "example.com": "v=spf1 redirect=_spf.example.com",
            "_spf.example.com": "v=spf1 a mx -all",
        }
        total, _, unresolved = count_lookups("example.com", records.get)
        self.assertEqual((total, unresolved), (3, False))

    def test_cycle_is_detected(self):
        records = {
            "a.example.com": "v=spf1 include:b.example.com -all",
            "b.example.com": "v=spf1 include:a.example.com -all",
        }
        total, cycles, _ = count_lookups("a.example.com", records.get)
        self.assertEqual(total, 2)
        self.assertEqual(cycles, ["a.example.com"])

    def test_self_include_cycle(self):
        records = {"a.example.com": "v=spf1 include:a.example.com -all"}
        _, cycles, _ = count_lookups("a.example.com", records.get)
        self.assertEqual(cycles, ["a.example.com"])

    def test_macro_target_is_unresolved(self):
        records = {"example.com": "v=spf1 include:%{d}.spf.example -all"}
        total, _, unresolved = count_lookups("example.com", records.get)
        self.assertEqual((total, unresolved), (1, True))


if __name__ == "__main__":
    unittest.main()

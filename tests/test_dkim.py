import base64
import unittest

from mailward.dkim import analyze_dkim, is_dkim_record, rsa_key_bits_from_spki


def der_length(length):
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def tlv(tag, content):
    return bytes([tag]) + der_length(len(content)) + content


def make_spki(bits):
    modulus = (1 << (bits - 1)) | 1
    number = tlv(0x02, b"\x00" + modulus.to_bytes((bits + 7) // 8, "big"))
    exponent = tlv(0x02, b"\x01\x00\x01")
    rsa_sequence = tlv(0x30, number + exponent)
    algorithm = tlv(0x30, tlv(0x06, bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])) + tlv(0x05, b""))
    bit_string = tlv(0x03, b"\x00" + rsa_sequence)
    return tlv(0x30, algorithm + bit_string)


def b64_key(bits):
    return base64.b64encode(make_spki(bits)).decode("ascii")


def ids(findings):
    return [f[0] for f in findings]


def by_id(findings, rule):
    return [f for f in findings if f[0] == rule]


class DerParsingTests(unittest.TestCase):
    def test_rsa_bit_lengths(self):
        for bits in (512, 1024, 2048, 4096):
            self.assertEqual(rsa_key_bits_from_spki(make_spki(bits)), bits)

    def test_rejects_garbage(self):
        self.assertIsNone(rsa_key_bits_from_spki(b"hello world"))
        self.assertIsNone(rsa_key_bits_from_spki(b""))
        self.assertIsNone(rsa_key_bits_from_spki(make_spki(2048)[:-10]))

    def test_rejects_non_rsa_oids(self):
        wrong = make_spki(2048).replace(bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]), bytes([0x2A, 0x03, 0x04]))
        self.assertIsNone(rsa_key_bits_from_spki(wrong))


class DkimRecordTests(unittest.TestCase):
    def test_is_dkim_record(self):
        self.assertTrue(is_dkim_record("v=DKIM1; k=rsa; p=AAAA"))
        self.assertTrue(is_dkim_record("k=rsa; p=AAAA"))
        self.assertFalse(is_dkim_record("some verification text"))

    def test_clean_2048_key(self):
        found = analyze_dkim(f"v=DKIM1; k=rsa; p={b64_key(2048)}")
        self.assertEqual(found, [])

    def test_1024_key_warns(self):
        found = analyze_dkim(f"v=DKIM1; k=rsa; p={b64_key(1024)}")
        self.assertEqual(ids(found), ["DKIM006"])
        self.assertEqual(found[0][1], "warning")

    def test_512_key_is_error(self):
        found = analyze_dkim(f"v=DKIM1; k=rsa; p={b64_key(512)}")
        self.assertEqual(found[0][1], "error")

    def test_default_key_type_is_rsa(self):
        found = analyze_dkim(f"v=DKIM1; p={b64_key(2048)}")
        self.assertEqual(found, [])

    def test_empty_p_is_revoked(self):
        found = analyze_dkim("v=DKIM1; k=rsa; p=")
        self.assertEqual(ids(found), ["DKIM003"])

    def test_missing_p(self):
        found = analyze_dkim("v=DKIM1; k=rsa")
        self.assertEqual(ids(found), ["DKIM003"])

    def test_v_must_be_first(self):
        found = analyze_dkim(f"k=rsa; v=DKIM1; p={b64_key(2048)}")
        self.assertIn("DKIM002", ids(found))

    def test_v_wrong_value(self):
        found = analyze_dkim(f"v=DKIM2; p={b64_key(2048)}")
        self.assertIn("DKIM002", ids(found))

    def test_invalid_base64(self):
        found = analyze_dkim("v=DKIM1; p=!!!not-base64!!!")
        self.assertEqual(ids(found), ["DKIM009"])

    def test_der_garbage(self):
        junk = base64.b64encode(b"not a der key").decode("ascii")
        found = analyze_dkim(f"v=DKIM1; k=rsa; p={junk}")
        self.assertEqual(ids(found), ["DKIM010"])

    def test_unsupported_key_type(self):
        found = analyze_dkim("v=DKIM1; k=dsa; p=AAAA")
        self.assertEqual(ids(found), ["DKIM005"])

    def test_sha1_in_h(self):
        found = analyze_dkim(f"v=DKIM1; h=sha1:sha256; p={b64_key(2048)}")
        self.assertIn("DKIM007", ids(found))
        found = analyze_dkim(f"v=DKIM1; h=sha256; p={b64_key(2048)}")
        self.assertNotIn("DKIM007", ids(found))

    def test_testing_flag(self):
        found = analyze_dkim(f"v=DKIM1; t=y; p={b64_key(2048)}")
        self.assertEqual(ids(found), ["DKIM008"])
        found = analyze_dkim(f"v=DKIM1; t=s; p={b64_key(2048)}")
        self.assertEqual(found, [])

    def test_granularity_is_obsolete(self):
        found = analyze_dkim(f"v=DKIM1; g=*; p={b64_key(2048)}")
        self.assertEqual(ids(found), ["DKIM012"])

    def test_service_type(self):
        found = analyze_dkim(f"v=DKIM1; s=other; p={b64_key(2048)}")
        self.assertEqual(ids(found), ["DKIM013"])
        self.assertEqual(analyze_dkim(f"v=DKIM1; s=email; p={b64_key(2048)}"), [])
        self.assertEqual(analyze_dkim(f"v=DKIM1; s=*; p={b64_key(2048)}"), [])

    def test_ed25519_key_length(self):
        good = base64.b64encode(bytes(range(32))).decode("ascii")
        short = base64.b64encode(b"short").decode("ascii")
        self.assertEqual(analyze_dkim(f"v=DKIM1; k=ed25519; p={good}"), [])
        found = analyze_dkim(f"v=DKIM1; k=ed25519; p={short}")
        self.assertEqual(ids(found), ["DKIM011"])

    def test_multiline_p_value_is_accepted(self):
        key = b64_key(2048)
        folded = " ".join(key[i:i + 40] for i in range(0, len(key), 40))
        self.assertEqual(analyze_dkim(f"v=DKIM1; k=rsa; p={folded}"), [])

    def test_malformed_tag(self):
        found = analyze_dkim(f"v=DKIM1; garbage; p={b64_key(2048)}")
        self.assertIn("DKIM014", ids(found))

    def test_duplicate_tag(self):
        found = analyze_dkim(f"v=DKIM1; k=rsa; k=ed25519; p={b64_key(2048)}")
        self.assertIn("DKIM014", ids(found))


if __name__ == "__main__":
    unittest.main()

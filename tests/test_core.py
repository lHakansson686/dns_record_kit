"""Tests for dns_record_kit.core.

Run with: PYTHONPATH=src python -m unittest discover -s tests
"""

import unittest

from dns_record_kit import (
    RecordType,
    ValidationError,
    validate,
    validate_a,
    validate_aaaa,
    validate_cname,
    validate_mx,
    validate_soa,
    validate_srv,
    validate_txt,
)


class TestA(unittest.TestCase):
    def test_valid(self):
        validate_a("192.0.2.1")
        validate_a("0.0.0.0")
        validate_a("255.255.255.255")

    def test_rejects_out_of_range_octet(self):
        with self.assertRaises(ValidationError):
            validate_a("256.0.0.1")

    def test_rejects_leading_zero(self):
        # ipaddress treats 010.0.0.1 as invalid, which is what we want.
        with self.assertRaises(ValidationError):
            validate_a("010.0.0.1")

    def test_rejects_ipv6(self):
        with self.assertRaises(ValidationError):
            validate_a("2001:db8::1")

    def test_rejects_non_string(self):
        with self.assertRaises(ValidationError):
            validate_a(1234)  # type: ignore[arg-type]


class TestAAAA(unittest.TestCase):
    def test_valid(self):
        validate_aaaa("2001:db8::1")
        validate_aaaa("::1")
        validate_aaaa("2001:0db8:0000:0000:0000:0000:0000:0001")

    def test_rejects_ipv4(self):
        with self.assertRaises(ValidationError):
            validate_aaaa("192.0.2.1")

    def test_rejects_zone_id(self):
        with self.assertRaises(ValidationError):
            validate_aaaa("fe80::1%eth0")


class TestMX(unittest.TestCase):
    def test_valid(self):
        validate_mx(10, "mail.example.net")
        validate_mx(0, "mail.example.net.")

    def test_null_mx(self):
        # RFC 7505: a single dot means no mail service.
        validate_mx(0, ".")

    def test_rejects_negative_preference(self):
        with self.assertRaises(ValidationError):
            validate_mx(-1, "mail.example.net")

    def test_rejects_preference_too_large(self):
        with self.assertRaises(ValidationError):
            validate_mx(65536, "mail.example.net")

    def test_rejects_empty_exchange(self):
        with self.assertRaises(ValidationError):
            validate_mx(10, "")

    def test_rejects_bad_label(self):
        with self.assertRaises(ValidationError):
            validate_mx(10, "-bad.example.net")


class TestTXT(unittest.TestCase):
    def test_valid_single_chunk(self):
        validate_txt(["v=spf1 -all"])

    def test_valid_multiple_chunks(self):
        validate_txt(["first", "second"])

    def test_valid_255_byte_chunk(self):
        validate_txt(["a" * 255])

    def test_rejects_256_byte_chunk(self):
        with self.assertRaises(ValidationError):
            validate_txt(["a" * 256])

    def test_rejects_empty_list(self):
        with self.assertRaises(ValidationError):
            validate_txt([])

    def test_rejects_control_character(self):
        with self.assertRaises(ValidationError):
            validate_txt(["bad\x00value"])

    def test_rejects_non_list(self):
        with self.assertRaises(ValidationError):
            validate_txt("not a list")  # type: ignore[arg-type]


class TestSRV(unittest.TestCase):
    def test_valid(self):
        validate_srv(10, 60, 5060, "sip.example.net")

    def test_target_dot(self):
        validate_srv(0, 0, 0, ".")

    def test_rejects_port_too_large(self):
        with self.assertRaises(ValidationError):
            validate_srv(0, 0, 65536, "sip.example.net")

    def test_rejects_negative_weight(self):
        with self.assertRaises(ValidationError):
            validate_srv(0, -1, 5060, "sip.example.net")

    def test_rejects_bad_target(self):
        with self.assertRaises(ValidationError):
            validate_srv(0, 0, 5060, "bad..name")


class TestCNAME(unittest.TestCase):
    def test_valid(self):
        validate_cname("target.example.net")
        validate_cname("target.example.net.")

    def test_rejects_empty(self):
        with self.assertRaises(ValidationError):
            validate_cname("")

    def test_rejects_root_alone(self):
        with self.assertRaises(ValidationError):
            validate_cname(".")


class TestSOA(unittest.TestCase):
    def test_valid(self):
        validate_soa(
            "ns1.example.net",
            "hostmaster.example.net",
            2024010101,
            7200,
            3600,
            1209600,
            3600,
        )

    def test_rejects_negative_serial(self):
        with self.assertRaises(ValidationError):
            validate_soa("ns1.example.net", "hostmaster.example.net", -1, 1, 1, 1, 1)

    def test_rejects_serial_too_large(self):
        with self.assertRaises(ValidationError):
            validate_soa(
                "ns1.example.net",
                "hostmaster.example.net",
                4294967296,
                1,
                1,
                1,
                1,
            )

    def test_rejects_bad_mname(self):
        with self.assertRaises(ValidationError):
            validate_soa("", "hostmaster.example.net", 1, 1, 1, 1, 1)


class TestDispatch(unittest.TestCase):
    def test_dispatch_a(self):
        validate(RecordType.A, "192.0.2.1")

    def test_dispatch_aaaa(self):
        validate(RecordType.AAAA, "2001:db8::1")

    def test_dispatch_mx(self):
        validate(RecordType.MX, 10, "mail.example.net")

    def test_dispatch_txt(self):
        validate(RecordType.TXT, ["hello"])

    def test_dispatch_srv(self):
        validate(RecordType.SRV, 1, 2, 3, "sip.example.net")

    def test_dispatch_cname(self):
        validate(RecordType.CNAME, "target.example.net")

    def test_dispatch_soa(self):
        validate(RecordType.SOA, "ns1.example.net", "hostmaster.example.net", 1, 2, 3, 4, 5)

    def test_dispatch_rejects_string_type(self):
        with self.assertRaises(ValidationError):
            validate("A", "192.0.2.1")  # type: ignore[arg-type]

    def test_dispatch_wrong_arity(self):
        with self.assertRaises(ValidationError):
            validate(RecordType.A, "192.0.2.1", "extra")

    def test_dispatch_propagates_validation_error(self):
        with self.assertRaises(ValidationError):
            validate(RecordType.A, "not-an-ip")


if __name__ == "__main__":
    unittest.main()

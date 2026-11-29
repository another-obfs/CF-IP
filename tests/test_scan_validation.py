import unittest

from scan_validation import validate_port_ranges, validate_rate


class ScanValidationTests(unittest.TestCase):
    def test_valid_ports(self):
        self.assertEqual(validate_port_ranges("80,443,8000-8080"), "80,443,8000-8080")

    def test_invalid_ports(self):
        for value in ("", "abc", "0", "65536", "100-80", "80-90-100"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_port_ranges(value)

    def test_rate_must_be_positive_integer(self):
        self.assertEqual(validate_rate("10000"), 10000)
        for value in ("0", "-1", "fast"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_rate(value)


if __name__ == "__main__":
    unittest.main()

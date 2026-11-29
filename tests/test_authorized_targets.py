import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from authorized_targets import read_scope, require_endpoints, require_speedtest_url
from grouped_speedtest import run_grouped_speedtest


class AuthorizedTargetsTests(unittest.TestCase):
    def test_rejects_empty_scope_and_cidr_with_host_bits(self):
        for lines in (["", "# nothing"], ["192.0.2.10/24"]):
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                read_scope(lines)

    def test_rejects_outside_scope_invalid_port_and_unsupported_family(self):
        scope = read_scope(["# fixture", "192.0.2.0/24", "2001:db8::/32"])
        require_endpoints([("192.0.2.10", "443")], scope)
        for endpoint in (("198.51.100.10", "443"), ("192.0.2.10", "65536"), ("2001:db8::1", "443")):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                require_endpoints([endpoint], scope)

    def test_url_requires_https_and_rejects_credentials(self):
        safe = "https://example.test/test?a=1&b=2"
        self.assertEqual(require_speedtest_url(safe), safe)
        for url in ("", "http://example.test", "https://u:p@example.test", "https://example.test:0"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                require_speedtest_url(url)

    def test_group_runner_declines_outside_scope_or_cancel_before_process_or_write(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "targets.txt"
            output = Path(folder) / "08.txt"
            source.write_text("192.0.2.10:443\n", encoding="utf-8")
            output.write_text("previous output", encoding="utf-8")
            with patch("grouped_speedtest.run_cloudflarest_group") as child:
                with self.assertRaises(ValueError):
                    run_grouped_speedtest(
                        source, output, "https://example.test",
                        authorized_scope=read_scope(["198.51.100.0/24"]),
                    )
                with self.assertRaises(InterruptedError):
                    run_grouped_speedtest(
                        source, output, "https://example.test",
                        authorized_scope=read_scope(["192.0.2.0/24"]), should_stop=lambda: True,
                    )
                child.assert_not_called()
            self.assertEqual(output.read_text(encoding="utf-8"), "previous output")

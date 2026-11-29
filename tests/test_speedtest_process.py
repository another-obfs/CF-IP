import sys
import tempfile
import time
import unittest
from pathlib import Path

import speedtest_process


class SpeedtestProcessTests(unittest.TestCase):
    def test_command_preserves_empty_output_and_url_with_ampersand(self):
        url = "https://example.com/test?a=1&b=2"
        command = speedtest_process.build_cloudflarest_command("192.0.2.1", 443, url)
        self.assertEqual(command[command.index("-url") + 1], url)
        self.assertEqual(command[command.index("-o") + 1], "")
        self.assertEqual(command[command.index("-tl") + 1], "6000")

    def test_timeout_kills_local_test_process(self):
        original = speedtest_process.build_cloudflarest_command
        speedtest_process.build_cloudflarest_command = lambda *args: [
            sys.executable, "-c", "import time; time.sleep(30)"
        ]
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                output = Path(temp_dir) / "output.txt"
                started = time.monotonic()
                speedtest_process.run_cloudflarest("192.0.2.1:443", output, "unused", timeout=0.1)
                self.assertLess(time.monotonic() - started, 5)
                self.assertEqual(len(speedtest_process._ACTIVE_PROCESSES), 0)
        finally:
            speedtest_process.build_cloudflarest_command = original


if __name__ == "__main__":
    unittest.main()

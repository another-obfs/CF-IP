import csv
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from authorized_targets import read_scope
from grouped_speedtest import group_ip_ports, read_cloudflarest_csv, run_grouped_speedtest
from speedtest_process import build_cloudflarest_group_command


class GroupedSpeedtestTests(unittest.TestCase):
    def test_groups_are_sorted_and_deduplicated(self):
        groups = group_ip_ports([
            "198.51.100.2:8443", "192.0.2.1:443", "",
            "198.51.100.2:8443", "192.0.2.2:443",
        ])
        self.assertEqual(list(groups), ["443", "8443"])
        self.assertEqual(groups["443"], ["192.0.2.1", "192.0.2.2"])

    def test_reads_structured_csv_and_keeps_whole_tens(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "result.csv"
            with path.open("w", encoding="utf-8", newline="") as file:
                writer = csv.writer(file)
                writer.writerow(["IP 地址", "已发送", "已接收", "丢包率", "平均延迟", "下载速度 (MB/s)"])
                writer.writerow(["192.0.2.1", 4, 4, "0.00", "20.00", "10.00"])
                writer.writerow(["192.0.2.2", 4, 4, "0.00", "30.00", "0.00"])
            self.assertEqual(read_cloudflarest_csv(path, 443), [
                ["192.0.2.1", "4", "4", "0.00", "20.00", "10.00", "443"]
            ])

    def test_group_command_and_offline_pipeline(self):
        command = build_cloudflarest_group_command("ip list.txt", 443, "https://example.com/?a=1&b=2", "out.csv")
        self.assertEqual(command[command.index("-f") + 1], "ip list.txt")
        self.assertEqual(command[command.index("-o") + 1], "out.csv")
        self.assertEqual(command[command.index("-url") + 1], "https://example.com/?a=1&b=2")

        def fake_run(ip_file, port, url, csv_file, log_file, **kwargs):
            Path(log_file).write_bytes(f"端口 {port} 测试".encode("gbk"))
            if port == "443":
                return 0
            with Path(csv_file).open("w", encoding="utf-8", newline="") as file:
                writer = csv.writer(file)
                writer.writerow(["IP 地址", "已发送", "已接收", "丢包率", "平均延迟", "下载速度 (MB/s)"])
                writer.writerow([f"192.0.2.{int(port) % 100}", 4, 4, "0.00", "20.00", "10.00"])
            return 0

        with tempfile.TemporaryDirectory() as temp_dir:
            input_file = Path(temp_dir) / "input.txt"
            output_file = Path(temp_dir) / "output.txt"
            input_file.write_text("192.0.2.1:443\n192.0.2.2:8443\n", encoding="utf-8")
            with patch("grouped_speedtest.run_cloudflarest_group", side_effect=fake_run):
                scope = read_scope(["192.0.2.0/24"])
                results = run_grouped_speedtest(
                    input_file, output_file, "https://example.com",
                    authorized_scope=scope, progress=lambda text: None,
                )
            self.assertEqual(len(results), 1)
            self.assertEqual([row[-1] for row in results], ["8443"])
            self.assertIn("端口 443 测试", output_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()


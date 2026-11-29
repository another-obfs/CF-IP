import contextlib
import csv
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import filter as result_filter
from result_export import RESULT_DIR, atomic_text_output, has_positive_speed, normalize_result_filename
from xml_to_csv_parser_updated_no_duplicates import convert_xml, main as convert_main


def xml_with_endpoint(ip, port):
    return (
        f'<nmaprun><host><address addr="{ip}"/><ports><port portid="{port}"/>'
        '</ports></host></nmaprun>'
    )


class OfflineResultsTests(unittest.TestCase):
    def test_directory_merges_and_deduplicates_xml_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, ip, port in (
                ("a.xml", "192.0.2.2", 443), ("b.XML", "192.0.2.1", 80),
                ("c.xml", "192.0.2.2", 443), ("d.xml", "2001:db8::1", 443),
            ):
                (root / name).write_text(xml_with_endpoint(ip, port), encoding="utf-8")
            output = root / "results.csv"
            self.assertEqual(convert_xml(root, output), 3)
            with output.open(encoding="gbk", newline="") as file:
                self.assertEqual(list(csv.reader(file)), [
                    ["IP 地址", "端口号"], ["192.0.2.1", "80"],
                    ["192.0.2.2", "443"], ["2001:db8::1", "443"],
                ])

    def test_bad_xml_leaves_output_unchanged_and_reports_filename(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "good.xml").write_text(xml_with_endpoint("192.0.2.1", 443), encoding="utf-8")
            (root / "bad.xml").write_text(xml_with_endpoint("192.0.2.2", 65536), encoding="utf-8")
            output = root / "results.csv"
            output.write_bytes(b"older output")
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                self.assertEqual(convert_main([str(root), str(output)]), 1)
            self.assertIn("bad.xml", errors.getvalue())
            self.assertIn("65536", errors.getvalue())
            self.assertEqual(output.read_bytes(), b"older output")

    def test_input_xml_cannot_be_replaced_by_csv(self):
        with tempfile.TemporaryDirectory() as temporary:
            xml_file = Path(temporary) / "input.xml"
            xml_file.write_text(xml_with_endpoint("192.0.2.1", 443), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "不能覆盖输入"):
                convert_xml(xml_file, xml_file)
            self.assertIn("<nmaprun>", xml_file.read_text(encoding="utf-8"))

    def test_legacy_rows_require_valid_metrics_and_current_port(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.txt"
            path.write_text(
                "# XIU2/CloudflareSpeedTest v2.2.5\n"
                "开始延迟测速（模式：TCP, 端口：443, 范围：0 ~ 100 ms）\n"
                "192.0.2.1  4  4  0.00  20.00  10.00\n"
                "192.0.2.2  4  4  0.00  20.00  0.00\n"
                "端口：8443,\n2001:db8::1  4  4  0.00  20.00  20.00\n",
                encoding="utf-8-sig",
            )
            self.assertEqual(result_filter.parse_legacy_speedtest_results(path), [
                ["192.0.2.1", "4", "4", "0.00", "20.00", "10.00", "443"],
                ["2001:db8::1", "4", "4", "0.00", "20.00", "20.00", "8443"],
            ])
            with path.open("a", encoding="utf-8") as file:
                file.write("# XIU2/CloudflareSpeedTest v2.2.5\n192.0.2.3 4 4 0.00 20.00 15.00\n")
            with self.assertRaisesRegex(ValueError, "第 8 行.*所属端口"):
                result_filter.parse_legacy_speedtest_results(path)

    def test_malformed_filter_input_preserves_previous_csv_and_text(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / result_filter.INPUT_FILE).write_text(
                "端口：443,\n192.0.2.1 4 4 0.00 20.00 inf\n", encoding="utf-8",
            )
            csv_path = root / result_filter.OUTPUT_FILE
            txt_path = root / RESULT_DIR / "old.txt"
            txt_path.parent.mkdir()
            csv_path.write_bytes(b"older CSV")
            txt_path.write_bytes(b"older TXT")
            errors = io.StringIO()
            with patch.object(result_filter, "APP_DIR", root), contextlib.redirect_stderr(errors):
                self.assertEqual(result_filter.main(["old"]), 1)
            self.assertIn("第 2 行", errors.getvalue())
            self.assertEqual(csv_path.read_bytes(), b"older CSV")
            self.assertEqual(txt_path.read_bytes(), b"older TXT")

    def test_empty_filter_result_reports_previous_artifact_as_unchanged(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / result_filter.INPUT_FILE).write_text("端口：443,\n", encoding="utf-8")
            previous = root / RESULT_DIR / "old.txt"
            previous.parent.mkdir()
            previous.write_bytes(b"older TXT")
            output = io.StringIO()
            with patch.object(result_filter, "APP_DIR", root), contextlib.redirect_stdout(output):
                self.assertEqual(result_filter.main(["old"]), 0)
            self.assertIn("不属于本次运行", output.getvalue())
            self.assertEqual(previous.read_bytes(), b"older TXT")
            with (root / result_filter.OUTPUT_FILE).open(encoding="gbk", newline="") as file:
                self.assertEqual(list(csv.reader(file)), [list(result_filter.HEADER)])

    def test_failed_atomic_write_preserves_previous_file_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "report.txt"
            output.write_bytes(b"previous")
            with self.assertRaises(UnicodeEncodeError):
                with atomic_text_output(output, encoding="gbk", newline="\n") as file:
                    file.write("new partial result\n😀")
            self.assertEqual(output.read_bytes(), b"previous")
            self.assertEqual(list(root.iterdir()), [output])

    def test_finite_speed_and_windows_device_names(self):
        self.assertFalse(has_positive_speed("inf"))
        self.assertFalse(has_positive_speed("NaN"))
        for name in ("NUL", "COM1.output", "LPT³", "ending."):
            with self.subTest(name=name), self.assertRaises(ValueError):
                normalize_result_filename(name)


if __name__ == "__main__":
    unittest.main()

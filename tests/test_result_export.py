import tempfile
import unittest
from pathlib import Path

from result_export import DEFAULT_RESULT_NAME, export_ip_port_results, has_positive_speed, normalize_result_filename


class ResultExportTests(unittest.TestCase):
    def test_default_and_custom_filenames(self):
        self.assertEqual(normalize_result_filename(""), DEFAULT_RESULT_NAME + ".txt")
        self.assertEqual(normalize_result_filename("  我的扫描结果  "), "我的扫描结果.txt")
        self.assertEqual(normalize_result_filename("我的扫描结果.TXT"), "我的扫描结果.txt")

    def test_rejects_paths_invalid_characters_and_empty_basename(self):
        for name in ("../result", "folder/result", "folder\\result", "a:b", ".txt"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                normalize_result_filename(name)

    def test_writes_one_ip_port_per_line_without_commas(self):
        data = [
            ["192.0.2.10", "4", "4", "0.00", "50.00", "5.25", "443"],
            ["198.51.100.20", "4", "4", "0.00", "60.00", "3.75", "8443"],
        ]
        with tempfile.TemporaryDirectory() as temp_dir:
            output = export_ip_port_results(data, "校园网结果", temp_dir)
            self.assertEqual(output.parent, Path(temp_dir))
            self.assertEqual(output.name, "校园网结果.txt")
            self.assertEqual(
                output.read_bytes(),
                "192.0.2.10:443\n198.51.100.20:8443\n".encode("utf-8"),
            )
            self.assertNotIn(b",", output.read_bytes())

    def test_empty_results_do_not_create_file_or_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir) / "结果"
            output = export_ip_port_results([], "空结果", output_dir)
            self.assertIsNone(output)
            self.assertFalse(output_dir.exists())


    def test_speed_filter_accepts_positive_whole_tens(self):
        self.assertFalse(has_positive_speed("0.00"))
        self.assertFalse(has_positive_speed("invalid"))
        self.assertTrue(has_positive_speed("10.00"))
        self.assertTrue(has_positive_speed("20.00"))


if __name__ == "__main__":
    unittest.main()

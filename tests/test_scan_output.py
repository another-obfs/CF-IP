from pathlib import Path
import tempfile
import unittest

from scan_output import scan_xml_destination, temporary_scan_xml


VALID_XML = b'<?xml version="1.0"?><nmaprun><host><ports /></host><runstats /></nmaprun>'


class ScanOutputTests(unittest.TestCase):
    def test_rejects_unsafe_windows_basenames(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ("", "..", "../other", "folder\\name", "C:other", "old.", "old ",
                         "old .xml", "NUL", "con.xml", "LPT².txt", "COM3 .old", "x" * 252):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    scan_xml_destination(directory, name)
            self.assertEqual(
                scan_xml_destination(directory, "校园结果.XML"),
                Path(directory).resolve() / "校园结果.xml",
            )

    def test_success_publishes_only_finished_xml(self):
        with tempfile.TemporaryDirectory() as directory:
            target = scan_xml_destination(directory, "result")
            with temporary_scan_xml(target) as output:
                self.assertEqual(output.path.parent, target.parent)
                self.assertNotEqual(output.path.suffix, ".xml")
                output.path.write_bytes(VALID_XML)
                self.assertFalse(target.exists())
                self.assertEqual(output.publish(), target)
            self.assertFalse(output.path.exists())
            self.assertEqual(target.read_bytes(), VALID_XML)

    def test_unpublished_and_invalid_xml_preserve_existing_output(self):
        with tempfile.TemporaryDirectory() as directory:
            target = scan_xml_destination(directory, "result")
            target.write_bytes(b"previous")
            with temporary_scan_xml(target) as canceled:
                canceled.path.write_bytes(VALID_XML)
            self.assertFalse(canceled.path.exists())
            for content in (b"", b"<nmaprun><host>", b"<other />", VALID_XML + b"garbage"):
                with self.subTest(content=content), temporary_scan_xml(target) as incomplete:
                    incomplete.path.write_bytes(content)
                    with self.assertRaises(ValueError):
                        incomplete.publish(replace_existing=True)
                self.assertFalse(incomplete.path.exists())
                self.assertEqual(target.read_bytes(), b"previous")

    def test_concurrent_destination_is_preserved_without_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            target = scan_xml_destination(directory, "result")
            with temporary_scan_xml(target) as output:
                output.path.write_bytes(VALID_XML)
                target.write_bytes(b"created while running")
                with self.assertRaises(FileExistsError):
                    output.publish()
            self.assertFalse(output.path.exists())
            self.assertEqual(target.read_bytes(), b"created while running")

    def test_approved_existing_destination_is_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            target = scan_xml_destination(directory, "result")
            target.write_bytes(b"previous")
            with temporary_scan_xml(target) as output:
                output.path.write_bytes(VALID_XML)
                output.publish(replace_existing=True)
            self.assertFalse(output.path.exists())
            self.assertEqual(target.read_bytes(), VALID_XML)

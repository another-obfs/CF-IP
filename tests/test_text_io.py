import tempfile
import unittest
from pathlib import Path

from text_io import read_text_with_fallback


class TextIoTests(unittest.TestCase):
    def test_reads_utf8_and_gbk_output(self):
        cases = [
            ("中文 UTF-8 输出", "utf-8"),
            ("'CloudflareST.exe' 不是内部或外部命令", "gbk"),
        ]
        with tempfile.TemporaryDirectory() as temp_dir:
            for text, encoding in cases:
                with self.subTest(encoding=encoding):
                    path = Path(temp_dir) / (encoding + ".txt")
                    path.write_bytes(text.encode(encoding))
                    self.assertEqual(read_text_with_fallback(path), text)


if __name__ == "__main__":
    unittest.main()
